//go:build linux

package launcher

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type jobCgroup struct {
	parentFD int
	name     string
	launchFD *os.File
	removeMu sync.Mutex
	removed  bool
}

func createJobCgroup(parent string, limits Limits) (_ *jobCgroup, err error) {
	parentFD, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	keepParent := false
	defer func() {
		if !keepParent {
			_ = unix.Close(parentFD)
		}
	}()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(parentFD, &fs); err != nil {
		return nil, err
	}
	if uint64(fs.Type) != uint64(unix.CGROUP2_SUPER_MAGIC) {
		return nil, errors.New("configured cgroup parent is not cgroup v2")
	}
	available, err := readCgroupFile(parentFD, "cgroup.controllers")
	if err != nil {
		return nil, fmt.Errorf("read cgroup.controllers: %w", err)
	}
	enabled, err := readCgroupFile(parentFD, "cgroup.subtree_control")
	if err != nil {
		return nil, fmt.Errorf("read cgroup.subtree_control: %w", err)
	}
	availableSet := parseControllerList(available)
	enabledSet := parseControllerList(enabled)
	for _, controller := range []string{"cpu", "memory", "pids"} {
		if !availableSet[controller] || !enabledSet[controller] {
			return nil, fmt.Errorf("cgroup v2 controller %q is unavailable or not pre-delegated", controller)
		}
	}

	name, err := cgroupChildName()
	if err != nil {
		return nil, err
	}
	if err := unix.Mkdirat(parentFD, name, 0755); err != nil {
		return nil, fmt.Errorf("create per-run cgroup: %w", err)
	}
	childFD, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if cleanupErr := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("remove unopenable cgroup: %w", cleanupErr))
		}
		return nil, err
	}
	launchFile := os.NewFile(uintptr(childFD), name)
	cgroup := &jobCgroup{
		parentFD: parentFD,
		name:     name,
		launchFD: launchFile,
	}
	keepParent = true
	fail := func(cause error) (*jobCgroup, error) {
		if cleanupErr := cgroup.destroyEmpty(); cleanupErr != nil {
			cause = errors.Join(cause, fmt.Errorf("remove partially configured cgroup: %w", cleanupErr))
		}
		return nil, cause
	}
	values := []struct{ file, value string }{
		{"memory.max", strconv.FormatInt(limits.MemoryBytes, 10)},
		{"memory.swap.max", "0"},
		{"memory.oom.group", "1"},
		{"cpu.max", fmt.Sprintf("%d %d", limits.CPUQuotaUS, limits.CPUPeriodUS)},
		{"pids.max", strconv.FormatInt(limits.PIDs, 10)},
	}
	for _, item := range values {
		if err := setAndVerifyCgroupFile(childFD, item.file, item.value); err != nil {
			return fail(err)
		}
	}
	if err := requireCgroupWritable(childFD, "cgroup.kill"); err != nil {
		return fail(fmt.Errorf("required cgroup control cgroup.kill unavailable: %w", err))
	}
	for _, file := range []string{"cgroup.procs", "cgroup.events"} {
		if _, err := readCgroupFile(childFD, file); err != nil {
			return fail(fmt.Errorf("required cgroup control %s unavailable: %w", file, err))
		}
	}
	return cgroup, nil
}

func setAndVerifyCgroupFile(dirfd int, name, want string) error {
	if err := writeCgroupFile(dirfd, name, want); err != nil {
		return fmt.Errorf("set %s: %w", name, err)
	}
	got, err := readCgroupFile(dirfd, name)
	if err != nil {
		return fmt.Errorf("verify %s: %w", name, err)
	}
	if strings.TrimSpace(got) != want {
		return fmt.Errorf("verify %s: got %q, want %q", name, strings.TrimSpace(got), want)
	}
	return nil
}

func (c *jobCgroup) fd() int {
	return int(c.launchFD.Fd())
}

func (c *jobCgroup) closeLaunchFD() error {
	if c.launchFD == nil {
		return nil
	}
	err := c.launchFD.Close()
	c.launchFD = nil
	return err
}

func (c *jobCgroup) kill() error {
	c.removeMu.Lock()
	defer c.removeMu.Unlock()
	removed := c.removed
	if removed {
		return nil
	}
	return writeCgroupFileAt(c.parentFD, c.name, "cgroup.kill", "1")
}

func (c *jobCgroup) waitEmpty(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		value, err := readCgroupFileAt(c.parentFD, c.name, "cgroup.events")
		if err != nil {
			return err
		}
		populated, err := parsePopulated(value)
		if err != nil {
			return err
		}
		if !populated {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("cgroup remained populated after kill")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (c *jobCgroup) destroyEmpty() error {
	c.removeMu.Lock()
	defer c.removeMu.Unlock()
	if c.removed {
		return nil
	}
	value, err := readCgroupFileAt(c.parentFD, c.name, "cgroup.events")
	if err != nil {
		return err
	}
	populated, err := parsePopulated(value)
	if err != nil {
		return err
	}
	if populated {
		return errors.New("refusing to remove populated adapter cgroup")
	}
	if err := c.closeLaunchFD(); err != nil {
		return err
	}
	unlinkErr := unix.Unlinkat(c.parentFD, c.name, unix.AT_REMOVEDIR)
	closeErr := unix.Close(c.parentFD)
	c.parentFD = -1
	if unlinkErr != nil {
		return unlinkErr
	}
	c.removed = true
	return closeErr
}

func readCgroupFile(dirfd int, name string) (string, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 64*1024))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func writeCgroupFile(dirfd int, name, value string) error {
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	data := value + "\n"
	n, writeErr := file.WriteString(data)
	if writeErr == nil && n != len(data) {
		writeErr = io.ErrShortWrite
	}
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func requireCgroupWritable(dirfd int, name string) error {
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

func readCgroupFileAt(parentFD int, child, name string) (string, error) {
	childFD, err := unix.Openat(parentFD, child, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(childFD)
	return readCgroupFile(childFD, name)
}

func writeCgroupFileAt(parentFD int, child, name, value string) error {
	childFD, err := unix.Openat(parentFD, child, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(childFD)
	return writeCgroupFile(childFD, name, value)
}
