//go:build linux

package launcher

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	stateMount  = "/run/ctrlaltdek"
	killTimeout = 5 * time.Second
)

// Config contains trusted installation paths and explicit per-process limits.
// RuntimeRoot must be a curated, root-owned Linux root filesystem, not the host
// root. Its contents are mounted read-only except for the private state mount
// and tmpfs paths created by bubblewrap.
type Config struct {
	BubblewrapPath   string
	RuntimeRoot      string
	RuntimeBinary    string     // clean path relative to RuntimeRoot, e.g. usr/bin/copilot-adapter
	RootManifest     []RootFile // every visible rootfs file, SHA-256 pinned; no symlinks
	CgroupParent     string     // existing delegated cgroup v2 directory; never modified
	Limits           Limits
	ControlSocket    *os.File // optional connected AF_UNIX/SOCK_STREAM endpoint; child receives fd 3
	CredentialSocket *os.File // optional separate connected endpoint; requires ControlSocket; child receives fd 4
}

// Limits are mandatory. No unlimited/default cgroup values are accepted.
type Limits struct {
	MemoryBytes int64
	CPUQuotaUS  int64
	CPUPeriodUS int64
	PIDs        int64
}

// Process represents one isolated adapter process and its complete cgroup.
type Process struct {
	cmd      *exec.Cmd
	cgroup   *jobCgroup
	done     chan struct{}
	mu       sync.Mutex
	waitErr  error
	killOnce sync.Once
	killErr  error
}

// Start launches the configured binary without inheriting the caller's
// environment, host filesystem, network namespace, or descriptors. The only
// optional descriptors passed to the child are ControlSocket at fd 3 and a
// distinct CredentialSocket at fd 4.
func Start(ctx context.Context, cfg Config, args ...string) (proc *Process, resultErr error) {
	if ctx == nil {
		return nil, errors.New("launch context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	args = append([]string(nil), args...)
	cfg.RootManifest = append([]RootFile(nil), cfg.RootManifest...)
	if cfg.ControlSocket != nil {
		fd, err := unix.FcntlInt(uintptr(cfg.ControlSocket.Fd()), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("duplicate broker control socket: %w", err)
		}
		cfg.ControlSocket = os.NewFile(uintptr(fd), "adapter-control-socket")
		defer cfg.ControlSocket.Close()
	}
	if cfg.CredentialSocket != nil {
		fd, err := unix.FcntlInt(uintptr(cfg.CredentialSocket.Fd()), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("duplicate credential socket: %w", err)
		}
		cfg.CredentialSocket = os.NewFile(uintptr(fd), "adapter-credential-socket")
		defer cfg.CredentialSocket.Close()
	}
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	if err := validateArguments(args); err != nil {
		return nil, err
	}
	bubblewrapFile, runtimeRootFile, err := openRuntimeInputs(cfg)
	if err != nil {
		return nil, err
	}
	defer bubblewrapFile.Close()
	defer runtimeRootFile.Close()
	filter, err := filterFile()
	if err != nil {
		return nil, err
	}
	defer filter.Close()

	cgroup, err := createJobCgroup(cfg.CgroupParent, cfg.Limits)
	if err != nil {
		return nil, fmt.Errorf("prepare bounded cgroup: %w", err)
	}
	keepCgroup := false
	defer func() {
		if !keepCgroup {
			if err := cgroup.destroyEmpty(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("remove unstarted adapter cgroup: %w", err))
			}
		}
	}()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd := newCommand(cfg, cgroup.fd(), bubblewrapFile, runtimeRootFile, filter, args...)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start confined adapter: %w", err)
	}
	keepCgroup = true

	p := &Process{
		cmd:    cmd,
		cgroup: cgroup,
		done:   make(chan struct{}),
	}
	go p.waitAndCleanup()
	go func() {
		select {
		case <-ctx.Done():
			_ = p.Kill()
		case <-p.done:
		}
	}()
	return p, nil
}

// Wait waits for the main process and all cgroup descendants to be stopped.
func (p *Process) Wait() error {
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.waitErr
}

// Kill terminates the entire cgroup. It does not merely signal the launcher
// process, because descendants may outlive that process.
func (p *Process) Kill() error {
	p.killOnce.Do(func() {
		err := p.cgroup.kill()
		if err != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		p.mu.Lock()
		p.killErr = err
		p.mu.Unlock()
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.killErr
}

// Close kills the process tree and waits for cleanup.
func (p *Process) Close() error {
	killErr := p.Kill()
	return errors.Join(killErr, p.Wait())
}

func (p *Process) waitAndCleanup() {
	mainErr := p.cmd.Wait()
	cleanupErr := p.cleanup()
	p.mu.Lock()
	p.waitErr = errors.Join(mainErr, p.killErr, cleanupErr)
	p.mu.Unlock()
	close(p.done)
}

func (p *Process) cleanup() error {
	if err := p.cgroup.kill(); err != nil {
		return fmt.Errorf("kill adapter cgroup: %w", err)
	}
	if err := p.cgroup.waitEmpty(killTimeout); err != nil {
		return fmt.Errorf("verify adapter process cleanup: %w", err)
	}
	if err := p.cgroup.destroyEmpty(); err != nil {
		return fmt.Errorf("remove adapter cgroup: %w", err)
	}
	return nil
}

func validateConfig(cfg Config) error {
	if os.Geteuid() == 0 {
		return errors.New("refusing to launch adapter as host root")
	}
	if err := validateLimits(cfg.Limits); err != nil {
		return err
	}
	var coreLimit, nofileLimit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &coreLimit); err != nil {
		return fmt.Errorf("read inherited core-dump limit: %w", err)
	}
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &nofileLimit); err != nil {
		return fmt.Errorf("read inherited file-descriptor limit: %w", err)
	}
	if err := validateInheritedLimits(coreLimit, nofileLimit); err != nil {
		return err
	}
	capabilityStatus, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return fmt.Errorf("read process capability state: %w", err)
	}
	if err := validateCapabilityStatus(string(capabilityStatus)); err != nil {
		return err
	}
	if err := validateTrustedPath(cfg.BubblewrapPath, false); err != nil {
		return fmt.Errorf("bubblewrap path: %w", err)
	}
	if err := validateTrustedPath(cfg.RuntimeRoot, true); err != nil {
		return fmt.Errorf("runtime root path: %w", err)
	}
	if err := validateCgroupPath(cfg.CgroupParent); err != nil {
		return fmt.Errorf("cgroup parent path: %w", err)
	}
	if err := validateRuntimeBinaryPath(cfg.RuntimeBinary); err != nil {
		return err
	}
	if err := requireTrustedExecutable(cfg.BubblewrapPath); err != nil {
		return fmt.Errorf("bubblewrap binary: %w", err)
	}
	binaryPath := filepath.Join(cfg.RuntimeRoot, cfg.RuntimeBinary)
	if err := validateTrustedPath(binaryPath, false); err != nil {
		return fmt.Errorf("runtime binary path: %w", err)
	}
	if err := validateSockets(cfg.ControlSocket, cfg.CredentialSocket); err != nil {
		return err
	}
	return verifyRootFS(cfg.RuntimeRoot, cfg.RuntimeBinary, cfg.RootManifest)
}

func validateInheritedLimits(core, nofile unix.Rlimit) error {
	if core.Cur != 0 || core.Max != 0 {
		return errors.New("inherited core-dump soft and hard limits must both be zero")
	}
	if nofile.Max == unix.RLIM_INFINITY || nofile.Max == 0 || nofile.Max > 4096 {
		return errors.New("inherited file-descriptor hard limit must be between 1 and 4096")
	}
	return nil
}

func validateCapabilityStatus(status string) error {
	required := map[string]bool{
		"CapEff": false,
		"CapPrm": false,
		"CapInh": false,
		"CapAmb": false,
	}
	for _, line := range strings.Split(status, "\n") {
		fields := strings.SplitN(line, ":", 2)
		if len(fields) != 2 {
			continue
		}
		if _, ok := required[fields[0]]; !ok {
			continue
		}
		value, err := strconv.ParseUint(strings.TrimSpace(fields[1]), 16, 64)
		if err != nil {
			return fmt.Errorf("invalid %s capability mask", fields[0])
		}
		if value != 0 {
			return fmt.Errorf("refusing launch with inherited %s capabilities", fields[0])
		}
		required[fields[0]] = true
	}
	for name, found := range required {
		if !found {
			return fmt.Errorf("process capability state is missing %s", name)
		}
	}
	return nil
}

func validateRuntimeBinaryPath(path string) error {
	if path == "" || filepath.IsAbs(path) || filepath.Clean(path) != path ||
		path == "." || path == ".." ||
		strings.HasPrefix(path, ".."+string(filepath.Separator)) ||
		strings.ContainsRune(path, '\x00') {
		return errors.New("runtime binary must be a clean path relative to runtime root")
	}
	return nil
}

func validateLimits(l Limits) error {
	if l.MemoryBytes <= 0 || l.MemoryBytes > 1<<40 {
		return errors.New("memory limit must be between 1 byte and 1 TiB")
	}
	if l.CPUPeriodUS < 1000 || l.CPUPeriodUS > 1_000_000 ||
		l.CPUQuotaUS <= 0 || l.CPUQuotaUS > l.CPUPeriodUS*1024 {
		return errors.New("CPU quota/period must be positive and bounded to 1024 CPUs")
	}
	if l.PIDs <= 0 || l.PIDs > 65536 {
		return errors.New("process limit must be between 1 and 65536")
	}
	return nil
}

func buildArgs(cfg Config, rootSource, filterFD string, args ...string) []string {
	out := []string{
		"--unshare-user",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-net",
		"--die-with-parent",
		"--new-session",
		"--cap-drop", "ALL",
		"--seccomp", filterFD,
		"--ro-bind-fd", rootSource, "/",
		"--tmpfs", "/run",
		"--dir", stateMount,
		"--dir", stateMount + "/config",
		"--dir", stateMount + "/data",
		"--dir", stateMount + "/cache",
		"--tmpfs", "/tmp",
		"--tmpfs", "/sys",
		"--dev", "/dev",
		"--proc", "/proc",
		"--clearenv",
		"--setenv", "HOME", stateMount,
		"--setenv", "TMPDIR", "/tmp",
		"--setenv", "XDG_CONFIG_HOME", stateMount + "/config",
		"--setenv", "XDG_DATA_HOME", stateMount + "/data",
		"--setenv", "XDG_CACHE_HOME", stateMount + "/cache",
		"--setenv", "LANG", "C.UTF-8",
		"--setenv", "LC_ALL", "C.UTF-8",
		"--chdir", stateMount,
	}
	if cfg.ControlSocket != nil {
		out = append(out, "--setenv", "CTRLALTDEK_IPC_FD", "3")
	}
	out = append(out, "--", "/"+filepath.ToSlash(cfg.RuntimeBinary))
	out = append(out, args...)
	return out
}

func newCommand(cfg Config, cgroupFD int, bubblewrapFile, runtimeRootFile, filter *os.File, args ...string) *exec.Cmd {
	extraFiles := make([]*os.File, 0, 4)
	if cfg.ControlSocket != nil {
		extraFiles = append(extraFiles, cfg.ControlSocket)
	}
	if cfg.CredentialSocket != nil {
		extraFiles = append(extraFiles, cfg.CredentialSocket)
	}
	rootFD := 3 + len(extraFiles)
	extraFiles = append(extraFiles, runtimeRootFile)
	filterFD := 3 + len(extraFiles)
	extraFiles = append(extraFiles, filter)
	path := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), bubblewrapFile.Fd())
	cmd := exec.Command(path, buildArgs(cfg, strconv.Itoa(rootFD), strconv.Itoa(filterFD), args...)...)
	cmd.Args[0] = cfg.BubblewrapPath
	cmd.ExtraFiles = extraFiles
	cmd.Env = []string{}
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Pdeathsig:   syscall.SIGKILL,
		UseCgroupFD: true,
		CgroupFD:    cgroupFD,
	}
	return cmd
}

func validateArguments(args []string) error {
	if len(args) > 128 {
		return errors.New("too many adapter startup arguments")
	}
	total := 0
	for _, arg := range args {
		if strings.ContainsRune(arg, '\x00') || len(arg) > 4096 {
			return errors.New("invalid or oversized adapter startup argument")
		}
		total += len(arg)
		if total > 32*1024 {
			return errors.New("adapter startup arguments exceed 32 KiB")
		}
	}
	return nil
}

func requireMountpoints(root string) error {
	for _, rel := range []string{"run", "tmp", "dev", "proc", "sys"} {
		path := filepath.Join(root, filepath.FromSlash(rel))
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("runtime root must contain mountpoint %q: %w", rel, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("runtime mountpoint %q must be a real directory", rel)
		}
	}
	return nil
}

func requireTrustedExecutable(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("must be a regular, non-symlink file")
	}
	if info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0111 == 0 ||
		info.Mode()&os.ModeSetuid != 0 || info.Mode()&os.ModeSetgid != 0 {
		return errors.New("must be executable, non-setuid, non-setgid, and not group/world writable")
	}
	if !ownedBy(info, 0) {
		return errors.New("must be owned by host root")
	}
	if _, err := unix.Lgetxattr(path, "security.capability", nil); err == nil {
		return errors.New("must not have file capabilities")
	} else if err != unix.ENODATA && err != unix.EOPNOTSUPP {
		return fmt.Errorf("cannot verify file capabilities: %w", err)
	}
	return nil
}

func ownedBy(info os.FileInfo, uid uint32) bool {
	actualUID, ok := fileUID(info)
	return ok && actualUID == uid
}

func fileUID(info os.FileInfo) (uint32, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return stat.Uid, true
}

func validateControlSocket(file *os.File) error {
	if file == nil {
		return nil
	}
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return errors.New("must be a connected Unix stream socket")
	}
	socketType, err := unix.GetsockoptInt(int(file.Fd()), unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || socketType != unix.SOCK_STREAM {
		return errors.New("must be a connected Unix stream socket")
	}
	var address unix.Sockaddr
	if address, err = unix.Getpeername(int(file.Fd())); err != nil {
		return fmt.Errorf("must already be connected: %w", err)
	}
	if _, ok := address.(*unix.SockaddrUnix); !ok {
		return errors.New("must be a connected Unix-domain socket")
	}
	return nil
}

func validateSockets(control, credential *os.File) error {
	if credential != nil && control == nil {
		return errors.New("credential socket requires a separate control socket")
	}
	if err := validateControlSocket(control); err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	if err := validateControlSocket(credential); err != nil {
		return fmt.Errorf("credential socket: %w", err)
	}
	if credential != nil {
		var a, b unix.Stat_t
		if unix.Fstat(int(control.Fd()), &a) != nil || unix.Fstat(int(credential.Fd()), &b) != nil ||
			(a.Dev == b.Dev && a.Ino == b.Ino) {
			return errors.New("control and credential sockets must be distinct")
		}
	}
	return nil
}

func cgroupChildName() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return "ctrlaltdek-" + hex.EncodeToString(random[:]), nil
}

func parseControllerList(value string) map[string]bool {
	result := make(map[string]bool)
	for _, entry := range strings.Fields(value) {
		result[strings.TrimPrefix(entry, "+")] = true
	}
	return result
}

func parsePopulated(value string) (bool, error) {
	for _, line := range strings.Split(value, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "populated" {
			switch fields[1] {
			case "0":
				return false, nil
			case "1":
				return true, nil
			}
		}
	}
	return false, errors.New("cgroup.events has no valid populated value")
}
