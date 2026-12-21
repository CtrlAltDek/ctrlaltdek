//go:build linux

package launcher

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// ApexSupervisor holds read-only inspection handles; it does not start a
// service, authenticate a control socket, or authorize capability handoff.
type ApexSupervisor struct {
	mu       sync.Mutex
	pid      int
	uid      uint32
	pidfd    int
	hasPIDFD bool
	proc     *os.File
	root     *os.File
	exe      *os.File
	group    *os.File
	limits   Limits
	digest   string
	guarded  bool
	closed   bool
}

// InspectApexSupervisor pins and inspects a supervisor. The root manifest and
// cgroup descriptor must come from trusted configuration, not the supervisor.
// Check is only a snapshot and cannot prevent subsequent exec or migration.
func InspectApexSupervisor(pid int, uid uint32, rootPath string, manifest []RootFile, group *os.File, limits Limits) (*ApexSupervisor, error) {
	return inspectApexExecutable(pid, uid, rootPath, manifest, group, limits, apexSupervisor)
}

func inspectApexExecutable(pid int, uid uint32, rootPath string, manifest []RootFile, group *os.File, limits Limits, executable string) (*ApexSupervisor, error) {
	if pid <= 1 || uid == 0 || uid == uint32(os.Geteuid()) || group == nil {
		return nil, errors.New("dedicated service identity and cgroup are required")
	}
	manifest = append([]RootFile(nil), manifest...)
	if err := PreflightApexRoot(rootPath, manifest, limits); err != nil {
		return nil, err
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, fmt.Errorf("pin supervisor: %w", err)
	}
	s := &ApexSupervisor{pid: pid, uid: uid, pidfd: pidfd, hasPIDFD: true, limits: limits, guarded: executable == apexAdapter}
	fail := func(err error) (*ApexSupervisor, error) {
		return nil, errors.Join(err, s.Close())
	}
	fd, err := unix.Open(filepath.Join("/proc", strconv.Itoa(pid)), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fail(fmt.Errorf("open supervisor proc directory: %w", err))
	}
	s.proc = os.NewFile(uintptr(fd), "supervisor-proc")
	fd, err = unix.Open(rootPath, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fail(fmt.Errorf("open verified root: %w", err))
	}
	s.root = os.NewFile(uintptr(fd), "supervisor-root")
	info, err := s.root.Stat()
	if err != nil {
		return fail(err)
	}
	if err := checkMetadata(info, true, false); err != nil {
		return fail(fmt.Errorf("unsafe root identity: %w", err))
	}
	fd, err = unix.Openat2(int(s.root.Fd()), executable, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return fail(fmt.Errorf("open manifest supervisor: %w", err))
	}
	s.exe = os.NewFile(uintptr(fd), "supervisor-executable")
	for _, entry := range manifest {
		if entry.Path == executable {
			s.digest = entry.SHA256
			break
		}
	}
	if err := verifyApexSupervisorFile(s.exe, s.digest); err != nil {
		return fail(err)
	}
	fd, err = unix.FcntlInt(group.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fail(fmt.Errorf("pin expected cgroup: %w", err))
	}
	s.group = os.NewFile(uintptr(fd), "supervisor-cgroup")
	if err := s.Check(); err != nil {
		return fail(err)
	}
	return s, nil
}

func verifyApexSupervisorFile(file *os.File, digest string) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if err := checkExecutableMetadata(info); err != nil {
		return fmt.Errorf("unsafe supervisor executable: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return errors.New("supervisor executable link count unavailable or unsafe")
	}
	if _, err := unix.Fgetxattr(int(file.Fd()), "security.capability", nil); err == nil {
		return errors.New("supervisor has file capabilities")
	} else if err != unix.ENODATA && err != unix.EOPNOTSUPP {
		return fmt.Errorf("inspect supervisor file capabilities: %w", err)
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(file, 0, maxRootBytes+1))
	if err != nil || n > maxRootBytes || n != info.Size() || hex.EncodeToString(hash.Sum(nil)) != digest {
		return errors.New("supervisor executable hash unavailable or mismatched")
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(info, after) || info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) {
		return errors.New("supervisor executable changed during hashing")
	}
	return nil
}

// Check repeats the pidfd-bound snapshot. Callers must not use success as
// permission to send capabilities: the remaining launch guarantees are absent.
func (s *ApexSupervisor) Check() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.hasPIDFD || s.proc == nil || s.root == nil || s.exe == nil || s.group == nil {
		return errors.New("supervisor inspection is closed or incomplete")
	}
	if err := inspectApexIdentity(s.pid, s.pidfd, s.proc, s.root, s.exe, s.group); err != nil {
		return err
	}
	if err := verifyApexSupervisorFile(s.exe, s.digest); err != nil {
		return err
	}
	if err := InspectApexCgroup(s.group, s.limits); err != nil {
		return err
	}
	proc := fmt.Sprintf("/proc/self/fd/%d", s.proc.Fd())
	if err := inspectApexProcess(proc, s.uid, s.pidfd); err != nil {
		return err
	}
	if s.guarded {
		status, err := readApexProc(filepath.Join(proc, "status"))
		if err != nil {
			return err
		}
		limits, err := readApexProc(filepath.Join(proc, "limits"))
		if err != nil {
			return err
		}
		if err := validateApexGuardEvidence(status, limits); err != nil {
			return err
		}
	}
	return inspectApexIdentity(s.pid, s.pidfd, s.proc, s.root, s.exe, s.group)
}

// These checks supplement the pinned launch chain; they cannot identify the
// contents of a seccomp filter by themselves.
func validateApexGuardEvidence(status, limits string) error {
	foundFilter := false
	for _, line := range strings.Split(status, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || key != "Seccomp_filters" {
			continue
		}
		if foundFilter {
			return errors.New("duplicate seccomp filter evidence")
		}
		count, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || count < 2 {
			return errors.New("execution guard filter evidence unavailable")
		}
		foundFilter = true
	}
	foundLimit := false
	for _, line := range strings.Split(limits, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "Max" || fields[1] != "open" || fields[2] != "files" {
			continue
		}
		if foundLimit || len(fields) != 6 || fields[3] != "1024" || fields[4] != "1024" || fields[5] != "files" {
			return errors.New("execution guard descriptor limit unavailable")
		}
		foundLimit = true
	}
	if !foundFilter || !foundLimit {
		return errors.New("execution guard evidence unavailable")
	}
	return nil
}

// Close releases the inspection handles. It does not stop any process.
func (s *ApexSupervisor) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var errs []error
	for _, file := range []*os.File{s.proc, s.root, s.exe, s.group} {
		if file != nil {
			errs = append(errs, file.Close())
		}
	}
	if s.hasPIDFD {
		errs = append(errs, unix.Close(s.pidfd))
		s.hasPIDFD = false
	}
	return errors.Join(errs...)
}

func apexProcessAlive(pidfd int) error {
	if pidfd < 0 {
		return errors.New("invalid pidfd")
	}
	fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	if n, err := unix.Poll(fds, 0); err != nil || n != 0 {
		return errors.New("process exited or its identity could not be verified")
	}
	return nil
}

func inspectApexIdentity(pid, pidfd int, proc, root, exe, group *os.File) error {
	if err := apexProcessAlive(pidfd); err != nil {
		return err
	}
	for _, pair := range []struct {
		name string
		want *os.File
	}{{"root", root}, {"exe", exe}} {
		fd, err := unix.Openat(int(proc.Fd()), pair.name, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("inspect supervisor %s: %w", pair.name, err)
		}
		got := os.NewFile(uintptr(fd), pair.name)
		a, errA := got.Stat()
		b, errB := pair.want.Stat()
		_ = got.Close()
		if errA != nil || errB != nil || !os.SameFile(a, b) {
			return fmt.Errorf("supervisor %s identity mismatch", pair.name)
		}
	}
	if err := inspectApexMembership(pid, proc, group); err != nil {
		return err
	}
	return apexProcessAlive(pidfd)
}

func inspectApexMembership(pid int, proc, group *os.File) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(group.Fd()), &fs); err != nil || uint64(fs.Type) != uint64(unix.CGROUP2_SUPER_MAGIC) {
		return errors.New("expected cgroup v2 directory unavailable")
	}
	procPath := fmt.Sprintf("/proc/self/fd/%d", proc.Fd())
	selfNS, err := os.Stat("/proc/self/ns/cgroup")
	if err != nil {
		return fmt.Errorf("inspect caller cgroup namespace: %w", err)
	}
	processNS, err := os.Stat(filepath.Join(procPath, "ns/cgroup"))
	if err != nil || !os.SameFile(selfNS, processNS) {
		return errors.New("supervisor cgroup namespace unavailable or different")
	}
	value, err := readApexProc(filepath.Join(procPath, "cgroup"))
	if err != nil {
		return err
	}
	path, err := parseApexCgroup(value)
	if err != nil {
		return err
	}
	cgroupRoot, err := unix.Open("/sys/fs/cgroup", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open cgroup mount: %w", err)
	}
	defer unix.Close(cgroupRoot)
	relative := strings.TrimPrefix(path, "/")
	if relative == "" {
		relative = "."
	}
	fd, err := unix.Openat2(cgroupRoot, relative, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return fmt.Errorf("open process cgroup: %w", err)
	}
	actual := os.NewFile(uintptr(fd), "process-cgroup")
	defer actual.Close()
	a, errA := actual.Stat()
	b, errB := group.Stat()
	if errA != nil || errB != nil || !os.SameFile(a, b) {
		return errors.New("supervisor cgroup identity mismatch")
	}
	members, err := readCgroupFile(int(group.Fd()), "cgroup.procs")
	if err != nil {
		return fmt.Errorf("read cgroup membership: %w", err)
	}
	if !apexCgroupContains(members, pid) {
		return errors.New("supervisor absent from expected cgroup")
	}
	after, err := readApexProc(filepath.Join(procPath, "cgroup"))
	if err != nil || after != value {
		return errors.New("supervisor cgroup changed during inspection")
	}
	return nil
}

func parseApexCgroup(value string) (string, error) {
	lines := strings.Split(strings.TrimSuffix(value, "\n"), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "0::/") {
		return "", errors.New("unified cgroup membership unavailable")
	}
	path := strings.TrimPrefix(lines[0], "0::")
	if filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n") {
		return "", errors.New("invalid cgroup membership path")
	}
	return path, nil
}

func apexCgroupContains(value string, pid int) bool {
	if pid <= 1 {
		return false
	}
	for _, line := range strings.Split(value, "\n") {
		if line == strconv.Itoa(pid) {
			return true
		}
	}
	return false
}
