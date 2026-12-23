//go:build linux

package launcher

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	apexBootstrap           = "opt/ctrlaltdek/apex-bootstrap"
	apexPolicyProperties    = "--property=RootDirectory,PrivateDevices,PrivateIPC,InaccessiblePaths,ProtectSystem,ProtectHome,ProtectKernelTunables,ProtectKernelModules,ProtectKernelLogs,NoNewPrivileges,CapabilityBoundingSet,AmbientCapabilities,RestrictNamespaces,SystemCallArchitectures,ProtectControlGroups,RestrictSUIDSGID,LockPersonality,ProtectProc,ProcSubset,TimeoutStopUSec,KillMode,SendSIGKILL,CollectMode"
	apexCollectedProperties = "--property=LoadState,ActiveState,MainPID,ControlGroup,Job,InvocationID"
	apexInaccessiblePaths   = "/sys /tmp /var/tmp /dev/shm /dev/mqueue /dev/hugepages /dev/pts"
	apexPrivateMounts       = " /tmp:ro,nosuid,nodev,noexec,size=4K,mode=0000 /var/tmp:ro,nosuid,nodev,noexec,size=4K,mode=0000" +
		" /dev/shm:rw,nosuid,nodev,noexec,size=16M,mode=1777 /dev/mqueue:ro,nosuid,nodev,noexec,size=4K,mode=0000" +
		" /dev/hugepages:ro,nosuid,nodev,noexec,size=4K,mode=0000 /dev/pts:ro,nosuid,nodev,noexec,size=4K,mode=0000"
)

// ErrApexStartUnknown means a manager job may start or remain after cleanup.
// In particular, it is not evidence that the unit or cgroup is gone.
var ErrApexStartUnknown = errors.New("transient unit start or cleanup outcome is unknown")

// ApexSystemdConfig contains trusted installation paths, not provider data.
type ApexSystemdConfig struct {
	SystemdRun string
	Systemctl  string
	SocketDir  string
	Root       string
	Manifest   []RootFile
	Limits     Limits
	Runtime    time.Duration
	// ManagedLoopback permits the adapter's broker-controlled loopback relay
	// inside the private network namespace; it does not enable live handoff.
	ManagedLoopback   bool
	InProcess         bool
	syntheticLoopback bool
}

func (c ApexSystemdConfig) loopback() bool {
	return c.ManagedLoopback || c.syntheticLoopback
}

type apexSystemdOps struct {
	run       func(context.Context, string, ...string) (string, error)
	listen    func(string) (*net.UnixListener, error)
	openGroup func(string) (*os.File, error)
	uid       func(int) (uint32, error)
	check     func(context.Context, ApexUnitProcess, ApexSystemdConfig) error
	killTree  func(context.Context, *os.File) error
	events    func(*os.File) (string, error)
}

// ApexSystemdUnit controls only its randomly named system transient unit.
// It never sends supervisor capabilities.
type ApexSystemdUnit struct {
	mu         sync.Mutex
	cfg        ApexSystemdConfig
	name       string
	socket     string
	ops        apexSystemdOps
	runFile    *os.File
	ctlFile    *os.File
	group      *os.File
	invocation string
	issued     bool
	uncertain  bool
	attempted  bool
	treeEmpty  bool
}

// Name identifies the reserved unit for operator investigation after an
// unknown outcome.
func (u *ApexSystemdUnit) Name() string { return u.name }

// NewApexSystemdUnit validates trusted inputs and reserves an unpredictable
// name. systemd must reject an already-existing transient unit for that name.
// Caller must Close the unit after RunApexLifecycle.
func NewApexSystemdUnit(cfg ApexSystemdConfig) (*ApexSystemdUnit, error) {
	if os.Geteuid() == 0 {
		return nil, errors.New("refusing to run the manager as host root")
	}
	cfg.Manifest = append([]RootFile(nil), cfg.Manifest...)
	if err := validateApexSystemdConfig(cfg); err != nil {
		return nil, err
	}
	if err := PreflightApexRoot(cfg.Root, cfg.Manifest, cfg.Limits); err != nil {
		return nil, err
	}
	if err := validateCgroupPath(cfg.SocketDir); err != nil {
		return nil, fmt.Errorf("socket directory: %w", err)
	}
	if err := checkApexSocketDir(cfg.SocketDir); err != nil {
		return nil, err
	}
	runFile, err := openApexSystemdExecutable(cfg.SystemdRun)
	if err != nil {
		return nil, err
	}
	ctlFile, err := openApexSystemdExecutable(cfg.Systemctl)
	if err != nil {
		_ = runFile.Close()
		return nil, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		_ = runFile.Close()
		_ = ctlFile.Close()
		return nil, err
	}
	token := hex.EncodeToString(nonce[:])
	u := &ApexSystemdUnit{
		cfg: cfg, name: "ctrlaltdek-apex-" + token + ".service",
		socket:  filepath.Join(cfg.SocketDir, "cad-"+token+".sock"),
		runFile: runFile, ctlFile: ctlFile,
	}
	if len(u.socket) > 107 {
		_ = u.Close()
		return nil, errors.New("supervisor socket path is too long")
	}
	u.ops = apexSystemdOps{
		run: u.runCommand, listen: listenApexSystemdSocket,
		openGroup: openApexSystemdGroup, uid: readApexSystemdUID,
		killTree: KillApexCgroupTree,
		events:   func(group *os.File) (string, error) { return readCgroupFile(int(group.Fd()), "cgroup.events") },
		check: func(ctx context.Context, process ApexUnitProcess, config ApexSystemdConfig) error {
			return runApexChecks(ctx, process, ApexLifecycleConfig{
				Root: config.Root, Manifest: config.Manifest, Limits: config.Limits, InProcess: config.InProcess,
			}, defaultApexChecks())
		},
	}
	return u, nil
}

func validateApexSystemdConfig(cfg ApexSystemdConfig) error {
	if err := validateLimits(cfg.Limits); err != nil {
		return err
	}
	if cfg.Runtime < time.Second || cfg.Runtime > 59*time.Second || cfg.Runtime%time.Second != 0 {
		return errors.New("runtime maximum must be an integral 1–59 seconds")
	}
	if cfg.Limits.CPUQuotaUS*100%cfg.Limits.CPUPeriodUS != 0 {
		return errors.New("CPU quota must be an exact whole percentage")
	}
	for _, path := range []string{cfg.Root, cfg.SocketDir, cfg.SystemdRun, cfg.Systemctl} {
		if !safeApexSystemdPath(path) {
			return errors.New("systemd paths must be clean absolute paths without special characters")
		}
	}
	found := false
	for _, entry := range cfg.Manifest {
		if entry.Path == apexBootstrap && entry.Executable {
			found = true
		}
	}
	if !found {
		return errors.New("bootstrap executable must be included in the root manifest")
	}
	if cfg.InProcess && (!cfg.loopback() || validateApexInProcessManifest(cfg.Manifest) != nil) {
		return errors.New("in-process adapter requires a complete managed runtime manifest")
	}
	return nil
}

func safeApexSystemdPath(path string) bool {
	if !filepath.IsAbs(path) || path == "/" || filepath.Clean(path) != path || len(path) > 1024 {
		return false
	}
	for _, c := range path {
		if !(c == '/' || c == '-' || c == '_' || c == '.' ||
			c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func openApexSystemdExecutable(path string) (*os.File, error) {
	if err := validateTrustedPath(path, false); err != nil {
		return nil, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err == nil {
		err = checkExecutableMetadata(info)
	}
	if err == nil {
		if _, xerr := unix.Fgetxattr(fd, "security.capability", nil); xerr == nil {
			err = errors.New("manager executable has file capabilities")
		} else if xerr != unix.ENODATA && xerr != unix.EOPNOTSUPP {
			err = xerr
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("unsafe systemd executable: %w", err)
	}
	return file, nil
}

type apexBoundedOutput struct{ data []byte }

func (b *apexBoundedOutput) Write(p []byte) (int, error) {
	if len(b.data)+len(p) > 64<<10 {
		return 0, errors.New("systemd output limit exceeded")
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func (u *ApexSystemdUnit) runCommand(ctx context.Context, which string, args ...string) (string, error) {
	file, name := u.ctlFile, u.cfg.Systemctl
	if which == "run" {
		file, name = u.runFile, u.cfg.SystemdRun
	}
	if file == nil {
		return "", errors.New("systemd manager is closed")
	}
	cmd := exec.CommandContext(ctx, fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), file.Fd()), args...)
	cmd.Args[0] = name
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	cmd.WaitDelay = 250 * time.Millisecond
	var output apexBoundedOutput
	cmd.Stdout, cmd.Stderr = &output, &output
	err := cmd.Run()
	return string(output.data), err
}

func listenApexSystemdSocket(path string) (*net.UnixListener, error) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0666); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return listener, nil
}

func openApexSystemdGroup(name string) (*os.File, error) {
	root, err := unix.Open("/sys/fs/cgroup", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	fd, err := unix.Openat2(root, "system.slice/"+name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "apex-unit-cgroup")
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil || uint64(fs.Type) != uint64(unix.CGROUP2_SUPER_MAGIC) {
		_ = file.Close()
		return nil, errors.New("systemd cgroup v2 unavailable")
	}
	return file, nil
}

func readApexSystemdUID(pid int) (uint32, error) {
	status, err := readApexProc(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) != 4 {
			break
		}
		uid, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil || uid == 0 {
			break
		}
		for _, field := range fields[1:] {
			if field != fields[0] {
				return 0, errors.New("service UID state differs")
			}
		}
		return uint32(uid), nil
	}
	return 0, errors.New("service UID unavailable")
}

func (u *ApexSystemdUnit) startArgs() []string {
	return u.startArgsFor(os.Getpid(), os.Geteuid())
}

func (u *ApexSystemdUnit) startArgsFor(managerPID, managerUID int) []string {
	l := u.cfg.Limits
	families := "AF_UNIX"
	stateMount := "--property=TemporaryFileSystem=/run:rw,nosuid,nodev,noexec,size=512M,mode=0755"
	if u.cfg.loopback() {
		families = "AF_UNIX AF_INET"
		stateMount += " /run/ctrlaltdek:rw,nosuid,nodev,noexec,size=64M,mode=0777"
	}
	stateMount += apexPrivateMounts
	args := []string{
		"--system", "--quiet", "--collect", "--no-ask-password", "--unit=" + u.name, "--service-type=exec",
		"--property=Description=ctrlaltdek-apex:" + u.name,
		"--property=Slice=system.slice",
		"--property=RootDirectory=" + u.cfg.Root,
		"--property=DynamicUser=yes", "--property=PrivateNetwork=yes",
		"--property=PrivateDevices=yes", "--property=PrivateIPC=yes",
		"--property=InaccessiblePaths=" + apexInaccessiblePaths,
		"--property=ProtectKernelTunables=yes", "--property=ProtectKernelModules=yes", "--property=ProtectKernelLogs=yes",
		"--property=ProtectSystem=strict",
		"--property=ProtectHome=yes", "--property=NoNewPrivileges=yes",
		"--property=CapabilityBoundingSet=", "--property=AmbientCapabilities=",
		"--property=RestrictNamespaces=yes", "--property=RestrictAddressFamilies=" + families,
		"--property=SystemCallArchitectures=native", "--property=ProtectControlGroups=yes",
		"--property=RestrictSUIDSGID=yes", "--property=LockPersonality=yes",
		"--property=SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register pidfd_getfd ptrace process_vm_readv process_vm_writev",
		"--property=SystemCallErrorNumber=EPERM",
		"--property=ProtectProc=invisible", "--property=ProcSubset=pid",
		stateMount,
		"--property=BindReadOnlyPaths=" + u.socket + ":/run/ctrlaltdek/supervisor.sock",
		"--property=MemoryMax=" + strconv.FormatInt(l.MemoryBytes, 10),
		"--property=MemorySwapMax=0", "--property=OOMPolicy=kill",
		"--property=CPUQuota=" + strconv.FormatInt(l.CPUQuotaUS*100/l.CPUPeriodUS, 10) + "%",
		"--property=CPUQuotaPeriodSec=" + strconv.FormatInt(l.CPUPeriodUS, 10) + "us",
		"--property=TasksMax=" + strconv.FormatInt(l.PIDs, 10),
		"--property=LimitCORE=0", "--property=LimitNOFILE=4096",
		"--property=RuntimeMaxSec=" + strconv.FormatInt(int64(u.cfg.Runtime/time.Second), 10) + "s",
		"--property=RuntimeRandomizedExtraSec=0", "--property=TimeoutStopSec=5s",
		"--property=Restart=no",
		"--property=KillMode=control-group", "--property=SendSIGKILL=yes",
		"--property=StandardInput=null", "--property=StandardOutput=null", "--property=StandardError=null",
		"/" + apexBootstrap, strconv.Itoa(managerPID), strconv.Itoa(managerUID),
		strconv.FormatInt(int64(u.cfg.Runtime/time.Second), 10),
	}
	if u.cfg.InProcess {
		args = append(args, "--managed-inprocess")
	}
	return args
}

// ValidateApexManagerStart compares a request with the exact unit constructed
// from privileged, installation-owned configuration and the verified peer.
func ValidateApexManagerStart(cfg ApexSystemdConfig, name string, managerPID, managerUID int, args []string) error {
	const prefix, suffix = "ctrlaltdek-apex-", ".service"
	if managerPID <= 1 || managerUID <= 0 || !cfg.ManagedLoopback ||
		!strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
		return errors.New("invalid privileged manager request")
	}
	id := strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix)
	if !validApexInvocation(id) || validateApexSystemdConfig(cfg) != nil {
		return errors.New("invalid privileged manager request")
	}
	unit := &ApexSystemdUnit{cfg: cfg, name: name, socket: filepath.Join(cfg.SocketDir, "cad-"+id+".sock")}
	if !slices.Equal(args, unit.startArgsFor(managerPID, managerUID)) {
		return errors.New("altered privileged manager request")
	}
	return nil
}

// ValidateApexManagerControl accepts only read and cleanup operations on the
// specified reserved unit. The privileged caller must authenticate its peer.
func ValidateApexManagerControl(name string, args []string) error {
	const prefix, suffix = "ctrlaltdek-apex-", ".service"
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) ||
		!validApexInvocation(strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix)) {
		return errors.New("invalid privileged unit")
	}
	base := []string{"--system", "--no-ask-password", "--no-pager"}
	for _, tail := range [][]string{
		{"show", "--property=Version", "--value"},
		{"--all", "show", name, "--property=LoadState,ActiveState,Job,ControlGroup,InvocationID"},
		{"--all", "show", name, "--property=LoadState,ActiveState,MainPID,ControlGroup,RuntimeMaxUSec,RuntimeRandomizedExtraUSec,Description,Type,DynamicUser,Job,InvocationID,Restart,PrivateNetwork,RestrictAddressFamilies"},
		{"--all", "show", name, apexPolicyProperties},
		{"--all", "show", name, apexCollectedProperties},
		{"--all", "show", name, "--property=LoadState,Description,ControlGroup,InvocationID"},
		{"--all", "show", name, "--property=LoadState,ActiveState,MainPID,ControlGroup,Restart,Job,Description,InvocationID"},
		{"kill", "--kill-whom=all", "--signal=KILL", name},
		{"stop", name},
	} {
		if slices.Equal(args, append(slices.Clone(base), tail...)) {
			return nil
		}
	}
	return errors.New("invalid privileged manager control")
}

func parseApexSystemdProperties(value string, required ...string) (map[string]string, error) {
	props := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSuffix(value, "\n"), "\n") {
		name, val, ok := strings.Cut(line, "=")
		if !ok || name == "" {
			return nil, errors.New("invalid systemd property output")
		}
		if _, exists := props[name]; exists {
			return nil, errors.New("duplicate systemd property output")
		}
		props[name] = val
	}
	for _, name := range required {
		if _, ok := props[name]; !ok {
			return nil, fmt.Errorf("systemd property %s unavailable", name)
		}
	}
	return props, nil
}

func validateApexSystemdVersion(value string) error {
	version, _, _ := strings.Cut(strings.TrimSpace(value), ".")
	n, err := strconv.Atoi(version)
	if err != nil || n < 252 {
		return errors.New("system manager does not establish supported runtime expiry")
	}
	return nil
}

func emptyApexJob(value string) bool {
	return value == "" || value == "0" || value == "0 /"
}

func validApexAddressFamilies(value string, loopback bool) bool {
	families := strings.Fields(value)
	if !loopback {
		return len(families) == 1 && families[0] == "AF_UNIX"
	}
	return len(families) == 2 &&
		(families[0] == "AF_UNIX" && families[1] == "AF_INET" ||
			families[0] == "AF_INET" && families[1] == "AF_UNIX")
}

// checkApexUnitPolicy verifies manager-reported restrictions; it does not
// establish mount contents, descriptor isolation, or filter behavior.
func (u *ApexSystemdUnit) checkApexUnitPolicy(ctx context.Context) error {
	output, err := u.ops.run(ctx, "ctl", "--system", "--no-ask-password", "--no-pager",
		"--all", "show", u.name, apexPolicyProperties)
	if err != nil {
		return fmt.Errorf("read unit isolation policy: %w", err)
	}
	required := map[string]string{
		"RootDirectory": u.cfg.Root, "PrivateDevices": "yes", "PrivateIPC": "yes",
		"InaccessiblePaths": apexInaccessiblePaths, "ProtectSystem": "strict",
		"ProtectKernelTunables": "yes", "ProtectKernelModules": "yes", "ProtectKernelLogs": "yes",
		"ProtectHome": "yes", "NoNewPrivileges": "yes", "CapabilityBoundingSet": "",
		"AmbientCapabilities": "", "RestrictNamespaces": "yes", "SystemCallArchitectures": "native",
		"ProtectControlGroups": "yes", "RestrictSUIDSGID": "yes", "LockPersonality": "yes",
		"ProtectProc": "invisible", "ProcSubset": "pid", "TimeoutStopUSec": "5s",
		"KillMode": "control-group", "SendSIGKILL": "yes", "CollectMode": "inactive-or-failed",
	}
	properties, err := parseApexSystemdProperties(output)
	if err != nil || len(properties) != len(required) {
		return errors.Join(errors.New("unit isolation policy unavailable"), err)
	}
	for name, want := range required {
		if got, ok := properties[name]; !ok || got != want {
			return fmt.Errorf("unit isolation policy %s unavailable or mismatched", name)
		}
	}
	return nil
}

// Start submits one credential-free, Unix-only unit with a finite runtime.
// A submitted job with any uncertain result is reported as unknown, even if
// a later stop succeeds. No capability handoff occurs here.
func (u *ApexSystemdUnit) Start(ctx context.Context) (ApexUnitProcess, error) {
	if ctx == nil || ctx.Err() != nil {
		return ApexUnitProcess{}, errors.New("active start context required")
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return ApexUnitProcess{}, errors.New("start deadline required")
	}
	u.mu.Lock()
	if u.attempted {
		u.mu.Unlock()
		return ApexUnitProcess{}, errors.New("unit start already attempted")
	}
	u.attempted = true
	u.mu.Unlock()
	version, err := u.ops.run(ctx, "ctl", "--system", "--no-ask-password", "--no-pager",
		"show", "--property=Version", "--value")
	if err != nil {
		return ApexUnitProcess{}, fmt.Errorf("system manager unavailable: %w", err)
	}
	if err := validateApexSystemdVersion(version); err != nil {
		return ApexUnitProcess{}, err
	}
	reservation, err := u.ops.run(ctx, "ctl", "--system", "--no-ask-password", "--no-pager", "--all", "show", u.name,
		"--property=LoadState,ActiveState,Job,ControlGroup,InvocationID")
	if err != nil {
		return ApexUnitProcess{}, fmt.Errorf("check reserved unit name: %w", err)
	}
	props, err := parseApexSystemdProperties(reservation, "LoadState", "ActiveState", "Job", "ControlGroup", "InvocationID")
	if err != nil || props["LoadState"] != "not-found" || props["ActiveState"] != "inactive" ||
		!emptyApexJob(props["Job"]) || props["ControlGroup"] != "" || props["InvocationID"] != "" {
		return ApexUnitProcess{}, errors.Join(errors.New("transient unit name is not available"), err)
	}
	if err := ctx.Err(); err != nil {
		return ApexUnitProcess{}, err
	}
	listener, err := u.ops.listen(u.socket)
	if err != nil {
		return ApexUnitProcess{}, fmt.Errorf("listen for supervisor: %w", err)
	}
	defer listener.Close()
	stopListener := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopListener()
	if err := listener.SetDeadline(deadline); err != nil {
		return ApexUnitProcess{}, err
	}
	if err := ctx.Err(); err != nil {
		return ApexUnitProcess{}, err
	}
	u.mu.Lock()
	u.issued, u.uncertain = true, true
	u.mu.Unlock()
	if _, err := u.ops.run(ctx, "run", u.startArgs()...); err != nil {
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, err)
	}
	if err := ctx.Err(); err != nil {
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, err)
	}
	show, err := u.ops.run(ctx, "ctl", "--system", "--no-ask-password", "--no-pager", "--all", "show", u.name,
		"--property=LoadState,ActiveState,MainPID,ControlGroup,RuntimeMaxUSec,RuntimeRandomizedExtraUSec,Description,Type,DynamicUser,Job,InvocationID,Restart,PrivateNetwork,RestrictAddressFamilies")
	if err != nil {
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, err)
	}
	props, err = parseApexSystemdProperties(show, "LoadState", "ActiveState", "MainPID", "ControlGroup",
		"RuntimeMaxUSec", "RuntimeRandomizedExtraUSec", "Description", "Type", "DynamicUser", "Job",
		"InvocationID", "Restart", "PrivateNetwork", "RestrictAddressFamilies")
	if err != nil {
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, err)
	}
	pid, pidErr := strconv.Atoi(props["MainPID"])
	if pidErr != nil || pid <= 1 || props["LoadState"] != "loaded" || props["ActiveState"] != "active" ||
		props["ControlGroup"] != "/system.slice/"+u.name || props["Description"] != "ctrlaltdek-apex:"+u.name ||
		props["RuntimeMaxUSec"] != strconv.FormatInt(int64(u.cfg.Runtime/time.Second), 10)+"s" ||
		(props["RuntimeRandomizedExtraUSec"] != "0" && props["RuntimeRandomizedExtraUSec"] != "0s") ||
		props["Restart"] != "no" || props["PrivateNetwork"] != "yes" ||
		!validApexAddressFamilies(props["RestrictAddressFamilies"], u.cfg.loopback()) ||
		props["Type"] != "exec" || props["DynamicUser"] != "yes" || !emptyApexJob(props["Job"]) ||
		!validApexInvocation(props["InvocationID"]) {
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, errors.New("unit startup or expiry not confirmed"))
	}
	if err := u.checkApexUnitPolicy(ctx); err != nil {
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, err)
	}
	u.mu.Lock()
	u.invocation = props["InvocationID"]
	u.mu.Unlock()
	group, err := u.ops.openGroup(u.name)
	if err != nil {
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, err)
	}
	u.mu.Lock()
	u.group = group
	u.mu.Unlock()
	uid, err := u.ops.uid(pid)
	if err != nil || uid == 0 {
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, errors.New("supervisor UID unavailable"))
	}
	control, err := listener.AcceptUnix()
	if err != nil {
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, err)
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		_ = control.Close()
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, err)
	}
	err = validateApexChannelPeer(control, pidfd, pid, uid)
	_ = unix.Close(pidfd)
	if err != nil || ctx.Err() != nil {
		_ = control.Close()
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, err, ctx.Err())
	}
	fd, err := unix.FcntlInt(group.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		_ = control.Close()
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, err)
	}
	process := ApexUnitProcess{PID: pid, UID: uid, Control: control, Cgroup: os.NewFile(uintptr(fd), "apex-unit")}
	if u.ops.check == nil {
		_ = control.Close()
		_ = process.Cgroup.Close()
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, errors.New("independent checks unavailable"))
	}
	if err := u.ops.check(ctx, process, u.cfg); err != nil {
		_ = control.Close()
		_ = process.Cgroup.Close()
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, err)
	}
	if err := ctx.Err(); err != nil {
		_ = control.Close()
		_ = process.Cgroup.Close()
		return ApexUnitProcess{}, errors.Join(ErrApexStartUnknown, err)
	}
	u.mu.Lock()
	u.uncertain = false
	u.mu.Unlock()
	return process, nil
}

func (u *ApexSystemdUnit) cleanupState() (bool, bool, *os.File) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.issued, u.uncertain, u.group
}

func (u *ApexSystemdUnit) markUnknown(err error) error {
	u.mu.Lock()
	u.uncertain = true
	u.treeEmpty = false
	u.mu.Unlock()
	return errors.Join(ErrApexStartUnknown, err)
}

func validApexInvocation(id string) bool {
	if len(id) != 32 || id == strings.Repeat("0", 32) || strings.ToLower(id) != id {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func (u *ApexSystemdUnit) verifyCleanupOwner(ctx context.Context) error {
	show, err := u.ops.run(ctx, "ctl", "--system", "--no-ask-password", "--no-pager", "--all", "show", u.name,
		"--property=LoadState,Description,ControlGroup,InvocationID")
	if err != nil {
		return errors.Join(ErrApexStartUnknown, err)
	}
	props, err := parseApexSystemdProperties(show, "LoadState", "Description", "ControlGroup", "InvocationID")
	if err != nil || props["LoadState"] != "loaded" || props["Description"] != "ctrlaltdek-apex:"+u.name ||
		props["ControlGroup"] != "/system.slice/"+u.name || !validApexInvocation(props["InvocationID"]) {
		return errors.Join(ErrApexStartUnknown, errors.New("unit cleanup ownership not verified"), err)
	}
	u.mu.Lock()
	invocation := u.invocation
	u.mu.Unlock()
	if invocation != "" && invocation != props["InvocationID"] {
		return errors.Join(ErrApexStartUnknown, errors.New("unit invocation changed"))
	}
	return nil
}

func (u *ApexSystemdUnit) KillTree(ctx context.Context) error {
	issued, uncertain, group := u.cleanupState()
	if !issued {
		return nil
	}
	if err := u.verifyCleanupOwner(ctx); err != nil {
		if !uncertain {
			collected, checkErr := u.confirmCollected(ctx, group)
			if collected && checkErr == nil {
				u.mu.Lock()
				u.treeEmpty = true
				u.mu.Unlock()
				return nil
			}
			err = errors.Join(err, checkErr)
		}
		return u.markUnknown(err)
	}
	if group == nil {
		var err error
		group, err = u.ops.openGroup(u.name)
		if err != nil {
			return u.markUnknown(err)
		}
		u.mu.Lock()
		u.group = group
		u.mu.Unlock()
	}
	killTree := u.ops.killTree
	if killTree == nil {
		killTree = KillApexCgroupTree
	}
	err := killTree(ctx, group)
	if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		err = u.killTreeThroughSystemd(ctx, group)
	}
	if uncertain || err != nil {
		return u.markUnknown(err)
	}
	u.mu.Lock()
	// KillTree verifies the pinned cgroup is empty or has been removed.
	u.treeEmpty = true
	u.mu.Unlock()
	return nil
}

// A collected unit is accepted only after a confirmed start and removal of
// the pinned cgroup; a merely absent name cannot resolve an uncertain start.
func (u *ApexSystemdUnit) confirmCollected(ctx context.Context, group *os.File) (bool, error) {
	u.mu.Lock()
	invocation, uncertain := u.invocation, u.uncertain
	u.mu.Unlock()
	if uncertain || !validApexInvocation(invocation) || !removedApexSystemdGroup(group, u.name) {
		return false, nil
	}
	show, err := u.ops.run(ctx, "ctl", "--system", "--no-ask-password", "--no-pager", "--all", "show", u.name,
		apexCollectedProperties)
	if err != nil {
		return false, err
	}
	return validateApexCollectedState(show)
}

func validateApexCollectedState(show string) (bool, error) {
	p, err := parseApexSystemdProperties(show, "LoadState", "ActiveState", "MainPID", "ControlGroup", "Job", "InvocationID")
	if err != nil {
		return false, err
	}
	return p["LoadState"] == "not-found" && p["ActiveState"] == "inactive" && p["MainPID"] == "0" &&
		p["ControlGroup"] == "" && emptyApexJob(p["Job"]) && p["InvocationID"] == "", nil
}

func (u *ApexSystemdUnit) killTreeThroughSystemd(ctx context.Context, group *os.File) error {
	if err := u.verifyCleanupOwner(ctx); err != nil {
		return err
	}
	readEvents := u.ops.events
	if readEvents == nil {
		readEvents = func(group *os.File) (string, error) {
			return readCgroupFile(int(group.Fd()), "cgroup.events")
		}
	}
	return killAndWaitApexTree(ctx, func() error {
		_, err := u.ops.run(ctx, "ctl", "--system", "--no-ask-password", "--no-pager",
			"kill", "--kill-whom=all", "--signal=KILL", u.name)
		return err
	}, func() (string, error) { return readEvents(group) }, func() bool {
		return removedApexSystemdGroup(group, u.name)
	})
}

// A pinned cgroup v2 directory marked deleted by procfs cannot contain live
// processes or child cgroups; Linux permits removal only after both are gone.
func removedApexSystemdGroup(group *os.File, name string) bool {
	if group == nil {
		return false
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(int(group.Fd()), &fs) != nil || uint64(fs.Type) != uint64(unix.CGROUP2_SUPER_MAGIC) {
		return false
	}
	target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", group.Fd()))
	return err == nil && target == "/sys/fs/cgroup/system.slice/"+name+" (deleted)"
}

func (u *ApexSystemdUnit) Stop(ctx context.Context) error {
	issued, uncertain, group := u.cleanupState()
	if !issued {
		return nil
	}
	if err := u.verifyStopTarget(ctx, uncertain); err != nil {
		if collected, checkErr := u.confirmCollected(ctx, group); collected && checkErr == nil {
			return nil
		}
		return u.markUnknown(err)
	}
	_, err := u.ops.run(ctx, "ctl", "--system", "--no-ask-password", "--no-pager", "stop", u.name)
	if err != nil {
		if collected, checkErr := u.confirmCollected(ctx, group); collected && checkErr == nil {
			return nil
		}
		return u.markUnknown(err)
	}
	return err
}

func (u *ApexSystemdUnit) verifyStopTarget(ctx context.Context, uncertain bool) error {
	show, err := u.ops.run(ctx, "ctl", "--system", "--no-ask-password", "--no-pager", "--all", "show", u.name,
		"--property=LoadState,Description,ControlGroup,InvocationID")
	if err != nil {
		return errors.Join(ErrApexStartUnknown, err)
	}
	props, err := parseApexSystemdProperties(show, "LoadState", "Description", "ControlGroup", "InvocationID")
	if err != nil {
		return errors.Join(ErrApexStartUnknown, err)
	}
	if uncertain && props["LoadState"] == "not-found" && props["ControlGroup"] == "" && props["InvocationID"] == "" {
		return nil
	}
	if props["LoadState"] != "loaded" || props["Description"] != "ctrlaltdek-apex:"+u.name ||
		!validApexInvocation(props["InvocationID"]) {
		return errors.Join(ErrApexStartUnknown, errors.New("unit stop target not verified"))
	}
	u.mu.Lock()
	invocation := u.invocation
	u.mu.Unlock()
	if invocation != "" && invocation != props["InvocationID"] {
		return errors.Join(ErrApexStartUnknown, errors.New("unit invocation changed"))
	}
	return nil
}

func (u *ApexSystemdUnit) WaitEmpty(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("active cleanup context required")
	}
	issued, uncertain, group := u.cleanupState()
	if !issued {
		return nil
	}
	if uncertain || group == nil {
		return ErrApexStartUnknown
	}
	u.mu.Lock()
	empty := u.treeEmpty
	u.mu.Unlock()
	if empty {
		return nil
	}
	events, err := readCgroupFile(int(group.Fd()), "cgroup.events")
	if err != nil {
		return u.markUnknown(err)
	}
	populated, err := parseApexTreePopulated(events)
	if err != nil || populated || ctx.Err() != nil {
		return u.markUnknown(errors.Join(errors.New("unit cgroup is not verified empty"), err, ctx.Err()))
	}
	return nil
}

func (u *ApexSystemdUnit) Wait(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("active cleanup context required")
	}
	issued, uncertain, group := u.cleanupState()
	if !issued {
		return nil
	}
	if uncertain {
		return ErrApexStartUnknown
	}
	show, err := u.ops.run(ctx, "ctl", "--system", "--no-ask-password", "--no-pager", "--all", "show", u.name,
		"--property=LoadState,ActiveState,MainPID,ControlGroup,Restart,Job,Description,InvocationID")
	if err != nil {
		return u.markUnknown(err)
	}
	props, err := parseApexSystemdProperties(show, "LoadState", "ActiveState", "MainPID", "ControlGroup", "Restart", "Job", "Description", "InvocationID")
	if err == nil && props["LoadState"] == "not-found" {
		if collected, checkErr := u.confirmCollected(ctx, group); collected && checkErr == nil {
			return u.WaitEmpty(ctx)
		}
	}
	u.mu.Lock()
	invocation := u.invocation
	u.mu.Unlock()
	if err != nil || props["LoadState"] != "loaded" || props["Description"] != "ctrlaltdek-apex:"+u.name ||
		!validApexInvocation(invocation) || props["InvocationID"] != invocation ||
		(props["ActiveState"] != "inactive" && props["ActiveState"] != "failed") ||
		props["MainPID"] != "0" || props["Restart"] != "no" ||
		(props["ControlGroup"] != "" && props["ControlGroup"] != "/system.slice/"+u.name) ||
		!emptyApexJob(props["Job"]) || ctx.Err() != nil {
		return u.markUnknown(errors.Join(errors.New("systemd unit not verified stopped"), err, ctx.Err()))
	}
	return u.WaitEmpty(ctx)
}

// Close releases local handles; callers must finish lifecycle cleanup first.
func (u *ApexSystemdUnit) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	var errs []error
	for _, file := range []*os.File{u.group, u.runFile, u.ctlFile} {
		if file != nil {
			errs = append(errs, file.Close())
		}
	}
	u.group, u.runFile, u.ctlFile = nil, nil, nil
	return errors.Join(errs...)
}

var _ io.Writer = (*apexBoundedOutput)(nil)
var _ ApexTransientUnit = (*ApexSystemdUnit)(nil)

// checkApexSocketDir reports why the socket directory is refused. The path,
// numeric owner and mode are not secret and are what an operator must fix.
func checkApexSocketDir(path string) error {
	dir, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("socket directory %s is unavailable: %w", path, err)
	}
	uid := uint32(os.Geteuid())
	if !dir.IsDir() {
		return fmt.Errorf("socket directory %s is not a directory", path)
	}
	if !ownedBy(dir, uid) {
		owner, _ := fileUID(dir)
		return fmt.Errorf("socket directory %s must be owned by the service user (uid %d), found uid %d", path, uid, owner)
	}
	if dir.Mode().Perm()&0001 == 0 {
		return fmt.Errorf("socket directory %s must be searchable by the dynamic service user, found mode %04o", path, dir.Mode().Perm())
	}
	return nil
}
