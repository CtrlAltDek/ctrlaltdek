//go:build linux

package launcher

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestBuildArgsEstablishesSandboxBeforeRuntimeExec(t *testing.T) {
	cfg := Config{
		RuntimeRoot:   "/opt/ctrlaltdek/rootfs",
		RuntimeBinary: "usr/bin/adapter",
	}
	args := buildArgs(cfg, "4", "5", "--mode", "inert")
	separator := indexOf(args, "--")
	if separator < 0 {
		t.Fatal("missing command separator")
	}
	for _, required := range []string{
		"--unshare-user",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--unshare-net",
		"--die-with-parent",
		"--new-session",
		"--cap-drop",
		"--seccomp",
		"--ro-bind-fd",
		"--dir",
		"--tmpfs",
		"--dev",
		"--proc",
		"--clearenv",
	} {
		if indexOf(args[:separator], required) < 0 {
			t.Errorf("sandbox argument %q is missing before runtime exec", required)
		}
	}
	if indexOf(args[:separator], "--share-net") >= 0 {
		t.Fatal("network namespace is explicitly shared")
	}
	if indexOf(args[:separator], "--bind") >= 0 {
		t.Fatal("sandbox exposes a writable host bind mount")
	}
	if !hasSequence(args[:separator], "--cap-drop", "ALL") {
		t.Fatal("sandbox does not drop all capabilities")
	}
	wantCommand := []string{"/usr/bin/adapter", "--mode", "inert"}
	if !equalStrings(args[separator+1:], wantCommand) {
		t.Fatalf("runtime command = %q; want %q", args[separator+1:], wantCommand)
	}
	if !hasSequence(args, "--ro-bind-fd", "4", "/") ||
		!hasSequence(args, "--tmpfs", "/run") ||
		!hasSequence(args, "--tmpfs", "/sys") ||
		!hasSequence(args, "--dir", stateMount) ||
		!hasSequence(args, "--dir", stateMount+"/config") {
		t.Fatalf("filesystem mounts do not match private-root/volatile-state contract: %q", args)
	}
}

func TestBuildArgsPassesOnlyExplicitBrokerSocket(t *testing.T) {
	cfg := Config{
		BubblewrapPath: "/usr/bin/bwrap",
		RuntimeRoot:    "/opt/runtime",
		RuntimeBinary:  "bin/adapter",
		ControlSocket:  &os.File{},
	}
	bubblewrapFile, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer bubblewrapFile.Close()
	runtimeRootFile := &os.File{}
	filter := &os.File{}
	cmd := newCommand(cfg, 17, bubblewrapFile, runtimeRootFile, filter)
	if len(cmd.ExtraFiles) != 3 || cmd.ExtraFiles[0] != cfg.ControlSocket ||
		cmd.ExtraFiles[1] != runtimeRootFile || cmd.ExtraFiles[2] != filter {
		t.Fatalf("command descriptor order = %v; want socket, pinned rootfs, filter", cmd.ExtraFiles)
	}
	if cmd.Path != fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), bubblewrapFile.Fd()) || cmd.Args[0] != cfg.BubblewrapPath {
		t.Fatalf("bubblewrap is not executed through its pinned fd: path=%q argv0=%q", cmd.Path, cmd.Args[0])
	}
	args := buildArgs(cfg, "4", "5")
	if !hasSequence(args, "--setenv", "CTRLALTDEK_IPC_FD", "3") {
		t.Fatalf("missing fixed child IPC descriptor contract: %q", args)
	}
	cfg.ControlSocket = nil
	args = buildArgs(cfg, "3", "4")
	if indexOf(args, "CTRLALTDEK_IPC_FD") >= 0 {
		t.Fatalf("unexpected inherited IPC descriptor: %q", args)
	}
}

func TestCredentialSocketIsDistinctAndPassedAsFD4(t *testing.T) {
	first, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	control, credential := os.NewFile(uintptr(first[0]), "control"), os.NewFile(uintptr(second[0]), "credential")
	defer control.Close()
	defer credential.Close()
	defer unix.Close(first[1])
	defer unix.Close(second[1])
	if err := validateSockets(control, credential); err != nil {
		t.Fatal(err)
	}
	if validateSockets(control, control) == nil || validateSockets(nil, credential) == nil {
		t.Fatal("duplicate or unpaired credential endpoint accepted")
	}
	bwrap, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer bwrap.Close()
	root, filter := &os.File{}, &os.File{}
	cfg := Config{ControlSocket: control, CredentialSocket: credential, RuntimeBinary: "bin/adapter"}
	cmd := newCommand(cfg, 1, bwrap, root, filter)
	if len(cmd.ExtraFiles) != 4 || cmd.ExtraFiles[0] != control || cmd.ExtraFiles[1] != credential ||
		cmd.ExtraFiles[2] != root || cmd.ExtraFiles[3] != filter ||
		!hasSequence(cmd.Args, "--ro-bind-fd", "5", "/") || !hasSequence(cmd.Args, "--seccomp", "6") {
		t.Fatal("credential socket or setup descriptors assigned incorrectly")
	}
}

func TestCommandDoesNotInheritAmbientEnvironmentOrDescriptors(t *testing.T) {
	cfg := Config{
		BubblewrapPath: "/usr/bin/bwrap",
		RuntimeRoot:    "/opt/runtime",
		RuntimeBinary:  "bin/adapter",
	}
	bubblewrapFile, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer bubblewrapFile.Close()
	cmd := newCommand(cfg, 17, bubblewrapFile, &os.File{}, &os.File{})
	if len(cmd.Env) != 0 {
		t.Fatalf("wrapper environment = %q; want no inherited variables", cmd.Env)
	}
	if len(cmd.ExtraFiles) != 2 || cmd.Path != fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), bubblewrapFile.Fd()) ||
		!hasSequence(cmd.Args, "--ro-bind-fd", "3", "/") ||
		!hasSequence(cmd.Args, "--seccomp", "4") {
		t.Fatalf("pinned wrapper/rootfs descriptors are not wired: path=%q extras=%d args=%q", cmd.Path, len(cmd.ExtraFiles), cmd.Args)
	}
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.UseCgroupFD || cmd.SysProcAttr.CgroupFD != 17 {
		t.Fatalf("process is not attached to its cgroup before exec: %#v", cmd.SysProcAttr)
	}
	if cmd.SysProcAttr.Pdeathsig != syscall.SIGKILL {
		t.Fatalf("parent-death signal = %v; want SIGKILL", cmd.SysProcAttr.Pdeathsig)
	}
	if indexOf(cmd.Args, "PATH") >= 0 {
		t.Fatal("runtime environment still contains an ambient PATH")
	}
	if cmd.Stdin != nil || cmd.Stdout == nil || cmd.Stderr == nil {
		t.Fatal("standard streams are not isolated from ambient process descriptors")
	}
}

func TestLimitsRejectUnboundedAndInvalidValues(t *testing.T) {
	tests := []struct {
		name   string
		limits Limits
	}{
		{"zero memory", Limits{CPUQuotaUS: 100000, CPUPeriodUS: 100000, PIDs: 32}},
		{"unbounded CPU", Limits{MemoryBytes: 64 << 20, CPUPeriodUS: 100000, PIDs: 32}},
		{"zero pids", Limits{MemoryBytes: 64 << 20, CPUQuotaUS: 100000, CPUPeriodUS: 100000}},
		{"excessive pids", Limits{MemoryBytes: 64 << 20, CPUQuotaUS: 100000, CPUPeriodUS: 100000, PIDs: 65537}},
		{"excessive CPU", Limits{MemoryBytes: 64 << 20, CPUQuotaUS: 1025_00000, CPUPeriodUS: 100000, PIDs: 32}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateLimits(test.limits); err == nil {
				t.Fatal("invalid or unbounded limits were accepted")
			}
		})
	}
	if err := validateLimits(Limits{MemoryBytes: 64 << 20, CPUQuotaUS: 100000, CPUPeriodUS: 100000, PIDs: 32}); err != nil {
		t.Fatalf("valid finite limits rejected: %v", err)
	}
}

func TestInheritedRlimitsRequireNoCoreDumpAndBoundedFDs(t *testing.T) {
	tests := []struct {
		name   string
		core   unix.Rlimit
		nofile unix.Rlimit
	}{
		{"core soft enabled", unix.Rlimit{Cur: 1, Max: 1}, unix.Rlimit{Cur: 256, Max: 1024}},
		{"core hard enabled", unix.Rlimit{Cur: 0, Max: 1}, unix.Rlimit{Cur: 256, Max: 1024}},
		{"unbounded descriptors", unix.Rlimit{Cur: 0, Max: 0}, unix.Rlimit{Cur: 256, Max: unix.RLIM_INFINITY}},
		{"too many descriptors", unix.Rlimit{Cur: 0, Max: 0}, unix.Rlimit{Cur: 256, Max: 4097}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateInheritedLimits(test.core, test.nofile); err == nil {
				t.Fatal("unsafe inherited resource limits were accepted")
			}
		})
	}
	if err := validateInheritedLimits(unix.Rlimit{}, unix.Rlimit{Cur: 256, Max: 4096}); err != nil {
		t.Fatalf("valid inherited limits rejected: %v", err)
	}
}

func TestCapabilityStatusMustBeCompleteAndEmpty(t *testing.T) {
	status := "CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n"
	if err := validateCapabilityStatus(status); err != nil {
		t.Fatalf("empty capability state rejected: %v", err)
	}
	if err := validateCapabilityStatus(status + "CapEff:\t0000000000000001\n"); err == nil {
		t.Fatal("nonzero effective capability accepted")
	}
	if err := validateCapabilityStatus("CapEff:\t0000000000000000\n"); err == nil {
		t.Fatal("incomplete capability state accepted")
	}
}

func TestValidateArgumentsRejectsNULAndOversize(t *testing.T) {
	for _, args := range [][]string{
		{"--bad\x00arg"},
		{strings.Repeat("x", 4097)},
	} {
		if err := validateArguments(args); err == nil {
			t.Fatalf("invalid arguments accepted: %q", args)
		}
	}
	if err := validateArguments([]string{"--mode", "fixture"}); err != nil {
		t.Fatalf("valid startup flags rejected: %v", err)
	}
}

func TestRuntimePathMustStayInsideRoot(t *testing.T) {
	for _, path := range []string{"/usr/bin/copilot", "../copilot", "bin/../../copilot"} {
		cfg := Config{RuntimeBinary: path}
		if err := validateRuntimeBinaryPath(cfg.RuntimeBinary); err == nil {
			t.Fatalf("unsafe runtime path accepted: %q", path)
		}
	}
	if err := validateRuntimeBinaryPath("usr/bin/copilot"); err != nil {
		t.Fatalf("valid root-relative path rejected: %v", err)
	}
}

func TestParsePopulatedFailsClosedOnUnknownState(t *testing.T) {
	for _, value := range []string{"", "populated 2\n", "frozen 0\n"} {
		if _, err := parsePopulated(value); err == nil {
			t.Fatalf("invalid cgroup.events accepted: %q", value)
		}
	}
	populated, err := parsePopulated("populated 0\n")
	if err != nil || populated {
		t.Fatalf("empty cgroup state parsed as populated=%v, err=%v", populated, err)
	}
}

func indexOf(values []string, value string) int {
	for i, entry := range values {
		if entry == value {
			return i
		}
	}
	return -1
}

func hasSequence(values []string, sequence ...string) bool {
	for i := 0; i+len(sequence) <= len(values); i++ {
		match := true
		for j := range sequence {
			if values[i+j] != sequence[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
