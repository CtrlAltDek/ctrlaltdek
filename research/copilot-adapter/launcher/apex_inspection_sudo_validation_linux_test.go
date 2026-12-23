//go:build linux && cad_synthetic_apex

package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSyntheticPrivilegedInspectionRechecksUnit(t *testing.T) {
	dir := t.TempDir()
	group, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer group.Close()
	pidfd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Skipf("pidfd unavailable: %v", err)
	}
	defer unix.Close(pidfd)
	u := testApexSystemdUnit()
	u.cfg.syntheticLoopback = true
	u.invocation = "0123456789abcdef0123456789abcdef"
	shownPID := strconv.Itoa(os.Getpid())
	shownInvocation := u.invocation
	calls := 0
	u.ops.openGroup = func(name string) (*os.File, error) {
		if name != u.name {
			return nil, errors.New("wrong unit")
		}
		return os.Open(dir)
	}
	u.ops.run = func(_ context.Context, which string, args ...string) (string, error) {
		if which != "ctl" || !validSyntheticSystemctlArgs(u.name, args) {
			return "", errors.New("unexpected manager invocation")
		}
		return fmt.Sprintf("LoadState=loaded\nActiveState=active\nMainPID=%s\nControlGroup=/system.slice/%s\nDescription=ctrlaltdek-apex:%s\nDynamicUser=yes\nJob=\nInvocationID=%s\nPrivateNetwork=yes\nRestrictAddressFamilies=AF_INET AF_UNIX\n",
			shownPID, u.name, u.name, shownInvocation), nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	owner := &syntheticSudoInspector{unit: u, execute: func(context.Context, ApexUnitProcess) error {
		calls++
		return nil
	}}
	i := &syntheticSudoInspection{owner: owner, ctx: ctx, pidfd: pidfd,
		process: ApexUnitProcess{PID: os.Getpid(), UID: 12345, Cgroup: group}}
	if err := i.Check(); err != nil || calls != 1 {
		t.Fatalf("valid inspection failed: %v", err)
	}
	owner.execute = func(context.Context, ApexUnitProcess) error {
		shownPID = "999999"
		return nil
	}
	if err := i.Check(); err == nil {
		t.Fatal("changed PID accepted after privileged check")
	}
	shownPID = strconv.Itoa(os.Getpid())
	owner.execute = func(context.Context, ApexUnitProcess) error {
		shownInvocation = strings.Repeat("a", 32)
		return nil
	}
	if err := i.Check(); err == nil {
		t.Fatal("changed invocation accepted after privileged check")
	}
	shownInvocation = u.invocation
	u.ops.openGroup = func(string) (*os.File, error) { return os.Open(t.TempDir()) }
	if err := i.Check(); err == nil {
		t.Fatal("different cgroup accepted")
	}
	u.ops.openGroup = func(string) (*os.File, error) { return os.Open(dir) }
	owner.execute = func(context.Context, ApexUnitProcess) error { return errors.New("failed") }
	if err := i.Check(); err == nil {
		t.Fatal("failed privileged check accepted")
	}
	i.ctx = context.Background()
	if err := i.Check(); err == nil {
		t.Fatal("unbounded inspection accepted")
	}
}

func TestSyntheticPrivilegedInspectionRequiresOptIn(t *testing.T) {
	u := testApexSystemdUnit()
	u.cfg.syntheticLoopback = true
	for _, value := range []string{"", "true", "0"} {
		if _, err := configureSyntheticSudoInspection(u, value, "/opt/test", strings.Repeat("a", 64),
			"/opt/manifest", strings.Repeat("b", 64)); err == nil {
			t.Fatalf("invalid opt-in %q accepted", value)
		}
	}
}

func TestSyntheticPrivilegedInspectionArgs(t *testing.T) {
	file, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	u := testApexSystemdUnit()
	s := &syntheticSudoInspector{unit: u, executable: file, manifest: "/opt/manifest", manifestDigest: strings.Repeat("a", 64)}
	process := ApexUnitProcess{PID: 123, UID: 456}
	want := []string{"-n", "--", fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), file.Fd()),
		u.name, "123", "456", strconv.Itoa(os.Getpid()), u.cfg.Root, s.manifest, s.manifestDigest}
	if got := s.args(process); !slices.Equal(got, want) {
		t.Fatalf("unexpected helper arguments: %q", got)
	}
}
