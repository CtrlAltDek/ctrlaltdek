//go:build linux

package launcher

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type fakeApexUnit struct {
	mu      sync.Mutex
	steps   []string
	process ApexUnitProcess
	fail    map[string]error
	onStart func()
}

func (u *fakeApexUnit) record(step string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.steps = append(u.steps, step)
	return u.fail[step]
}

func (u *fakeApexUnit) Start(context.Context) (ApexUnitProcess, error) {
	err := u.record("start")
	if u.onStart != nil {
		u.onStart()
	}
	return u.process, err
}
func (u *fakeApexUnit) Stop(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return u.record("stop")
}
func (u *fakeApexUnit) KillTree(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if u.process.Cgroup != nil {
		if _, err := u.process.Cgroup.Stat(); err != nil {
			return err
		}
	}
	return u.record("kill")
}
func (u *fakeApexUnit) WaitEmpty(context.Context) error { return u.record("empty") }
func (u *fakeApexUnit) Wait(context.Context) error      { return u.record("wait") }

type fakeApexInspection struct {
	unit *fakeApexUnit
	err  error
}

func (i *fakeApexInspection) Check() error {
	_ = i.unit.record("check")
	return i.err
}
func (i *fakeApexInspection) Close() error { return i.unit.record("close") }

type timedApexInspection struct{ closed chan struct{} }

func (i *timedApexInspection) Check() error { return nil }
func (i *timedApexInspection) Close() error {
	close(i.closed)
	return nil
}

func apexTestSocketPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var result [2]*net.UnixConn
	for i, fd := range fds {
		file := os.NewFile(uintptr(fd), "synthetic-control")
		conn, err := net.FileConn(file)
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		result[i] = conn.(*net.UnixConn)
	}
	return result[0], result[1]
}

func TestApexLifecycleCleansUpEveryPath(t *testing.T) {
	sentinel := errors.New("synthetic failure")
	for _, test := range []struct {
		name, fail string
		wantErr    bool
	}{
		{"success", "", false},
		{"partial start", "start", true},
		{"inspection", "inspect", true},
		{"channel", "peer", true},
		{"recheck", "check", true},
		{"stop", "stop", true},
		{"kill", "kill", true},
		{"empty", "empty", true},
		{"wait", "wait", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			control, peer := apexTestSocketPair(t)
			defer peer.Close()
			group, err := os.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			unit := &fakeApexUnit{
				process: ApexUnitProcess{PID: os.Getpid(), UID: 1234, Control: control, Cgroup: group},
				fail:    map[string]error{test.fail: sentinel},
			}
			checks := apexLifecycleChecks{
				inspect: func(_ ApexUnitProcess, _ ApexLifecycleConfig) (apexInspection, error) {
					if err := unit.record("inspect"); err != nil {
						return nil, err
					}
					return &fakeApexInspection{unit: unit, err: unit.fail["check"]}, nil
				},
				peer: func(_ *net.UnixConn, _ apexInspection) error { return unit.record("peer") },
			}
			err = runApexLifecycle(context.Background(), unit, ApexLifecycleConfig{
				StartupTimeout: time.Second, CleanupTimeout: time.Second,
			}, checks)
			if test.wantErr != errors.Is(err, sentinel) {
				t.Fatalf("error = %v", err)
			}
			if got := strings.Join(unit.steps[len(unit.steps)-4:], ","); got != "kill,stop,empty,wait" {
				t.Fatalf("cleanup sequence = %q", got)
			}
			if _, err := group.Stat(); err == nil {
				t.Fatal("cgroup handle not closed")
			}
			if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var data [1]byte
			if n, err := peer.Read(data[:]); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("unexpected capability or control data: n=%d err=%v", n, err)
			}
		})
	}
}

func TestApexLifecycleActionRequiresSuccessfulCheck(t *testing.T) {
	control, peer := apexTestSocketPair(t)
	defer peer.Close()
	group, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("check failed")
	unit := &fakeApexUnit{process: ApexUnitProcess{
		PID: os.Getpid(), UID: 1234, Control: control, Cgroup: group,
	}}
	checks := apexLifecycleChecks{
		inspect: func(ApexUnitProcess, ApexLifecycleConfig) (apexInspection, error) {
			return &fakeApexInspection{unit: unit, err: sentinel}, nil
		},
		peer: func(*net.UnixConn, apexInspection) error { return nil },
	}
	err = runApexLifecycleAction(context.Background(), unit, ApexLifecycleConfig{
		StartupTimeout: time.Second, CleanupTimeout: time.Second,
	}, checks, func(context.Context, ApexUnitProcess) error {
		t.Error("action ran despite failed inspection")
		return nil
	})
	if !errors.Is(err, sentinel) || strings.Join(unit.steps[len(unit.steps)-4:], ",") != "kill,stop,empty,wait" {
		t.Fatalf("failed inspection or cleanup: %v %v", err, unit.steps)
	}
}

func TestApexLifecycleReportsActionAndManagerCleanupFailures(t *testing.T) {
	control, peer := apexTestSocketPair(t)
	defer peer.Close()
	group, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	actionErr := errors.New("synthetic action failed")
	stopErr := errors.New("synthetic manager stop failed")
	unit := &fakeApexUnit{
		process: ApexUnitProcess{PID: os.Getpid(), UID: 1234, Control: control, Cgroup: group},
		fail:    map[string]error{"kill": ErrApexStartUnknown, "stop": stopErr},
	}
	checks := apexLifecycleChecks{
		inspect: func(ApexUnitProcess, ApexLifecycleConfig) (apexInspection, error) {
			return &fakeApexInspection{unit: unit}, nil
		},
		peer: func(*net.UnixConn, apexInspection) error { return nil },
	}
	err = runApexLifecycleAction(t.Context(), unit, ApexLifecycleConfig{
		StartupTimeout: time.Second, CleanupTimeout: time.Second,
	}, checks, func(context.Context, ApexUnitProcess) error { return actionErr })
	if !errors.Is(err, actionErr) || !errors.Is(err, ErrApexStartUnknown) || !errors.Is(err, stopErr) {
		t.Fatalf("lost action or cleanup failure: %v", err)
	}
	if got := strings.Join(unit.steps[len(unit.steps)-4:], ","); got != "kill,stop,empty,wait" {
		t.Fatalf("cleanup stopped after manager failure: %q", got)
	}
	if _, err := group.Stat(); err == nil {
		t.Fatal("cgroup handle not closed")
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var data [1]byte
	if n, err := peer.Read(data[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("control channel remained open: n=%d err=%v", n, err)
	}
}

func TestApexPartialStartWithoutHandlesStillCleansUp(t *testing.T) {
	sentinel := errors.New("partial start")
	unit := &fakeApexUnit{fail: map[string]error{"start": sentinel}}
	checks := apexLifecycleChecks{
		inspect: func(ApexUnitProcess, ApexLifecycleConfig) (apexInspection, error) {
			t.Error("inspection after failed start")
			return nil, nil
		},
		peer: func(*net.UnixConn, apexInspection) error { return nil },
	}
	err := runApexLifecycle(context.Background(), unit, ApexLifecycleConfig{
		StartupTimeout: time.Second, CleanupTimeout: time.Second,
	}, checks)
	if !errors.Is(err, sentinel) || strings.Join(unit.steps, ",") != "start,kill,stop,empty,wait" {
		t.Fatalf("error %v; cleanup %v", err, unit.steps)
	}
}

func TestApexLifecycleTimeoutStillCleansUp(t *testing.T) {
	control, peer := apexTestSocketPair(t)
	defer peer.Close()
	group, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	unit := &fakeApexUnit{process: ApexUnitProcess{PID: os.Getpid(), UID: 1234, Control: control, Cgroup: group}}
	release := make(chan struct{})
	closed := make(chan struct{})
	checks := apexLifecycleChecks{
		inspect: func(_ ApexUnitProcess, _ ApexLifecycleConfig) (apexInspection, error) {
			<-release
			return &timedApexInspection{closed: closed}, nil
		},
		peer: func(_ *net.UnixConn, _ apexInspection) error {
			t.Error("channel checked after timeout")
			return nil
		},
	}
	err = runApexLifecycle(context.Background(), unit, ApexLifecycleConfig{
		StartupTimeout: 20 * time.Millisecond, CleanupTimeout: time.Second,
	}, checks)
	close(release)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("late inspection was not closed")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline, got %v", err)
	}
	if got := strings.Join(unit.steps, ","); got != "start,kill,stop,empty,wait" {
		t.Fatalf("cleanup sequence = %q", got)
	}
}

func TestApexLifecycleCancellationUsesFreshCleanupContext(t *testing.T) {
	control, peer := apexTestSocketPair(t)
	defer peer.Close()
	group, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	unit := &fakeApexUnit{
		process: ApexUnitProcess{PID: os.Getpid(), UID: 1234, Control: control, Cgroup: group},
		onStart: cancel,
	}
	checks := apexLifecycleChecks{
		inspect: func(_ ApexUnitProcess, _ ApexLifecycleConfig) (apexInspection, error) {
			t.Error("inspection after cancellation")
			return nil, nil
		},
		peer: func(_ *net.UnixConn, _ apexInspection) error { return nil },
	}
	err = runApexLifecycle(ctx, unit, ApexLifecycleConfig{StartupTimeout: time.Second, CleanupTimeout: time.Second}, checks)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if got := strings.Join(unit.steps, ","); got != "start,kill,stop,empty,wait" {
		t.Fatalf("cleanup sequence = %q", got)
	}
}

func TestApexLifecycleRejectsUnverifiedSupervisor(t *testing.T) {
	control, peer := apexTestSocketPair(t)
	defer peer.Close()
	group, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	unit := &fakeApexUnit{process: ApexUnitProcess{
		PID: os.Getpid(), UID: uint32(os.Geteuid()) + 1, Control: control, Cgroup: group,
	}}
	err = RunApexLifecycle(context.Background(), unit, ApexLifecycleConfig{
		Root: "/", Limits: Limits{MemoryBytes: 1024, CPUQuotaUS: 1000, CPUPeriodUS: 1000, PIDs: 1},
		StartupTimeout: time.Second, CleanupTimeout: time.Second,
	})
	if err == nil {
		t.Fatal("unverified supervisor accepted")
	}
	if got := strings.Join(unit.steps, ","); got != "start,kill,stop,empty,wait" {
		t.Fatalf("cleanup sequence = %q", got)
	}
}

func TestApexChannelPeerCredentials(t *testing.T) {
	control, peer := apexTestSocketPair(t)
	defer control.Close()
	defer peer.Close()
	pidfd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Skipf("pidfd unavailable: %v", err)
	}
	defer unix.Close(pidfd)
	if err := validateApexChannelPeer(control, pidfd, os.Getpid(), uint32(os.Geteuid())); err != nil {
		t.Fatal(err)
	}
	if err := validateApexChannelPeer(control, pidfd, os.Getpid()+1, uint32(os.Geteuid())); err == nil {
		t.Fatal("incorrect peer PID accepted")
	}
	if err := validateApexChannelPeer(control, pidfd, os.Getpid(), uint32(os.Geteuid())+1); err == nil {
		t.Fatal("incorrect peer UID accepted")
	}
}

func TestApexInheritedSocketDoesNotAuthenticateChild(t *testing.T) {
	if os.Getenv("CAD_APEX_SOCKET_CHILD") == "1" {
		time.Sleep(time.Minute)
		return
	}
	control, inherited := apexTestSocketPair(t)
	defer control.Close()
	childFile, err := inherited.File()
	if err != nil {
		t.Fatal(err)
	}
	defer childFile.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestApexInheritedSocketDoesNotAuthenticateChild$")
	cmd.Env = []string{"CAD_APEX_SOCKET_CHILD=1"}
	cmd.ExtraFiles = []*os.File{childFile}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	_ = inherited.Close()
	pidfd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if err != nil {
		t.Skipf("pidfd unavailable: %v", err)
	}
	defer unix.Close(pidfd)
	if err := validateApexChannelPeer(control, pidfd, cmd.Process.Pid, uint32(os.Geteuid())); err == nil {
		t.Fatal("inherited socket falsely authenticated child as creator")
	}
}
