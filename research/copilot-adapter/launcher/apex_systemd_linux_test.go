//go:build linux

package launcher

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testApexSystemdUnit() *ApexSystemdUnit {
	return &ApexSystemdUnit{
		cfg: ApexSystemdConfig{
			Root: "/opt/apex", SocketDir: "/run/apex", SystemdRun: "/usr/bin/systemd-run",
			Systemctl: "/usr/bin/systemctl", Runtime: 30 * time.Second,
			Limits:   Limits{MemoryBytes: 1024, CPUQuotaUS: 50000, CPUPeriodUS: 100000, PIDs: 8},
			Manifest: []RootFile{{Path: apexBootstrap, Executable: true}},
		},
		name:   "ctrlaltdek-apex-0123456789abcdef0123456789abcdef.service",
		socket: "/run/apex/cad-0123456789abcdef0123456789abcdef.sock",
	}
}

func TestApexAddressFamilies(t *testing.T) {
	for _, tc := range []struct {
		value    string
		loopback bool
		want     bool
	}{
		{"AF_UNIX", false, true},
		{"AF_UNIX AF_INET", true, true},
		{"AF_INET AF_UNIX", true, true},
		{"AF_INET", true, false},
		{"AF_UNIX AF_UNIX", true, false},
		{"AF_UNIX AF_INET AF_INET6", true, false},
		{"AF_INET AF_UNIX", false, false},
	} {
		if got := validApexAddressFamilies(tc.value, tc.loopback); got != tc.want {
			t.Errorf("families %q, loopback %v: got %v", tc.value, tc.loopback, got)
		}
	}
}

func TestApexSystemdRequiresBoundedUnit(t *testing.T) {
	u := testApexSystemdUnit()
	if err := validateApexSystemdConfig(u.cfg); err != nil {
		t.Fatal(err)
	}
	argv := u.startArgs()
	args := strings.Join(argv, "\n")
	if argv[len(argv)-1] != "30" {
		t.Fatal("watchdog deadline does not match systemd runtime")
	}
	for _, want := range []string{
		"--unit=" + u.name, "--property=RuntimeMaxSec=30s", "--property=RuntimeRandomizedExtraSec=0",
		"--property=RestrictAddressFamilies=AF_UNIX", "--property=PrivateNetwork=yes",
		"--property=DynamicUser=yes", "--property=MemoryMax=1024", "--property=MemorySwapMax=0", "--property=OOMPolicy=kill",
		"--property=SystemCallErrorNumber=EPERM",
		"--property=CPUQuota=50%", "--property=TasksMax=8", "--property=KillMode=control-group",
		"--property=Restart=no", "--property=SystemCallFilter=~io_uring_setup",
		"--property=BindReadOnlyPaths=" + u.socket + ":/run/ctrlaltdek/supervisor.sock",
		"/" + apexBootstrap,
	} {
		if !strings.Contains(args, want) {
			t.Errorf("missing required unit option %q", want)
		}
	}
	if strings.Contains(args, "--pipe") || strings.Contains(args, "AF_INET") {
		t.Fatal("unit allows an incompatible channel or IP socket family")
	}
	for name, mutate := range map[string]func(*ApexSystemdConfig){
		"unbounded runtime":  func(c *ApexSystemdConfig) { c.Runtime = 0 },
		"fractional runtime": func(c *ApexSystemdConfig) { c.Runtime = 1500 * time.Millisecond },
		"long runtime":       func(c *ApexSystemdConfig) { c.Runtime = time.Minute },
		"fractional quota":   func(c *ApexSystemdConfig) { c.Limits.CPUQuotaUS = 50001 },
		"unsafe path":        func(c *ApexSystemdConfig) { c.Root = "/opt/%t" },
		"missing bootstrap":  func(c *ApexSystemdConfig) { c.Manifest = nil },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := u.cfg
			mutate(&cfg)
			if err := validateApexSystemdConfig(cfg); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

func TestApexSystemdUnknownStartNeverClaimsCleanup(t *testing.T) {
	u := testApexSystemdUnit()
	var calls []string
	u.ops = apexSystemdOps{
		run: func(_ context.Context, which string, args ...string) (string, error) {
			calls = append(calls, which+":"+strings.Join(args, " "))
			if which == "run" {
				return "", context.DeadlineExceeded
			}
			if strings.Contains(strings.Join(args, " "), "Version") {
				return "252\n", nil
			}
			if strings.Contains(strings.Join(args, " "), "LoadState,ActiveState,Job,ControlGroup,InvocationID") {
				return "LoadState=not-found\nActiveState=inactive\nJob=\nControlGroup=\nInvocationID=\n", nil
			}
			if strings.Contains(strings.Join(args, " "), "show") {
				return fmt.Sprintf("LoadState=loaded\nDescription=ctrlaltdek-apex:%s\nControlGroup=/system.slice/%s\nInvocationID=11111111111111111111111111111111\n", u.name, u.name), nil
			}
			return "", nil
		},
		listen: func(string) (*net.UnixListener, error) {
			return net.ListenUnix("unix", &net.UnixAddr{Name: fmt.Sprintf("@cad-systemd-unknown-%d", os.Getpid()), Net: "unix"})
		},
		openGroup: func(string) (*os.File, error) { return nil, os.ErrNotExist },
		uid:       func(int) (uint32, error) { t.Fatal("unconfirmed PID used"); return 0, nil },
	}
	err := RunApexLifecycle(context.Background(), u, ApexLifecycleConfig{
		StartupTimeout: time.Second, CleanupTimeout: time.Second,
	})
	if !errors.Is(err, ErrApexStartUnknown) {
		t.Fatalf("ambiguous start not reported: %v", err)
	}
	if len(calls) != 6 || !strings.Contains(calls[2], "RuntimeMaxSec=30s") ||
		!strings.Contains(calls[5], "stop "+u.name) {
		t.Fatalf("missing bounded start or cleanup attempt: %v", calls)
	}
	if !errors.Is(u.WaitEmpty(context.Background()), ErrApexStartUnknown) ||
		!errors.Is(u.Wait(context.Background()), ErrApexStartUnknown) {
		t.Fatal("uncertain unit was falsely declared empty or reaped")
	}
	if _, err := u.Start(context.Background()); err == nil {
		t.Fatal("second start accepted")
	}
}

func TestApexSystemdRejectsUnconfirmedExpiry(t *testing.T) {
	u := testApexSystemdUnit()
	listenerCalled := false
	u.ops = apexSystemdOps{
		run: func(context.Context, string, ...string) (string, error) { return "251\n", nil },
		listen: func(string) (*net.UnixListener, error) {
			listenerCalled = true
			return nil, errors.New("unexpected")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := u.Start(ctx); err == nil || listenerCalled {
		t.Fatal("unsupported system manager was allowed to start")
	}
	if issued, _, _ := u.cleanupState(); issued {
		t.Fatal("unsupported manager issued a unit")
	}
}

func TestApexSystemdRejectsOccupiedName(t *testing.T) {
	u := testApexSystemdUnit()
	started, listened := false, false
	u.ops = apexSystemdOps{
		run: func(_ context.Context, which string, args ...string) (string, error) {
			if which == "run" {
				started = true
			}
			if strings.Contains(strings.Join(args, " "), "Version") {
				return "252\n", nil
			}
			return "LoadState=loaded\nActiveState=inactive\nJob=\nControlGroup=\nInvocationID=\n", nil
		},
		listen: func(string) (*net.UnixListener, error) { listened = true; return nil, errors.New("unexpected") },
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := u.Start(ctx); err == nil || started || listened {
		t.Fatal("occupied unit name was submitted")
	}
}

func TestApexSystemdCancellationBeforeSubmission(t *testing.T) {
	u := testApexSystemdUnit()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started, listened := false, false
	u.ops = apexSystemdOps{
		run: func(_ context.Context, which string, args ...string) (string, error) {
			if which == "run" {
				started = true
			}
			if strings.Contains(strings.Join(args, " "), "Version") {
				return "252\n", nil
			}
			cancel()
			return "LoadState=not-found\nActiveState=inactive\nJob=\nControlGroup=\nInvocationID=\n", nil
		},
		listen: func(string) (*net.UnixListener, error) { listened = true; return nil, errors.New("unexpected") },
	}
	if _, err := u.Start(ctx); !errors.Is(err, context.Canceled) || started || listened {
		t.Fatal("canceled reservation submitted a unit")
	}
	if issued, _, _ := u.cleanupState(); issued {
		t.Fatal("canceled reservation marked as submitted")
	}
}

func TestApexSystemdLateSuccessRemainsUnknown(t *testing.T) {
	u := testApexSystemdUnit()
	statusQueried := false
	u.ops = apexSystemdOps{
		run: func(ctx context.Context, which string, args ...string) (string, error) {
			if which == "run" {
				<-ctx.Done()
				return "", nil
			}
			if strings.Contains(strings.Join(args, " "), "Version") {
				return "252\n", nil
			}
			if strings.Contains(strings.Join(args, " "), "LoadState,ActiveState,Job,ControlGroup,InvocationID") {
				return "LoadState=not-found\nActiveState=inactive\nJob=\nControlGroup=\nInvocationID=\n", nil
			}
			statusQueried = true
			return "", nil
		},
		listen: func(string) (*net.UnixListener, error) {
			return net.ListenUnix("unix", &net.UnixAddr{Name: fmt.Sprintf("@cad-systemd-late-%d", os.Getpid()), Net: "unix"})
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	process, err := u.Start(ctx)
	if !errors.Is(err, ErrApexStartUnknown) || process.Control != nil || statusQueried {
		t.Fatal("late systemd completion was treated as confirmed startup")
	}
	if !errors.Is(u.WaitEmpty(context.Background()), ErrApexStartUnknown) ||
		!errors.Is(u.Wait(context.Background()), ErrApexStartUnknown) {
		t.Fatal("late start was falsely declared cleaned up")
	}
}

func TestApexSystemdRejectsIncorrectExpiry(t *testing.T) {
	u := testApexSystemdUnit()
	u.ops = apexSystemdOps{
		run: func(_ context.Context, which string, args ...string) (string, error) {
			if which == "run" {
				return "", nil
			}
			if strings.Contains(strings.Join(args, " "), "Version") {
				return "252\n", nil
			}
			if strings.Contains(strings.Join(args, " "), "LoadState,ActiveState,Job,ControlGroup,InvocationID") {
				return "LoadState=not-found\nActiveState=inactive\nJob=\nControlGroup=\nInvocationID=\n", nil
			}
			return fmt.Sprintf("LoadState=loaded\nActiveState=active\nMainPID=%d\nControlGroup=/system.slice/%s\nRuntimeMaxUSec=infinity\nRuntimeRandomizedExtraUSec=0\nRestart=no\nPrivateNetwork=yes\nRestrictAddressFamilies=AF_UNIX\nDescription=ctrlaltdek-apex:%s\nType=exec\nDynamicUser=yes\nJob=\nInvocationID=11111111111111111111111111111111\n",
				os.Getpid(), u.name, u.name), nil
		},
		listen: func(string) (*net.UnixListener, error) {
			return net.ListenUnix("unix", &net.UnixAddr{Name: fmt.Sprintf("@cad-systemd-expiry-%d", os.Getpid()), Net: "unix"})
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	process, err := u.Start(ctx)
	if !errors.Is(err, ErrApexStartUnknown) || process.Control != nil {
		t.Fatal("unbounded unit was treated as confirmed startup")
	}
}

func TestApexSystemdRejectsRelaxedUnitProperties(t *testing.T) {
	for i, test := range []struct{ old, new string }{
		{"RuntimeRandomizedExtraUSec=0", "RuntimeRandomizedExtraUSec=5s"},
		{"Restart=no", "Restart=always"},
		{"PrivateNetwork=yes", "PrivateNetwork=no"},
		{"RestrictAddressFamilies=AF_UNIX", "RestrictAddressFamilies=AF_UNIX AF_INET"},
	} {
		t.Run(test.old, func(t *testing.T) {
			u := testApexSystemdUnit()
			u.ops = apexSystemdOps{
				run: func(_ context.Context, which string, args ...string) (string, error) {
					if which == "run" {
						return "", nil
					}
					if strings.Contains(strings.Join(args, " "), "Version") {
						return "252\n", nil
					}
					if strings.Contains(strings.Join(args, " "), "LoadState,ActiveState,Job,ControlGroup,InvocationID") {
						return "LoadState=not-found\nActiveState=inactive\nJob=\nControlGroup=\nInvocationID=\n", nil
					}
					status := fmt.Sprintf("LoadState=loaded\nActiveState=active\nMainPID=%d\nControlGroup=/system.slice/%s\nRuntimeMaxUSec=30s\nRuntimeRandomizedExtraUSec=0\nRestart=no\nPrivateNetwork=yes\nRestrictAddressFamilies=AF_UNIX\nDescription=ctrlaltdek-apex:%s\nType=exec\nDynamicUser=yes\nJob=\nInvocationID=11111111111111111111111111111111\n", os.Getpid(), u.name, u.name)
					return strings.Replace(status, test.old, test.new, 1), nil
				},
				listen: func(string) (*net.UnixListener, error) {
					return net.ListenUnix("unix", &net.UnixAddr{Name: fmt.Sprintf("@cad-systemd-policy-%d-%d", os.Getpid(), i), Net: "unix"})
				},
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			process, err := u.Start(ctx)
			if !errors.Is(err, ErrApexStartUnknown) || process.Control != nil {
				t.Fatal("relaxed policy was treated as confirmed startup")
			}
		})
	}
}

func TestApexSystemdConfirmsUnitAndPeer(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("test requires an unprivileged user")
	}
	u := testApexSystemdUnit()
	var listener *net.UnixListener
	var peer *net.UnixConn
	checked := false
	u.ops = apexSystemdOps{
		run: func(_ context.Context, which string, args ...string) (string, error) {
			if which == "run" {
				var err error
				peer, err = net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
				return "", err
			}
			if strings.Contains(strings.Join(args, " "), "Version") {
				return "252\n", nil
			}
			if strings.Contains(strings.Join(args, " "), "LoadState,ActiveState,Job,ControlGroup,InvocationID") {
				return "LoadState=not-found\nActiveState=inactive\nJob=\nControlGroup=\nInvocationID=\n", nil
			}
			return fmt.Sprintf("LoadState=loaded\nActiveState=active\nMainPID=%d\nControlGroup=/system.slice/%s\nRuntimeMaxUSec=30s\nRuntimeRandomizedExtraUSec=0\nRestart=no\nPrivateNetwork=yes\nRestrictAddressFamilies=AF_UNIX\nDescription=ctrlaltdek-apex:%s\nType=exec\nDynamicUser=yes\nJob=\nInvocationID=11111111111111111111111111111111\n",
				os.Getpid(), u.name, u.name), nil
		},
		listen: func(string) (*net.UnixListener, error) {
			var err error
			listener, err = net.ListenUnix("unix", &net.UnixAddr{Name: fmt.Sprintf("@cad-systemd-confirm-%d", os.Getpid()), Net: "unix"})
			return listener, err
		},
		openGroup: func(string) (*os.File, error) { return os.Open(".") },
		uid:       func(int) (uint32, error) { return uint32(os.Geteuid()), nil },
		check: func(_ context.Context, process ApexUnitProcess, _ ApexSystemdConfig) error {
			checked = process.PID == os.Getpid() && process.Control != nil && process.Cgroup != nil
			return nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	process, err := u.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	defer process.Control.Close()
	defer process.Cgroup.Close()
	defer u.Close()
	if process.PID != os.Getpid() || process.UID != uint32(os.Geteuid()) || !checked {
		t.Fatal("confirmed process identity changed")
	}
	if _, uncertain, _ := u.cleanupState(); uncertain {
		t.Fatal("confirmed unit remains marked uncertain")
	}
}

func TestApexSystemdRefusesUnownedCleanup(t *testing.T) {
	u := testApexSystemdUnit()
	u.issued = true
	stopped, opened := false, false
	u.ops = apexSystemdOps{
		run: func(_ context.Context, _ string, args ...string) (string, error) {
			if strings.Contains(strings.Join(args, " "), "stop") {
				stopped = true
			}
			return "LoadState=loaded\nDescription=someone-else\nControlGroup=/system.slice/other.service\nInvocationID=11111111111111111111111111111111\n", nil
		},
		openGroup: func(string) (*os.File, error) { opened = true; return nil, os.ErrNotExist },
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if !errors.Is(u.KillTree(ctx), ErrApexStartUnknown) || !errors.Is(u.Stop(ctx), ErrApexStartUnknown) ||
		stopped || opened {
		t.Fatal("unowned unit was targeted during cleanup")
	}
	if !errors.Is(u.WaitEmpty(ctx), ErrApexStartUnknown) || !errors.Is(u.Wait(ctx), ErrApexStartUnknown) {
		t.Fatal("ownership loss was reported empty or reaped")
	}
}

func TestApexSystemdPermissionFallbackVerifiesEmpty(t *testing.T) {
	u := testApexSystemdUnit()
	u.issued = true
	u.invocation = "11111111111111111111111111111111"
	group, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	u.group = group
	defer u.Close()
	killed, reads := false, 0
	u.ops = apexSystemdOps{
		run: func(_ context.Context, _ string, args ...string) (string, error) {
			if strings.Contains(strings.Join(args, " "), " kill ") {
				killed = true
				return "", nil
			}
			return fmt.Sprintf("LoadState=loaded\nDescription=ctrlaltdek-apex:%s\nControlGroup=/system.slice/%s\nInvocationID=%s\n",
				u.name, u.name, u.invocation), nil
		},
		killTree: func(context.Context, *os.File) error { return unix.EPERM },
		events: func(*os.File) (string, error) {
			reads++
			if !killed {
				t.Fatal("cgroup read before systemd kill")
			}
			return "populated 0\n", nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := u.KillTree(ctx); err != nil || !killed || reads != 1 {
		t.Fatalf("systemd kill fallback failed: %v", err)
	}
}

func TestApexSystemdReapsAfterVerifiedCgroupRemoval(t *testing.T) {
	for _, state := range []string{"inactive", "failed"} {
		t.Run(state, func(t *testing.T) {
			u := testApexSystemdUnit()
			u.issued = true
			u.invocation = "11111111111111111111111111111111"
			dir := t.TempDir()
			group, err := os.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			u.group = group
			defer u.Close()
			killed := false
			u.ops = apexSystemdOps{
				run: func(_ context.Context, _ string, args ...string) (string, error) {
					command := strings.Join(args, " ")
					switch {
					case strings.Contains(command, " kill "):
						killed = true
						return "", nil
					case strings.Contains(command, "ActiveState"):
						return fmt.Sprintf("LoadState=loaded\nActiveState=%s\nMainPID=0\nControlGroup=\nRestart=no\nJob=\nDescription=ctrlaltdek-apex:%s\nInvocationID=%s\n", state, u.name, u.invocation), nil
					default:
						return fmt.Sprintf("LoadState=loaded\nDescription=ctrlaltdek-apex:%s\nControlGroup=/system.slice/%s\nInvocationID=%s\n", u.name, u.name, u.invocation), nil
					}
				},
				killTree: func(context.Context, *os.File) error { return unix.EPERM },
				events: func(*os.File) (string, error) {
					if !killed {
						t.Fatal("cgroup read before kill")
					}
					return "populated 0\n", nil
				},
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := u.KillTree(ctx); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(dir); err != nil {
				t.Fatal(err)
			}
			if err := u.WaitEmpty(ctx); err != nil {
				t.Fatalf("lost verified empty evidence: %v", err)
			}
			if err := u.Wait(ctx); err != nil {
				t.Fatalf("verified terminal unit not reaped: %v", err)
			}
		})
	}
}

func TestApexSystemdDoesNotInferEmptyFromRemovedCgroup(t *testing.T) {
	u := testApexSystemdUnit()
	u.issued = true
	dir := t.TempDir()
	group, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	u.group = group
	defer u.Close()
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(u.WaitEmpty(context.Background()), ErrApexStartUnknown) {
		t.Fatal("removed cgroup without prior empty evidence was accepted")
	}
}

func TestApexSystemdDoesNotReturnChannelBeforeChecks(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("test requires an unprivileged user")
	}
	u := testApexSystemdUnit()
	var listener *net.UnixListener
	var peer *net.UnixConn
	u.ops = apexSystemdOps{
		run: func(_ context.Context, which string, args ...string) (string, error) {
			if which == "run" {
				var err error
				peer, err = net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
				return "", err
			}
			if strings.Contains(strings.Join(args, " "), "Version") {
				return "252\n", nil
			}
			if strings.Contains(strings.Join(args, " "), "LoadState,ActiveState,Job,ControlGroup,InvocationID") {
				return "LoadState=not-found\nActiveState=inactive\nJob=\nControlGroup=\nInvocationID=\n", nil
			}
			return fmt.Sprintf("LoadState=loaded\nActiveState=active\nMainPID=%d\nControlGroup=/system.slice/%s\nRuntimeMaxUSec=30s\nRuntimeRandomizedExtraUSec=0\nRestart=no\nPrivateNetwork=yes\nRestrictAddressFamilies=AF_UNIX\nDescription=ctrlaltdek-apex:%s\nType=exec\nDynamicUser=yes\nJob=\nInvocationID=11111111111111111111111111111111\n", os.Getpid(), u.name, u.name), nil
		},
		listen: func(string) (*net.UnixListener, error) {
			var err error
			listener, err = net.ListenUnix("unix", &net.UnixAddr{Name: fmt.Sprintf("@cad-systemd-check-%d", os.Getpid()), Net: "unix"})
			return listener, err
		},
		openGroup: func(string) (*os.File, error) { return os.Open(".") },
		uid:       func(int) (uint32, error) { return uint32(os.Geteuid()), nil },
		check: func(context.Context, ApexUnitProcess, ApexSystemdConfig) error {
			return errors.New("synthetic isolation failure")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	process, err := u.Start(ctx)
	if peer != nil {
		defer peer.Close()
	}
	defer u.Close()
	if !errors.Is(err, ErrApexStartUnknown) || process.Control != nil || process.Cgroup != nil {
		t.Fatal("channel exposed after failed independent checks")
	}
}

func TestApexSystemdStopsReservedNameWhenStartIsUnknown(t *testing.T) {
	u := testApexSystemdUnit()
	u.issued, u.uncertain = true, true
	stopped := false
	u.ops.run = func(_ context.Context, _ string, args ...string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "stop "+u.name) {
			stopped = true
			return "", nil
		}
		return "LoadState=not-found\nDescription=\nControlGroup=\nInvocationID=\n", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := u.Stop(ctx); err != nil || !stopped {
		t.Fatal("reserved unit stop was not attempted")
	}
	if !errors.Is(u.Wait(ctx), ErrApexStartUnknown) || !errors.Is(u.WaitEmpty(ctx), ErrApexStartUnknown) {
		t.Fatal("ambiguous start was declared reaped")
	}
}

func TestApexSystemdDoesNotReapDifferentInvocation(t *testing.T) {
	u := testApexSystemdUnit()
	u.issued = true
	u.invocation = "11111111111111111111111111111111"
	u.ops.run = func(context.Context, string, ...string) (string, error) {
		return fmt.Sprintf("LoadState=loaded\nActiveState=inactive\nMainPID=0\nControlGroup=\nRestart=no\nJob=\nDescription=ctrlaltdek-apex:%s\nInvocationID=22222222222222222222222222222222\n", u.name), nil
	}
	if err := u.Wait(context.Background()); err == nil {
		t.Fatal("different unit invocation declared reaped")
	}
}

func TestApexSystemdReapRequiresTerminalIdentity(t *testing.T) {
	for _, test := range []struct{ old, replacement string }{
		{"ActiveState=failed", "ActiveState=active"},
		{"MainPID=0", "MainPID=42"},
		{"ControlGroup=", "ControlGroup=/system.slice/another.service"},
		{"Restart=no", "Restart=always"},
		{"Job=", "Job=42/start"},
	} {
		t.Run(test.old, func(t *testing.T) {
			u := testApexSystemdUnit()
			u.issued, u.treeEmpty = true, true
			u.invocation = "11111111111111111111111111111111"
			u.ops.run = func(context.Context, string, ...string) (string, error) {
				show := fmt.Sprintf("LoadState=loaded\nActiveState=failed\nMainPID=0\nControlGroup=\nRestart=no\nJob=\nDescription=ctrlaltdek-apex:%s\nInvocationID=%s\n", u.name, u.invocation)
				return strings.Replace(show, test.old, test.replacement, 1), nil
			}
			if !errors.Is(u.Wait(t.Context()), ErrApexStartUnknown) {
				t.Fatal("unsafe unit state accepted")
			}
		})
	}
}

func TestApexSystemdPropertiesRejectMalformedOutput(t *testing.T) {
	for _, raw := range []string{"", "Job", "Job=\nJob=0\n", "ActiveState=active\n"} {
		if _, err := parseApexSystemdProperties(raw, "ActiveState", "Job"); err == nil {
			t.Fatalf("invalid properties accepted: %q", raw)
		}
	}
	for _, version := range []string{"", "251", "unknown", "252 250"} {
		if err := validateApexSystemdVersion(version); err == nil {
			t.Fatalf("invalid version accepted: %q", version)
		}
		for _, value := range []string{"", "0", "0 /"} {
			if !emptyApexJob(value) {
				t.Fatalf("empty job rejected: %q", value)
			}
		}
		for _, value := range []string{"1", "1 /org/freedesktop/systemd1/job/1", "0 /unexpected", "garbage"} {
			if emptyApexJob(value) {
				t.Fatalf("unverified job accepted: %q", value)
			}
		}
	}
}
