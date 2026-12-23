//go:build linux

package launcher

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// ApexTransientUnit is a trusted manager's reserved, unique transient unit.
// Methods must honor their contexts. If Start may complete later, it must
// return ErrApexStartUnknown; cleanup must not claim that such a unit is gone.
// Cleanup methods must address that same unit only.
type ApexTransientUnit interface {
	Start(context.Context) (ApexUnitProcess, error)
	Stop(context.Context) error
	KillTree(context.Context) error
	WaitEmpty(context.Context) error
	Wait(context.Context) error
}

// ApexUnitProcess is obtained from the manager, not from the service.
type ApexUnitProcess struct {
	PID     int
	UID     uint32
	Control *net.UnixConn
	Cgroup  *os.File
}

// ApexLifecycleConfig supplies trusted root configuration and bounded times.
type ApexLifecycleConfig struct {
	Root           string
	Manifest       []RootFile
	Limits         Limits
	InProcess      bool
	StartupTimeout time.Duration
	CleanupTimeout time.Duration
}

type apexInspection interface {
	Check() error
	Close() error
}

type apexLifecycleChecks struct {
	inspect func(ApexUnitProcess, ApexLifecycleConfig) (apexInspection, error)
	peer    func(*net.UnixConn, apexInspection) error
}

// RunApexLifecycle starts and inspects a reserved transient unit, then always
// stops and reaps it. It does not hand off capabilities or authorize a launch.
// The manager and its unit ownership/cleanup guarantees are trusted inputs.
func RunApexLifecycle(ctx context.Context, unit ApexTransientUnit, cfg ApexLifecycleConfig) error {
	return runApexLifecycle(ctx, unit, cfg, defaultApexChecks())
}

func defaultApexChecks() apexLifecycleChecks {
	return apexLifecycleChecks{
		inspect: func(process ApexUnitProcess, config ApexLifecycleConfig) (apexInspection, error) {
			executable := apexSupervisor
			if config.InProcess {
				if err := validateApexInProcessManifest(config.Manifest); err != nil {
					return nil, err
				}
				executable = apexAdapter
			}
			supervisor, err := inspectApexExecutable(process.PID, process.UID, config.Root, config.Manifest, process.Cgroup, config.Limits, executable)
			if err != nil {
				return nil, err
			}
			return supervisor, nil
		},
		peer: func(conn *net.UnixConn, inspection apexInspection) error {
			supervisor, ok := inspection.(*ApexSupervisor)
			if !ok {
				return errors.New("supervisor inspection unavailable")
			}
			return authenticateApexChannel(conn, supervisor)
		},
	}
}

func runApexLifecycle(ctx context.Context, unit ApexTransientUnit, cfg ApexLifecycleConfig, checks apexLifecycleChecks) (result error) {
	return runApexLifecycleAction(ctx, unit, cfg, checks, nil)
}

// Only the synthetic laboratory test supplies an action; production preflight
// remains inspection-only and never passes capabilities.
func runApexLifecycleAction(ctx context.Context, unit ApexTransientUnit, cfg ApexLifecycleConfig, checks apexLifecycleChecks, action func(context.Context, ApexUnitProcess) error) (result error) {
	if ctx == nil || unit == nil || checks.inspect == nil || checks.peer == nil {
		return errors.New("lifecycle context, unit and checks are required")
	}
	if cfg.StartupTimeout <= 0 || cfg.StartupTimeout > time.Minute ||
		cfg.CleanupTimeout <= 0 || cfg.CleanupTimeout > 30*time.Second {
		return errors.New("lifecycle startup or cleanup timeout is invalid")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg.Manifest = append([]RootFile(nil), cfg.Manifest...)
	var process ApexUnitProcess
	defer func() {
		if process.Control != nil {
			result = errors.Join(result, process.Control.Close())
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.CleanupTimeout)
		defer cancel()
		result = errors.Join(result,
			wrapApexCleanup("kill cgroup tree", unit.KillTree(cleanup)),
			wrapApexCleanup("stop unit", unit.Stop(cleanup)),
			wrapApexCleanup("verify empty cgroup tree", unit.WaitEmpty(cleanup)),
			wrapApexCleanup("reap unit", unit.Wait(cleanup)))
		if process.Cgroup != nil {
			result = errors.Join(result, process.Cgroup.Close())
		}
	}()
	startup, cancel := context.WithTimeout(ctx, cfg.StartupTimeout)
	defer cancel()
	var err error
	process, err = unit.Start(startup)
	if err != nil {
		return fmt.Errorf("start transient unit: %w", err)
	}
	if err := startup.Err(); err != nil {
		return err
	}
	if process.PID <= 1 || process.UID == 0 || process.Control == nil || process.Cgroup == nil {
		return errors.New("transient unit process evidence unavailable")
	}
	if err := runApexChecks(startup, process, cfg, checks); err != nil {
		return err
	}
	if action != nil {
		if err := startup.Err(); err != nil {
			return err
		}
		return action(startup, process)
	}
	return nil
}

func runApexChecks(ctx context.Context, process ApexUnitProcess, cfg ApexLifecycleConfig, checks apexLifecycleChecks) error {
	fd, err := unix.FcntlInt(process.Cgroup.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("duplicate inspection cgroup: %w", err)
	}
	group := os.NewFile(uintptr(fd), "apex-inspection-cgroup")
	file, err := process.Control.File()
	if err != nil {
		_ = group.Close()
		return fmt.Errorf("duplicate supervisor channel: %w", err)
	}
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		_ = group.Close()
		return fmt.Errorf("duplicate supervisor channel: %w", err)
	}
	control, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		_ = group.Close()
		return errors.New("supervisor channel is not Unix")
	}
	process.Cgroup, process.Control = group, control
	done := make(chan error, 1)
	go func() {
		defer group.Close()
		defer control.Close()
		inspection, err := checks.inspect(process, cfg)
		if err != nil {
			if inspection != nil {
				err = errors.Join(err, inspection.Close())
			}
			done <- fmt.Errorf("inspect supervisor: %w", err)
			return
		}
		if inspection == nil {
			done <- errors.New("supervisor inspection unavailable")
			return
		}
		if err := ctx.Err(); err != nil {
			done <- errors.Join(err, inspection.Close())
			return
		}
		if err := checks.peer(control, inspection); err != nil {
			done <- errors.Join(fmt.Errorf("authenticate supervisor channel: %w", err), inspection.Close())
			return
		}
		if err := ctx.Err(); err != nil {
			done <- errors.Join(err, inspection.Close())
			return
		}
		if err := inspection.Check(); err != nil {
			done <- errors.Join(fmt.Errorf("recheck supervisor: %w", err), inspection.Close())
			return
		}
		done <- inspection.Close()
	}()
	select {
	case err := <-done:
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	case <-ctx.Done():
		_ = control.Close()
		return ctx.Err()
	}
}

func wrapApexCleanup(action string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", action, err)
}

// authenticateApexChannel verifies connect-time peer credentials against a
// live pidfd-bound inspection. It does not prove that the peer retained
// exclusive possession of its endpoint.
func authenticateApexChannel(conn *net.UnixConn, supervisor *ApexSupervisor) error {
	if conn == nil || supervisor == nil {
		return errors.New("supervisor channel unavailable")
	}
	if err := supervisor.Check(); err != nil {
		return err
	}
	supervisor.mu.Lock()
	var err error
	if supervisor.closed || !supervisor.hasPIDFD {
		err = errors.New("supervisor inspection is closed")
	} else {
		err = validateApexChannelPeer(conn, supervisor.pidfd, supervisor.pid, supervisor.uid)
	}
	supervisor.mu.Unlock()
	if err != nil {
		return err
	}
	return supervisor.Check()
}

func validateApexChannelPeer(conn *net.UnixConn, pidfd, pid int, uid uint32) error {
	if conn == nil || pid <= 1 {
		return errors.New("invalid peer identity")
	}
	if err := apexProcessAlive(pidfd); err != nil {
		return err
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var peer *unix.Ucred
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		var kind int
		kind, socketErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		if socketErr != nil || kind != unix.SOCK_STREAM {
			socketErr = errors.New("control channel is not a Unix stream")
			return
		}
		address, peerErr := unix.Getpeername(int(fd))
		if _, ok := address.(*unix.SockaddrUnix); peerErr != nil || !ok {
			socketErr = errors.New("control channel is not connected")
			return
		}
		peer, socketErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if socketErr != nil || peer == nil || int(peer.Pid) != pid || peer.Uid != uid {
		return errors.New("supervisor channel peer identity mismatch")
	}
	return apexProcessAlive(pidfd)
}
