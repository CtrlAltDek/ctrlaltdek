//go:build linux

package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ApexManagedLifecycle starts one new isolated unit per request through a
// root-owned local manager. Construction alone does not enable live handoff.
type ApexManagedLifecycle struct {
	cfg    ApexSystemdConfig
	socket string
}

func NewApexManagedLifecycle(cfg ApexSystemdConfig, socket string) (*ApexManagedLifecycle, error) {
	if !cfg.ManagedLoopback || validateApexSystemdConfig(cfg) != nil || !safeApexSystemdPath(socket) {
		return nil, errors.New("invalid managed Apex configuration")
	}
	cfg.Manifest = append([]RootFile(nil), cfg.Manifest...)
	return &ApexManagedLifecycle{cfg: cfg, socket: socket}, nil
}

func (l *ApexManagedLifecycle) RunWithSupervisor(ctx context.Context, action func(context.Context, *net.UnixConn) error) error {
	if runtime.GOARCH != "amd64" && !experimentalApexTrialBuild {
		return ErrApexLiveDisabled
	}
	return l.run(ctx, action)
}

func (l *ApexManagedLifecycle) run(ctx context.Context, action func(context.Context, *net.UnixConn) error) error {
	if l == nil || ctx == nil || ctx.Err() != nil || action == nil {
		return errors.New("managed Apex lifecycle unavailable")
	}
	unit, err := NewApexSystemdUnit(l.cfg)
	if err != nil {
		return err
	}
	defer unit.Close()
	manager := &apexManagerClient{path: l.socket, unit: unit}
	unit.ops.run = func(ctx context.Context, which string, args ...string) (string, error) {
		return manager.call(ctx, ApexManagerRequest{Operation: which, Unit: unit.name, Args: args})
	}
	unit.ops.check = func(ctx context.Context, process ApexUnitProcess, config ApexSystemdConfig) error {
		return runApexChecks(ctx, process, ApexLifecycleConfig{
			Root: config.Root, Manifest: config.Manifest, Limits: config.Limits, InProcess: config.InProcess,
		}, manager.checks(ctx))
	}
	config := ApexLifecycleConfig{Root: l.cfg.Root, Manifest: l.cfg.Manifest, Limits: l.cfg.Limits,
		InProcess:      l.cfg.InProcess,
		StartupTimeout: 50 * time.Second, CleanupTimeout: 10 * time.Second}
	checks := manager.checks(ctx)
	return runApexLifecycleAction(ctx, unit, config, checks, func(ctx context.Context, process ApexUnitProcess) error {
		return runApexVerifiedAction(ctx, process, config, checks, action)
	})
}

type apexManagerClient struct {
	path string
	unit *ApexSystemdUnit
}

func validateApexManagerSocket(path string) error {
	if !safeApexSystemdPath(path) {
		return errors.New("invalid manager socket path")
	}
	current := "/"
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if !ownedBy(info, 0) || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("untrusted manager socket path")
		}
		if i == len(parts)-1 {
			if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0002 != 0 {
				return errors.New("untrusted manager socket")
			}
		} else if !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return errors.New("untrusted manager socket directory")
		}
	}
	return nil
}

func (m *apexManagerClient) call(ctx context.Context, req ApexManagerRequest) (string, error) {
	if m == nil || m.unit == nil || ctx == nil || ctx.Err() != nil || req.Unit != m.unit.name {
		return "", errors.New("manager request unavailable")
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return "", errors.New("manager request requires a deadline")
	}
	if err := validateApexManagerSocket(m.path); err != nil {
		return "", err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", m.path)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	channel, ok := conn.(*net.UnixConn)
	if !ok {
		return "", errors.New("manager channel is not Unix")
	}
	if err := channel.SetDeadline(deadline); err != nil {
		return "", err
	}
	raw, err := channel.SyscallConn()
	if err != nil {
		return "", err
	}
	var peer *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || peerErr != nil || peer == nil || peer.Uid != 0 {
		return "", errors.New("manager peer is not root")
	}
	if err := json.NewEncoder(channel).Encode(req); err != nil {
		return "", err
	}
	if err := channel.CloseWrite(); err != nil {
		return "", err
	}
	decoder := json.NewDecoder(io.LimitReader(channel, 64<<10+1))
	decoder.DisallowUnknownFields()
	var response ApexManagerResponse
	if err := decoder.Decode(&response); err != nil || !response.OK {
		return "", errors.New("privileged manager request failed")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return "", errors.New("invalid privileged manager response")
	}
	return response.Output, nil
}

func (m *apexManagerClient) checks(ctx context.Context) apexLifecycleChecks {
	return apexLifecycleChecks{
		inspect: func(process ApexUnitProcess, _ ApexLifecycleConfig) (apexInspection, error) {
			if process.PID <= 1 || process.UID == 0 || process.UID == uint32(os.Geteuid()) || process.Cgroup == nil {
				return nil, errors.New("invalid managed supervisor identity")
			}
			fd, err := unix.PidfdOpen(process.PID, 0)
			if err != nil {
				return nil, err
			}
			inspection := &apexManagedInspection{manager: m, ctx: ctx, process: process, pidfd: fd}
			if err := inspection.Check(); err != nil {
				_ = inspection.Close()
				return nil, err
			}
			return inspection, nil
		},
		peer: func(conn *net.UnixConn, inspection apexInspection) error {
			i, ok := inspection.(*apexManagedInspection)
			if !ok || i.pidfd < 0 {
				return errors.New("managed supervisor inspection unavailable")
			}
			return validateApexChannelPeer(conn, i.pidfd, i.process.PID, i.process.UID)
		},
	}
}

type apexManagedInspection struct {
	manager *apexManagerClient
	ctx     context.Context
	process ApexUnitProcess
	pidfd   int
}

func (i *apexManagedInspection) verifyUnit() error {
	u := i.manager.unit
	u.mu.Lock()
	invocation := u.invocation
	u.mu.Unlock()
	if !validApexInvocation(invocation) {
		return errors.New("managed unit identity unavailable")
	}
	output, err := u.ops.run(i.ctx, "ctl", "--system", "--no-ask-password", "--no-pager", "--all", "show", u.name,
		"--property=LoadState,ActiveState,MainPID,ControlGroup,RuntimeMaxUSec,RuntimeRandomizedExtraUSec,Description,Type,DynamicUser,Job,InvocationID,Restart,PrivateNetwork,RestrictAddressFamilies")
	if err != nil {
		return err
	}
	p, err := parseApexSystemdProperties(output, "LoadState", "ActiveState", "MainPID", "ControlGroup", "Description",
		"DynamicUser", "Job", "InvocationID", "PrivateNetwork", "RestrictAddressFamilies", "RuntimeMaxUSec",
		"RuntimeRandomizedExtraUSec", "Restart", "Type")
	if err != nil || p["LoadState"] != "loaded" || p["ActiveState"] != "active" ||
		p["MainPID"] != strconv.Itoa(i.process.PID) || p["ControlGroup"] != "/system.slice/"+u.name ||
		p["Description"] != "ctrlaltdek-apex:"+u.name || p["DynamicUser"] != "yes" ||
		!emptyApexJob(p["Job"]) || p["InvocationID"] != invocation || p["PrivateNetwork"] != "yes" ||
		p["RuntimeMaxUSec"] != strconv.FormatInt(int64(u.cfg.Runtime/time.Second), 10)+"s" ||
		(p["RuntimeRandomizedExtraUSec"] != "0" && p["RuntimeRandomizedExtraUSec"] != "0s") ||
		p["Restart"] != "no" || p["Type"] != "exec" ||
		!validApexAddressFamilies(p["RestrictAddressFamilies"], u.cfg.loopback()) {
		return errors.New("managed unit identity changed")
	}
	if err := u.checkApexUnitPolicy(i.ctx); err != nil {
		return err
	}
	group, err := u.ops.openGroup(u.name)
	if err != nil {
		return err
	}
	defer group.Close()
	a, errA := group.Stat()
	b, errB := i.process.Cgroup.Stat()
	if errA != nil || errB != nil || !os.SameFile(a, b) {
		return errors.New("managed cgroup identity changed")
	}
	return apexProcessAlive(i.pidfd)
}

func (i *apexManagedInspection) Check() error {
	if i.pidfd < 0 || i.ctx == nil || i.ctx.Err() != nil {
		return errors.New("managed inspection expired")
	}
	if err := i.verifyUnit(); err != nil {
		return err
	}
	if _, err := i.manager.call(i.ctx, ApexManagerRequest{Operation: "inspect", Unit: i.manager.unit.name,
		PID: i.process.PID, UID: i.process.UID}); err != nil {
		return err
	}
	return i.verifyUnit()
}

func (i *apexManagedInspection) Close() error {
	if i.pidfd < 0 {
		return nil
	}
	err := unix.Close(i.pidfd)
	i.pidfd = -1
	return err
}
