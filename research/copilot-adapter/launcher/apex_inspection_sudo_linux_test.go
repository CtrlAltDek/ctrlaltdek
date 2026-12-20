//go:build linux && cad_synthetic_apex

package launcher

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type syntheticSudoInspector struct {
	unit                     *ApexSystemdUnit
	sudo, executable         *os.File
	manifest, manifestDigest string
	executableDigest         string
	execute                  func(context.Context, ApexUnitProcess) error
}

func configureSyntheticSudoInspection(u *ApexSystemdUnit, enabled, path, digest, manifest, manifestDigest string) (*syntheticSudoInspector, error) {
	if enabled != "1" || os.Geteuid() == 0 || u == nil || !u.cfg.syntheticLoopback ||
		!validSyntheticApexUnitName(u.name) || !safeApexSystemdPath(path) ||
		!safeApexSystemdPath(manifest) {
		return nil, errors.New("invalid synthetic inspection configuration")
	}
	executable, err := openApexSystemdExecutable(path)
	if err != nil {
		return nil, err
	}
	if err := verifyApexSupervisorFile(executable, digest); err != nil {
		_ = executable.Close()
		return nil, err
	}
	sudo, err := openApexSudo()
	if err != nil {
		_ = executable.Close()
		return nil, err
	}
	s := &syntheticSudoInspector{unit: u, sudo: sudo, executable: executable, manifest: manifest,
		manifestDigest: manifestDigest, executableDigest: digest}
	s.execute = s.run
	return s, nil
}

func (s *syntheticSudoInspector) Close() error {
	return errors.Join(s.sudo.Close(), s.executable.Close())
}

func (s *syntheticSudoInspector) checks(ctx context.Context) apexLifecycleChecks {
	return apexLifecycleChecks{
		inspect: func(process ApexUnitProcess, _ ApexLifecycleConfig) (apexInspection, error) {
			if process.PID <= 1 || process.UID == 0 || process.UID == uint32(os.Geteuid()) || process.Cgroup == nil {
				return nil, errors.New("invalid synthetic supervisor identity")
			}
			fd, err := unix.PidfdOpen(process.PID, 0)
			if err != nil {
				return nil, err
			}
			i := &syntheticSudoInspection{owner: s, ctx: ctx, process: process, pidfd: fd}
			if err := i.Check(); err != nil {
				_ = i.Close()
				return nil, err
			}
			return i, nil
		},
		peer: func(conn *net.UnixConn, inspection apexInspection) error {
			i, ok := inspection.(*syntheticSudoInspection)
			if !ok || i.pidfd < 0 {
				return errors.New("synthetic inspection unavailable")
			}
			return validateApexChannelPeer(conn, i.pidfd, i.process.PID, i.process.UID)
		},
	}
}

type syntheticSudoInspection struct {
	owner   *syntheticSudoInspector
	ctx     context.Context
	process ApexUnitProcess
	pidfd   int
}

func (i *syntheticSudoInspection) verifyUnit() error {
	u := i.owner.unit
	u.mu.Lock()
	invocation := u.invocation
	u.mu.Unlock()
	if !validApexInvocation(invocation) || !validSyntheticApexUnitName(u.name) {
		return errors.New("synthetic unit identity unavailable")
	}
	show, err := u.ops.run(i.ctx, "ctl", "--system", "--no-ask-password", "--no-pager", "--all", "show", u.name,
		"--property=LoadState,ActiveState,MainPID,ControlGroup,RuntimeMaxUSec,RuntimeRandomizedExtraUSec,Description,Type,DynamicUser,Job,InvocationID,Restart,PrivateNetwork,RestrictAddressFamilies")
	if err != nil {
		return err
	}
	p, err := parseApexSystemdProperties(show, "LoadState", "ActiveState", "MainPID", "ControlGroup", "Description",
		"DynamicUser", "Job", "InvocationID", "PrivateNetwork", "RestrictAddressFamilies")
	if err != nil || p["LoadState"] != "loaded" || p["ActiveState"] != "active" ||
		p["MainPID"] != strconv.Itoa(i.process.PID) || p["ControlGroup"] != "/system.slice/"+u.name ||
		p["Description"] != "ctrlaltdek-apex:"+u.name || p["DynamicUser"] != "yes" ||
		!emptyApexJob(p["Job"]) || p["InvocationID"] != invocation || p["PrivateNetwork"] != "yes" ||
		strings.TrimSpace(p["RestrictAddressFamilies"]) != "AF_UNIX AF_INET" {
		return errors.New("synthetic unit identity changed")
	}
	group, err := u.ops.openGroup(u.name)
	if err != nil {
		return err
	}
	defer group.Close()
	a, errA := group.Stat()
	b, errB := i.process.Cgroup.Stat()
	if errA != nil || errB != nil || !os.SameFile(a, b) {
		return errors.New("synthetic cgroup identity changed")
	}
	return apexProcessAlive(i.pidfd)
}

func (i *syntheticSudoInspection) Check() error {
	if i.pidfd < 0 || i.ctx == nil || i.ctx.Err() != nil {
		return errors.New("synthetic inspection expired")
	}
	if _, ok := i.ctx.Deadline(); !ok {
		return errors.New("synthetic inspection must be bounded")
	}
	if err := apexProcessAlive(i.pidfd); err != nil {
		return err
	}
	if err := i.verifyUnit(); err != nil {
		return err
	}
	if i.owner.execute == nil {
		return errors.New("synthetic privileged inspector unavailable")
	}
	if err := i.owner.execute(i.ctx, i.process); err != nil {
		return err
	}
	return i.verifyUnit()
}

func (s *syntheticSudoInspector) run(ctx context.Context, process ApexUnitProcess) error {
	if err := recheckApexSudoTarget(s.executable); err != nil {
		return err
	}
	if info, err := s.sudo.Stat(); err != nil || validateApexSudoMetadata(info) != nil {
		return errors.New("verified sudo unavailable")
	}
	if err := verifyApexSupervisorFile(s.executable, s.executableDigest); err != nil {
		return err
	}
	args := s.args(process)
	cmd := exec.CommandContext(ctx, fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), s.sudo.Fd()), args...)
	cmd.Args[0] = apexSudoPath
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	cmd.WaitDelay = 250 * time.Millisecond
	if err := cmd.Run(); err != nil {
		return errors.New("synthetic privileged inspection failed")
	}
	return nil
}

func (s *syntheticSudoInspector) args(process ApexUnitProcess) []string {
	return []string{"-n", "--", fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), s.executable.Fd()),
		s.unit.name, strconv.Itoa(process.PID), strconv.FormatUint(uint64(process.UID), 10),
		strconv.Itoa(os.Getpid()), s.unit.cfg.Root, s.manifest, s.manifestDigest}
}

func (i *syntheticSudoInspection) Close() error {
	if i.pidfd < 0 {
		return nil
	}
	err := unix.Close(i.pidfd)
	i.pidfd = -1
	return err
}
