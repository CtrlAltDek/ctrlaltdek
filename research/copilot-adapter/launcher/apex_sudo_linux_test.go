//go:build linux && cad_synthetic_apex

package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const apexSudoPath = "/usr/bin/sudo"

func validateApexSudoMetadata(info os.FileInfo) error {
	if info == nil || !info.Mode().IsRegular() || !ownedBy(info, 0) ||
		info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0111 == 0 ||
		info.Mode()&os.ModeSetuid == 0 || info.Mode()&os.ModeSetgid != 0 {
		return errors.New("sudo must be a root-owned, non-writable setuid executable")
	}
	return nil
}

func openApexSudo() (*os.File, error) {
	if err := validateTrustedPath(apexSudoPath, false); err != nil {
		return nil, err
	}
	fd, err := unix.Open(apexSudoPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "apex-sudo")
	info, err := file.Stat()
	if err == nil {
		err = validateApexSudoMetadata(info)
	}
	if err == nil {
		if _, xerr := unix.Fgetxattr(fd, "security.capability", nil); xerr == nil {
			err = errors.New("sudo must not have file capabilities")
		} else if xerr != unix.ENODATA && xerr != unix.EOPNOTSUPP {
			err = xerr
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func apexSyntheticSudoArgs(u *ApexSystemdUnit, which string, args []string) ([]string, error) {
	if u == nil || !u.cfg.syntheticLoopback || !validSyntheticApexUnitName(u.name) {
		return nil, errors.New("sudo is restricted to the synthetic Apex unit")
	}
	var target *os.File
	switch which {
	case "run":
		target = u.runFile
		if !slices.Equal(args, u.startArgs()) {
			return nil, errors.New("sudo rejected altered synthetic unit arguments")
		}
	case "ctl":
		target = u.ctlFile
		if !validSyntheticSystemctlArgs(u.name, args) {
			return nil, errors.New("sudo rejected systemctl arguments")
		}
	default:
		return nil, errors.New("sudo rejected manager executable")
	}
	if target == nil {
		return nil, errors.New("verified manager executable unavailable")
	}
	return append([]string{"-n", "--", fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), target.Fd())}, args...), nil
}

func validSyntheticApexUnitName(name string) bool {
	const prefix, suffix = "ctrlaltdek-apex-", ".service"
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
		return false
	}
	return validApexInvocation(strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix))
}

func validSyntheticSystemctlArgs(name string, args []string) bool {
	base := []string{"--system", "--no-ask-password", "--no-pager"}
	for _, tail := range [][]string{
		{"show", "--property=Version", "--value"},
		{"--all", "show", name, "--property=LoadState,ActiveState,Job,ControlGroup,InvocationID"},
		{"--all", "show", name, "--property=LoadState,ActiveState,MainPID,ControlGroup,RuntimeMaxUSec,RuntimeRandomizedExtraUSec,Description,Type,DynamicUser,Job,InvocationID,Restart,PrivateNetwork,RestrictAddressFamilies"},
		{"--all", "show", name, "--property=LoadState,Description,ControlGroup,InvocationID"},
		{"--all", "show", name, "--property=LoadState,ActiveState,MainPID,ControlGroup,Restart,Job,Description,InvocationID"},
		{"kill", "--kill-whom=all", "--signal=KILL", name},
		{"stop", name},
	} {
		if slices.Equal(args, append(slices.Clone(base), tail...)) {
			return true
		}
	}
	return false
}

func recheckApexSudoTarget(file *os.File) error {
	if file == nil {
		return errors.New("verified manager executable unavailable")
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if err := checkExecutableMetadata(info); err != nil {
		return err
	}
	if _, err := unix.Fgetxattr(int(file.Fd()), "security.capability", nil); err == nil {
		return errors.New("manager executable has file capabilities")
	} else if err != unix.ENODATA && err != unix.EOPNOTSUPP {
		return err
	}
	return nil
}

func syntheticManagerError(which string, err error, output []byte) error {
	if len(output) > 4096 {
		output = output[:4096]
	}
	return fmt.Errorf("synthetic %s command failed: %w; output=%q", which, err, output)
}

func configureApexSyntheticSudo(u *ApexSystemdUnit, enabled string) (func(), error) {
	if enabled == "" {
		return func() {}, nil
	}
	if enabled != "1" || os.Geteuid() == 0 || u == nil || !u.cfg.syntheticLoopback {
		return nil, errors.New("invalid synthetic sudo opt-in or operator")
	}
	sudo, err := openApexSudo()
	if err != nil {
		return nil, fmt.Errorf("verified sudo unavailable: %w", err)
	}
	u.ops.run = func(ctx context.Context, which string, args ...string) (string, error) {
		if ctx == nil || ctx.Err() != nil {
			return "", errors.New("active sudo context required")
		}
		if _, ok := ctx.Deadline(); !ok {
			return "", errors.New("bounded sudo context required")
		}
		argv, err := apexSyntheticSudoArgs(u, which, args)
		if err != nil {
			return "", err
		}
		target := u.ctlFile
		if which == "run" {
			target = u.runFile
		}
		if err := recheckApexSudoTarget(target); err != nil {
			return "", err
		}
		if info, err := sudo.Stat(); err != nil || validateApexSudoMetadata(info) != nil {
			return "", errors.New("verified sudo became unavailable")
		}
		cmd := exec.CommandContext(ctx, fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), sudo.Fd()), argv...)
		cmd.Args[0] = apexSudoPath
		cmd.Env = []string{"LANG=C", "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
		cmd.WaitDelay = 250 * time.Millisecond
		var output apexBoundedOutput
		cmd.Stdout, cmd.Stderr = &output, &output
		err = cmd.Run()
		if err != nil {
			return "", syntheticManagerError(which, err, output.data)
		}
		return string(output.data), err
	}
	return func() { _ = sudo.Close() }, nil
}
