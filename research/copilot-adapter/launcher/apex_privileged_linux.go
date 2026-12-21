//go:build linux

package launcher

import (
	"errors"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// InspectApexManagedProcess is intended for a bounded root-owned manager.
// The caller must authenticate managerPID and managerUID and supply trusted configuration.
func InspectApexManagedProcess(cfg ApexSystemdConfig, name string, pid int, uid uint32, managerPID int, managerUID uint32) error {
	if os.Geteuid() != 0 || pid <= 1 || uid == 0 || managerPID <= 1 || managerUID == 0 || managerPID == pid ||
		ValidateApexManagerControl(name, []string{"--system", "--no-ask-password", "--no-pager", "stop", name}) != nil {
		return errors.New("invalid privileged inspection")
	}
	managerFD, err := unix.PidfdOpen(managerPID, 0)
	if err != nil {
		return err
	}
	defer unix.Close(managerFD)
	for _, ns := range []string{"net", "cgroup"} {
		own, err := os.Stat("/proc/self/ns/" + ns)
		if err != nil {
			return err
		}
		manager, err := os.Stat("/proc/" + strconv.Itoa(managerPID) + "/ns/" + ns)
		if err != nil || !os.SameFile(own, manager) {
			return errors.New("manager namespace mismatch")
		}
	}
	group, err := openApexSystemdGroup(name)
	if err != nil {
		return err
	}
	defer group.Close()
	executable := apexSupervisor
	if cfg.InProcess {
		if !cfg.loopback() || validateApexInProcessManifest(cfg.Manifest) != nil {
			return errors.New("invalid managed in-process configuration")
		}
		executable = apexAdapter
	}
	supervisor, err := inspectApexExecutable(pid, uid, cfg.Root, cfg.Manifest, group, cfg.Limits, executable)
	if err != nil {
		return err
	}
	defer supervisor.Close()
	if err := supervisor.Check(); err != nil {
		return err
	}
	if cfg.InProcess {
		if err := inspectApexDescriptors("/proc/"+strconv.Itoa(pid), supervisor.pidfd, group, name, managerPID, managerUID); err != nil {
			return err
		}
		if err := supervisor.Check(); err != nil {
			return err
		}
	}
	return apexProcessAlive(managerFD)
}
