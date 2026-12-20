//go:build linux

package launcher

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	apexSupervisor          = "opt/ctrlaltdek/provider-supervisor"
	apexAdapter             = "opt/ctrlaltdek/provider-adapter"
	apexReadLimit           = 1 << 20
	apexCopilotAMD64Runtime = "opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/prebuilds/linux-x64/runtime.node"
	apexRuntimeLibutil      = "lib/x86_64-linux-gnu/libutil.so.1"
)

// PreflightApexRoot checks a trusted manifest and rootfs, but does not pin the
// root against subsequent mutation or establish a running service's mounts.
func PreflightApexRoot(root string, manifest []RootFile, limits Limits) error {
	if err := validateLimits(limits); err != nil {
		return err
	}
	if err := validateTrustedPath(root, true); err != nil {
		return fmt.Errorf("apex root path: %w", err)
	}
	entries := append([]RootFile(nil), manifest...)
	if err := validateApexManifest(entries); err != nil {
		return err
	}
	return verifyRootFS(root, apexSupervisor, entries)
}

func validateApexManifest(entries []RootFile) error {
	files, err := validateRootManifest(entries, apexSupervisor)
	if err != nil {
		return err
	}
	if adapter, ok := files[apexAdapter]; !ok || !adapter.Executable {
		return errors.New("apex provider adapter must be manifest-listed as executable")
	}
	if _, ok := files[apexCopilotAMD64Runtime]; ok {
		if lib, present := files[apexRuntimeLibutil]; !present || lib.Executable {
			return errors.New("Apex Copilot runtime requires manifest-listed libutil.so.1")
		}
	}
	return nil
}

// InspectApexCgroup checks effective limit files in an open cgroup v2 directory.
// It does not establish process membership or that limits cannot later change.
func InspectApexCgroup(group *os.File, limits Limits) error {
	if group == nil {
		return errors.New("cgroup directory is required")
	}
	if err := validateLimits(limits); err != nil {
		return err
	}
	fd := int(group.Fd())
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil || uint64(fs.Type) != uint64(unix.CGROUP2_SUPER_MAGIC) {
		return errors.New("cgroup v2 filesystem unavailable")
	}
	return validateApexCgroupLimits(limits, func(name string) (string, error) {
		return readCgroupFile(fd, name)
	})
}

func validateApexCgroupLimits(limits Limits, read func(string) (string, error)) error {
	if err := validateLimits(limits); err != nil {
		return err
	}
	for name, want := range map[string]string{
		"memory.max":       strconv.FormatInt(limits.MemoryBytes, 10),
		"memory.swap.max":  "0",
		"memory.oom.group": "1",
		"cpu.max":          fmt.Sprintf("%d %d", limits.CPUQuotaUS, limits.CPUPeriodUS),
		"pids.max":         strconv.FormatInt(limits.PIDs, 10),
	} {
		got, err := read(name)
		if err != nil || strings.TrimSpace(got) != want {
			return fmt.Errorf("cgroup %s limit unavailable or mismatched", name)
		}
	}
	return nil
}

// InspectApexProcess performs limited, read-only diagnostics on a live process.
// Success is not launch authorization: this does not verify its executable,
// mounts, routes, cgroup, descriptors, storage, future state, or cleanup.
func InspectApexProcess(pid int, uid uint32) error {
	if pid <= 1 || uid == 0 || uid == uint32(os.Geteuid()) {
		return errors.New("a distinct unprivileged service UID and process are required")
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fmt.Errorf("pin process: %w", err)
	}
	defer unix.Close(pidfd)
	proc := filepath.Join("/proc", strconv.Itoa(pid))
	return inspectApexProcess(proc, uid, pidfd)
}

func inspectApexProcess(proc string, uid uint32, pidfd int) error {
	if err := apexProcessAlive(pidfd); err != nil {
		return err
	}
	status, err := readApexProc(filepath.Join(proc, "status"))
	if err != nil {
		return err
	}
	if err := validateApexStatus(status, uid); err != nil {
		return err
	}
	hostNet, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return fmt.Errorf("inspect host network namespace: %w", err)
	}
	processNet, err := os.Stat(filepath.Join(proc, "ns/net"))
	if err != nil {
		return fmt.Errorf("inspect process network namespace: %w", err)
	}
	if os.SameFile(hostNet, processNet) {
		return errors.New("process shares the launcher's network namespace")
	}
	devices, err := readApexProc(filepath.Join(proc, "net/dev"))
	if err != nil {
		return err
	}
	if err := validateApexInterfaces(devices); err != nil {
		return err
	}
	return apexProcessAlive(pidfd)
}

func readApexProc(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("read process evidence: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, apexReadLimit+1))
	if err != nil || len(data) > apexReadLimit {
		return "", errors.New("process evidence unavailable or oversized")
	}
	return string(data), nil
}

func validateApexStatus(status string, uid uint32) error {
	required := map[string]bool{
		"Uid": false, "CapInh": false, "CapPrm": false, "CapEff": false,
		"CapBnd": false, "CapAmb": false, "NoNewPrivs": false, "Seccomp": false,
	}
	for _, line := range strings.Split(status, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		seen, wanted := required[key]
		if !wanted {
			continue
		}
		if seen {
			return fmt.Errorf("duplicate process status %s", key)
		}
		required[key] = true
		fields := strings.Fields(value)
		switch key {
		case "Uid":
			if len(fields) != 4 {
				return errors.New("invalid process UID state")
			}
			for _, field := range fields {
				id, err := strconv.ParseUint(field, 10, 32)
				if err != nil || id != uint64(uid) {
					return errors.New("process UID does not match the service UID")
				}
			}
		case "NoNewPrivs", "Seccomp":
			want := "1"
			if key == "Seccomp" {
				want = "2"
			}
			if len(fields) != 1 || fields[0] != want {
				return fmt.Errorf("process %s restriction unavailable", key)
			}
		default:
			if len(fields) != 1 {
				return fmt.Errorf("invalid %s capability state", key)
			}
			mask, err := strconv.ParseUint(fields[0], 16, 64)
			if err != nil || mask != 0 {
				return fmt.Errorf("process %s capabilities not empty", key)
			}
		}
	}
	for key, found := range required {
		if !found {
			return fmt.Errorf("process status missing %s", key)
		}
	}
	return nil
}

func validateApexInterfaces(devices string) error {
	lines := strings.Split(strings.TrimSpace(devices), "\n")
	if len(lines) < 3 || !strings.Contains(lines[0], "Inter-") || !strings.Contains(lines[0], "Receive") ||
		!strings.Contains(lines[1], "face") || !strings.Contains(lines[1], "bytes") {
		return errors.New("network interface evidence unavailable")
	}
	loopback := false
	for _, line := range lines[2:] {
		name, fields, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) != "lo" || loopback || len(strings.Fields(fields)) != 16 {
			return errors.New("unexpected or invalid network interface")
		}
		for _, field := range strings.Fields(fields) {
			if _, err := strconv.ParseUint(field, 10, 64); err != nil {
				return errors.New("invalid network interface counter")
			}
		}
		loopback = true
	}
	if !loopback {
		return errors.New("loopback interface unavailable")
	}
	return nil
}
