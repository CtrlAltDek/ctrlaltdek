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
	apexSupervisor           = "opt/ctrlaltdek/provider-supervisor"
	apexAdapter              = "opt/ctrlaltdek/provider-adapter"
	apexAdapterGuard         = "opt/ctrlaltdek/adapter-exec-guard"
	apexReadLimit            = 1 << 20
	apexCopilotAMD64Runtime  = "opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/prebuilds/linux-x64/runtime.node"
	apexCopilotAMD64Entry    = "opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/index.js"
	apexRuntimeLibutil       = "lib/x86_64-linux-gnu/libutil.so.1"
	apexRuntimeLibssl        = "lib/x86_64-linux-gnu/libssl.so.3"
	apexRuntimeLibcrypto     = "lib/x86_64-linux-gnu/libcrypto.so.3"
	apexRuntimeCABundle      = "etc/ssl/certs/ca-certificates.crt"
	apexAdapterGuardHash     = "516c966878f4428f764e43c2cd930f4f8deb4da021f0e943c66bab511ec17825"
	apexInProcessRuntimeHash = "5ed825be285326462830f01a1442b865f299e8662289e81044217f92f61b2aeb"
	apexInProcessEntryHash   = "f11e2451a0678348b9d7830325c0ffe239554caf351f12e6d1e6a13c6b93b9ef"
	apexPackageDir           = "opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/"
)

var apexPackageHashes = map[string]string{
	".extraction-complete":                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	"app.js":                              "f9c7ccd05ed044ae5da76aef9347cec40bf7ed77c054a49c4c8baff321b5995d",
	"cli-main.js":                         "1bfee646df407d65eefaa953eada625e2d0cbf20bf7341763f1578baee2d3ff0",
	"index.js":                            apexInProcessEntryHash,
	"restart-supervisor.js":               "8b24c520e61f5235f11a5df616ff11ff78d4d85f768ae9b324c2d33157e57cfc",
	"prebuilds/linux-x64/cli-native.node": "927d9bfa11b44d2deb49d6ca6caf063610015a0f940cae4c2e9cba9e490e858e",
	"prebuilds/linux-x64/runtime.node":    apexInProcessRuntimeHash,
}

func validateApexPackage(manifest []RootFile) error {
	found := make(map[string]bool)
	for _, entry := range manifest {
		if !strings.HasPrefix(entry.Path, "opt/ctrlaltdek/cache/") {
			continue
		}
		name := strings.TrimPrefix(entry.Path, apexPackageDir)
		hash, ok := apexPackageHashes[name]
		if !strings.HasPrefix(entry.Path, apexPackageDir) || !ok || found[name] ||
			entry.Executable || entry.SHA256 != hash {
			return fmt.Errorf("unapproved Apex package file %q", entry.Path)
		}
		found[name] = true
	}
	if len(found) != len(apexPackageHashes) {
		return errors.New("Apex package is incomplete")
	}
	return nil
}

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

func validateApexInProcessManifest(entries []RootFile) error {
	found := map[string]bool{
		apexAdapterGuard: false, apexAdapter: false, apexCopilotAMD64Runtime: false,
		apexCopilotAMD64Entry: false, apexRuntimeLibutil: false, apexRuntimeLibssl: false,
		apexRuntimeLibcrypto: false, apexRuntimeCABundle: false,
	}
	for _, entry := range entries {
		if _, ok := found[entry.Path]; !ok {
			continue
		}
		executable := entry.Path == apexAdapterGuard || entry.Path == apexAdapter
		if found[entry.Path] || entry.Executable != executable {
			return errors.New("invalid in-process runtime manifest")
		}
		switch entry.Path {
		case apexAdapterGuard:
			if entry.SHA256 != apexAdapterGuardHash {
				return errors.New("in-process adapter guard hash mismatch")
			}
		case apexCopilotAMD64Runtime:
			if entry.SHA256 != apexInProcessRuntimeHash {
				return errors.New("in-process runtime hash mismatch")
			}
		case apexCopilotAMD64Entry:
			if entry.SHA256 != apexInProcessEntryHash {
				return errors.New("in-process runtime entry hash mismatch")
			}
		}
		found[entry.Path] = true
	}
	for _, present := range found {
		if !present {
			return errors.New("in-process runtime manifest is incomplete")
		}
	}
	return validateApexPackage(entries)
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
	mounts, err := readApexProc(filepath.Join(proc, "mountinfo"))
	if err != nil {
		return err
	}
	if err := validateApexMounts(mounts); err != nil {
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
	routes4, err := readApexProc(filepath.Join(proc, "net/route"))
	if err != nil {
		return err
	}
	routes6, err := readApexProc(filepath.Join(proc, "net/ipv6_route"))
	if err != nil {
		return err
	}
	if err := validateApexRoutes(routes4, routes6); err != nil {
		return err
	}
	return apexProcessAlive(pidfd)
}

// validateApexMounts checks the effective Apex layout, not merely requested
// systemd properties. Read-only sysfs still exposes host metadata.
func validateApexMounts(value string) error {
	required := map[string]bool{
		"/": false, "/dev": false, "/dev/pts": false, "/dev/shm": false,
		"/dev/mqueue": false, "/dev/hugepages": false, "/home": false, "/root": false,
		"/proc": false, "/run": false, "/run/ctrlaltdek": false,
		"/run/ctrlaltdek/supervisor.sock": false, "/sys": false, "/tmp": false, "/var/tmp": false,
	}
	seen := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(value), "\n") {
		before, after, ok := strings.Cut(line, " - ")
		fields, fs := strings.Fields(before), strings.Fields(after)
		if !ok || len(fields) < 6 || len(fs) != 3 || strings.Contains(fields[4], "\\") {
			return errors.New("invalid mount evidence")
		}
		root, path, options, fstype, super := fields[3], fields[4], fields[5], fs[0], fs[2]
		if seen[path] {
			return errors.New("duplicate mount target")
		}
		seen[path] = true
		if _, ok := required[path]; ok {
			required[path] = true
		}
		ro := apexMountOptions(options, "ro", "nosuid", "nodev", "noexec")
		rw := apexMountOptions(options, "rw", "nosuid", "nodev", "noexec")
		switch path {
		case "/":
			if !apexMountOptions(options, "ro", "nosuid") {
				return errors.New("runtime root is not read-only")
			}
		case "/dev":
			if fstype != "tmpfs" || !apexMountOptions(options, "ro", "nosuid", "noexec") {
				return errors.New("private device mount unavailable")
			}
		case "/dev/pts", "/dev/mqueue", "/dev/hugepages", "/tmp", "/var/tmp":
			if fstype != "tmpfs" || root != "/" || !ro ||
				!apexMountOptions(super, "size=4k", "mode=000") {
				return fmt.Errorf("unsafe private mount %s", path)
			}
		case "/dev/shm":
			if fstype != "tmpfs" || root != "/" || !rw || !apexMountOptions(super, "size=16384k") {
				return errors.New("private shared memory unavailable")
			}
		case "/home", "/root":
			if fstype != "tmpfs" || root != "/systemd/inaccessible/dir" || !ro {
				return fmt.Errorf("host directory %s is not masked", path)
			}
		case "/proc":
			if fstype != "proc" || root != "/" || !rw ||
				!apexMountOptions(super, "hidepid=invisible", "subset=pid") {
				return errors.New("private proc mount unavailable")
			}
		case "/run", "/run/ctrlaltdek":
			size := "size=524288k"
			if path == "/run/ctrlaltdek" {
				size = "size=65536k"
			}
			if fstype != "tmpfs" || root != "/" || !rw || !apexMountOptions(super, size) {
				return fmt.Errorf("unsafe state mount %s", path)
			}
		case "/run/ctrlaltdek/supervisor.sock":
			if fstype != "tmpfs" || !apexMountOptions(options, "ro", "nosuid", "nodev") {
				return errors.New("supervisor socket mount unavailable")
			}
		case "/run/host/.os-release-stage", "/run/systemd/incoming":
			if fstype != "tmpfs" || !strings.HasPrefix(root, "/systemd/propagate/") ||
				!apexMountOptions(options, "ro", "nosuid", "nodev") {
				return fmt.Errorf("unsafe systemd mount %s", path)
			}
		case "/sys":
			if fstype != "sysfs" || root != "/" || !ro {
				return errors.New("sysfs is not read-only")
			}
		default:
			allowed := map[string]bool{
				"sysfs": true, "efivarfs": true, "bpf": true, "cgroup2": true, "fusectl": true,
				"pstore": true, "configfs": true, "debugfs": true, "tracefs": true, "securityfs": true,
			}
			if !strings.HasPrefix(path, "/sys/") || root != "/" || !ro || !allowed[fstype] {
				return fmt.Errorf("unexpected or writable mount %s", path)
			}
		}
	}
	for path, found := range required {
		if !found {
			return fmt.Errorf("required mount %s unavailable", path)
		}
	}
	return nil
}

func apexMountOptions(value string, required ...string) bool {
	options := strings.Split(value, ",")
	for _, want := range required {
		found := false
		for _, option := range options {
			if option == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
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
		"Uid": false, "Gid": false, "Groups": false, "CapInh": false, "CapPrm": false, "CapEff": false,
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
		case "Uid", "Gid":
			if len(fields) != 4 {
				return errors.New("invalid process UID state")
			}
			for _, field := range fields {
				id, err := strconv.ParseUint(field, 10, 32)
				if err != nil || id != uint64(uid) {
					return errors.New("process UID does not match the service UID")
				}
			}
		case "Groups":
			if len(fields) > 1 {
				return errors.New("unexpected supplementary groups")
			}
			if len(fields) == 1 {
				id, err := strconv.ParseUint(fields[0], 10, 32)
				if err != nil || id != uint64(uid) {
					return errors.New("unexpected supplementary group")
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

// validateApexRoutes accepts only loopback routes and the IPv6 reject route.
func validateApexRoutes(ipv4, ipv6 string) error {
	lines := strings.Split(strings.TrimSpace(ipv4), "\n")
	if len(lines) == 0 || !strings.HasPrefix(strings.TrimSpace(lines[0]), "Iface") {
		return errors.New("IPv4 route evidence unavailable")
	}
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) != 11 || fields[0] != "lo" || fields[2] != "00000000" ||
			len(fields[1]) != 8 || len(fields[7]) != 8 {
			return errors.New("unexpected IPv4 route")
		}
		destination, err1 := strconv.ParseUint(fields[1], 16, 32)
		mask, err2 := strconv.ParseUint(fields[7], 16, 32)
		flags, err3 := strconv.ParseUint(fields[3], 16, 32)
		if err1 != nil || err2 != nil || err3 != nil || destination&0xff != 127 ||
			mask&0xff != 0xff || flags&2 != 0 {
			return errors.New("IPv4 route is not confined to loopback")
		}
	}
	if strings.TrimSpace(ipv6) == "" {
		return errors.New("IPv6 route evidence unavailable")
	}
	const zero = "00000000000000000000000000000000"
	const loopback = "00000000000000000000000000000001"
	for _, line := range strings.Split(strings.TrimSpace(ipv6), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 10 || fields[9] != "lo" || fields[2] != zero || fields[3] != "00" ||
			fields[4] != zero {
			return errors.New("unexpected IPv6 route")
		}
		flags, err := strconv.ParseUint(fields[8], 16, 32)
		if err != nil || !((fields[0] == loopback && fields[1] == "80") ||
			(fields[0] == zero && fields[1] == "00" && flags&0x200 != 0)) {
			return errors.New("IPv6 route is not confined to loopback")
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
