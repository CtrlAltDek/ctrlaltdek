//go:build linux

package launcher

import (
	"os"
	"strings"
	"testing"
)

func TestApexManifestRequiresBothEntrypoints(t *testing.T) {
	valid := []RootFile{
		{Path: apexSupervisor, SHA256: strings.Repeat("a", 64), Executable: true},
		{Path: apexAdapter, SHA256: strings.Repeat("b", 64), Executable: true},
	}
	if err := validateApexManifest(valid); err != nil {
		t.Fatal(err)
	}
	for name, entries := range map[string][]RootFile{
		"missing supervisor": valid[1:],
		"missing adapter":    valid[:1],
		"non-executable adapter": {
			valid[0], {Path: apexAdapter, SHA256: strings.Repeat("b", 64)},
		},
		"duplicate adapter": {valid[0], valid[1], valid[1]},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateApexManifest(entries); err == nil {
				t.Fatal("invalid manifest accepted")
			}
		})
	}
}

func TestApexCopilotRuntimeRequiresLibutil(t *testing.T) {
	digest := strings.Repeat("a", 64)
	manifest := []RootFile{
		{Path: apexSupervisor, SHA256: digest, Executable: true},
		{Path: apexAdapter, SHA256: digest, Executable: true},
		{Path: apexCopilotAMD64Runtime, SHA256: digest},
	}
	if err := validateApexManifest(manifest); err == nil {
		t.Fatal("runtime missing libutil accepted")
	}
	manifest = append(manifest, RootFile{Path: apexRuntimeLibutil, SHA256: digest})
	if err := validateApexManifest(manifest); err != nil {
		t.Fatal(err)
	}
	manifest[len(manifest)-1].Executable = true
	if err := validateApexManifest(manifest); err == nil {
		t.Fatal("executable libutil accepted")
	}
}

func TestApexPreflightRejectsUntrustedInputs(t *testing.T) {
	limits := Limits{MemoryBytes: 1024, CPUQuotaUS: 1000, CPUPeriodUS: 1000, PIDs: 1}
	if err := PreflightApexRoot("/", nil, limits); err == nil {
		t.Fatal("host root accepted")
	}
	if err := PreflightApexRoot("/", nil, Limits{}); err == nil {
		t.Fatal("unbounded limits accepted")
	}
	if err := InspectApexCgroup(nil, limits); err == nil {
		t.Fatal("missing cgroup accepted")
	}
	dir, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := InspectApexCgroup(dir, limits); err == nil {
		t.Fatal("non-cgroup filesystem accepted")
	}
	if err := InspectApexProcess(os.Getpid(), uint32(os.Geteuid())); err == nil {
		t.Fatal("launcher UID accepted as a dedicated service UID")
	}
}

func TestApexCgroupLimitEvidence(t *testing.T) {
	limits := Limits{MemoryBytes: 1024, CPUQuotaUS: 1000, CPUPeriodUS: 1000, PIDs: 8}
	values := map[string]string{
		"memory.max": "1024\n", "memory.swap.max": "0\n", "memory.oom.group": "1\n",
		"cpu.max": "1000 1000\n", "pids.max": "8\n",
	}
	read := func(name string) (string, error) {
		value, ok := values[name]
		if !ok {
			return "", os.ErrNotExist
		}
		return value, nil
	}
	if err := validateApexCgroupLimits(limits, read); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"memory.max", "memory.swap.max", "memory.oom.group", "cpu.max", "pids.max"} {
		t.Run(name, func(t *testing.T) {
			old := values[name]
			values[name] = "max\n"
			if err := validateApexCgroupLimits(limits, read); err == nil {
				t.Fatal("mismatched limit accepted")
			}
			delete(values, name)
			if err := validateApexCgroupLimits(limits, read); err == nil {
				t.Fatal("missing limit accepted")
			}
			values[name] = old
		})
	}
}

func TestApexStatusRequiresAllRestrictions(t *testing.T) {
	const valid = "Uid:\t1234 1234 1234 1234\nGid:\t1234 1234 1234 1234\nGroups:\t1234\nCapInh:\t0000\nCapPrm:\t0000\nCapEff:\t0000\n" +
		"CapBnd:\t0000\nCapAmb:\t0000\nNoNewPrivs:\t1\nSeccomp:\t2\n"
	if err := validateApexStatus(valid, 1234); err != nil {
		t.Fatal(err)
	}
	for name, status := range map[string]string{
		"missing":        strings.Replace(valid, "CapBnd:\t0000\n", "", 1),
		"duplicate":      valid + "CapEff:\t0\n",
		"saved uid":      strings.Replace(valid, "1234 1234 1234 1234", "1234 1234 0 1234", 1),
		"saved gid":      strings.Replace(valid, "Gid:\t1234 1234 1234 1234", "Gid:\t1234 0 1234 1234", 1),
		"extra group":    strings.Replace(valid, "Groups:\t1234", "Groups:\t1234 27", 1),
		"missing groups": strings.Replace(valid, "Groups:\t1234\n", "", 1),
		"capability":     strings.Replace(valid, "CapBnd:\t0000", "CapBnd:\t0001", 1),
		"invalid mask":   strings.Replace(valid, "CapEff:\t0000", "CapEff:\tzzz", 1),
		"no new privs":   strings.Replace(valid, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1),
		"seccomp absent": strings.Replace(valid, "Seccomp:\t2", "Seccomp:\t0", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateApexStatus(status, 1234); err == nil {
				t.Fatal("unsafe process status accepted")
			}
		})
	}
}

func TestApexRoutesRequireLoopbackOnly(t *testing.T) {
	const header = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
	const loop4 = "lo 0000007F 00000000 0001 0 0 0 000000FF 0 0 0\n"
	const reject6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000000 00000000 00200200 lo\n"
	const loop6 = "00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000000 00000000 80200001 lo\n"
	if err := validateApexRoutes(header+loop4, reject6+loop6); err != nil {
		t.Fatal(err)
	}
	for name, routes := range map[string][2]string{
		"missing IPv4":   {"", reject6},
		"missing IPv6":   {header, ""},
		"IPv4 external":  {header + strings.Replace(loop4, "lo ", "eth0 ", 1), reject6},
		"IPv4 default":   {header + strings.Replace(loop4, "0000007F", "00000000", 1), reject6},
		"IPv4 gateway":   {header + strings.Replace(loop4, "00000000", "0100007F", 1), reject6},
		"IPv6 external":  {header, strings.Replace(loop6, " lo", " eth0", 1)},
		"IPv6 default":   {header, strings.Replace(reject6, "00200200", "00000001", 1)},
		"IPv6 malformed": {header, "bad\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateApexRoutes(routes[0], routes[1]); err == nil {
				t.Fatal("unsafe or unavailable route evidence accepted")
			}
		})
	}
}

func TestApexMountsRequireConfinedLayout(t *testing.T) {
	const valid = `1 0 1:1 /root / ro,nosuid - ext4 /dev/root rw
2 1 0:1 / /dev ro,nosuid,noexec - tmpfs tmpfs rw
3 2 0:2 / /dev/pts ro,nosuid,nodev,noexec - tmpfs tmpfs rw,size=4k,mode=000
4 2 0:3 / /dev/mqueue ro,nosuid,nodev,noexec - tmpfs tmpfs rw,size=4k,mode=000
5 2 0:4 / /dev/hugepages ro,nosuid,nodev,noexec - tmpfs tmpfs rw,size=4k,mode=000
6 2 0:5 / /dev/shm rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=16384k
7 1 0:6 /systemd/inaccessible/dir /home ro,nosuid,nodev,noexec - tmpfs tmpfs rw
8 1 0:6 /systemd/inaccessible/dir /root ro,nosuid,nodev,noexec - tmpfs tmpfs rw
9 1 0:7 / /proc rw,nosuid,nodev,noexec - proc proc rw,hidepid=invisible,subset=pid
10 1 0:8 / /run rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=524288k
11 10 0:9 / /run/ctrlaltdek rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=65536k
12 11 0:6 /socket /run/ctrlaltdek/supervisor.sock ro,nosuid,nodev - tmpfs tmpfs rw
13 1 0:10 / /sys ro,nosuid,nodev,noexec - sysfs sysfs rw
14 13 0:11 / /sys/fs/cgroup ro,nosuid,nodev,noexec - cgroup2 cgroup2 rw
15 1 0:12 / /tmp ro,nosuid,nodev,noexec - tmpfs tmpfs rw,size=4k,mode=000
16 1 0:13 / /var/tmp ro,nosuid,nodev,noexec - tmpfs tmpfs rw,size=4k,mode=000
`
	if err := validateApexMounts(valid); err != nil {
		t.Fatal(err)
	}
	for name, mounts := range map[string]string{
		"host tmp":       strings.Replace(valid, "/ /tmp ro,nosuid,nodev,noexec - tmpfs tmpfs rw,size=4k,mode=000", "/host /tmp rw,nosuid - ext4 /dev/root rw", 1),
		"shared shm":     strings.Replace(valid, "rw,size=16384k", "rw", 1),
		"writable sys":   strings.Replace(valid, "/sys ro,nosuid,nodev,noexec", "/sys rw,nosuid,nodev,noexec", 1),
		"writable child": strings.Replace(valid, "/sys/fs/cgroup ro,nosuid,nodev,noexec", "/sys/fs/cgroup rw,nosuid,nodev,noexec", 1),
		"proc visible":   strings.Replace(valid, "hidepid=invisible,subset=pid", "subset=pid", 1),
		"unbounded run":  strings.Replace(valid, "size=524288k", "size=999999k", 1),
		"missing mount":  strings.Replace(valid, "16 1 0:13 / /var/tmp ro,nosuid,nodev,noexec - tmpfs tmpfs rw,size=4k,mode=000\n", "", 1),
		"duplicate":      valid + "17 1 0:14 / /tmp ro,nosuid,nodev,noexec - tmpfs tmpfs rw,size=4k,mode=000\n",
		"unknown":        valid + "17 1 0:14 / /secrets ro,nosuid,nodev,noexec - tmpfs tmpfs rw\n",
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateApexMounts(mounts); err == nil {
				t.Fatal("unsafe or unavailable mount evidence accepted")
			}
		})
	}
}

func TestApexInterfacesRequireOnlyLoopback(t *testing.T) {
	const dev = "Inter-| Receive | Transmit\n face |bytes packets\n lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
	if err := validateApexInterfaces(dev); err != nil {
		t.Fatal(err)
	}
	for name, evidence := range map[string]string{
		"external interface": dev + " eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
		"missing loopback":   "Inter-| Receive\n face |bytes\n",
		"bad counter":        strings.Replace(dev, "lo: 0", "lo: x", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateApexInterfaces(evidence); err == nil {
				t.Fatal("unsafe network evidence accepted")
			}
		})
	}
}
