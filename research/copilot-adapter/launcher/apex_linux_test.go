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
	const valid = "Uid:\t1234 1234 1234 1234\nCapInh:\t0000\nCapPrm:\t0000\nCapEff:\t0000\n" +
		"CapBnd:\t0000\nCapAmb:\t0000\nNoNewPrivs:\t1\nSeccomp:\t2\n"
	if err := validateApexStatus(valid, 1234); err != nil {
		t.Fatal(err)
	}
	for name, status := range map[string]string{
		"missing":        strings.Replace(valid, "CapBnd:\t0000\n", "", 1),
		"duplicate":      valid + "CapEff:\t0\n",
		"saved uid":      strings.Replace(valid, "1234 1234 1234 1234", "1234 1234 0 1234", 1),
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
