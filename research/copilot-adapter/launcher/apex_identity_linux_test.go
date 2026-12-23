//go:build linux

package launcher

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestApexCgroupEvidence(t *testing.T) {
	for _, path := range []string{"/", "/user.slice/example.scope", "/a b"} {
		got, err := parseApexCgroup("0::" + path + "\n")
		if err != nil || got != path {
			t.Fatalf("valid cgroup %q rejected: %v", path, err)
		}
	}
	for _, value := range []string{"", "1:cpu:/x\n", "0::relative\n", "0::/a/../b\n", "0::/a\n0::/b\n", "0::/a\x00b\n"} {
		if _, err := parseApexCgroup(value); err == nil {
			t.Fatalf("invalid cgroup %q accepted", value)
		}
	}
	for _, test := range []struct {
		value string
		pid   int
		want  bool
	}{
		{"123\n1234\n", 123, true},
		{"1234\n", 123, false},
		{"123\n", 1, false},
		{" 123\n", 123, false},
	} {
		if got := apexCgroupContains(test.value, test.pid); got != test.want {
			t.Errorf("membership %q for %d = %v", test.value, test.pid, got)
		}
	}
}

func TestApexSupervisorExecutableHash(t *testing.T) {
	file, err := os.Open("/usr/bin/true")
	if err != nil {
		t.Skipf("system executable unavailable: %v", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || checkExecutableMetadata(info) != nil {
		t.Skip("system executable does not have trusted metadata")
	}
	content, err := os.ReadFile("/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(content)
	if err := verifyApexSupervisorFile(file, hex.EncodeToString(hash[:])); err != nil {
		t.Fatal(err)
	}
	if err := verifyApexSupervisorFile(file, strings.Repeat("0", 64)); err == nil {
		t.Fatal("mismatched executable hash accepted")
	}
}

func TestApexGuardEvidenceFailsClosed(t *testing.T) {
	status := "Seccomp:\t2\nSeccomp_filters:\t3\n"
	limits := "Limit                     Soft Limit           Hard Limit           Units\nMax open files            1024                 1024                 files\n"
	if err := validateApexGuardEvidence(status, limits); err != nil {
		t.Fatal(err)
	}
	for name, evidence := range map[string][2]string{
		"missing filter count": {"Seccomp:\t2\n", limits},
		"single filter":        {"Seccomp_filters:\t1\n", limits},
		"duplicate filter":     {status + "Seccomp_filters:\t3\n", limits},
		"missing limit":        {status, ""},
		"raised hard limit":    {status, strings.Replace(limits, "1024                 1024", "1024                 4096", 1)},
		"duplicate limit":      {status, limits + limits},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateApexGuardEvidence(evidence[0], evidence[1]); err == nil {
				t.Fatal("incomplete or unsafe guard evidence accepted")
			}
		})
	}
}

func TestApexPinnedProcessIdentity(t *testing.T) {
	pid := os.Getpid()
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Skipf("pidfd unavailable: %v", err)
	}
	defer func() {
		if pidfd >= 0 {
			_ = unix.Close(pidfd)
		}
	}()
	proc, err := os.Open("/proc/self")
	if err != nil {
		t.Fatal(err)
	}
	defer proc.Close()
	root, err := os.Open("/proc/self/root")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Close()
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	path, err := parseApexCgroup(string(membership))
	if err != nil {
		t.Skipf("unified cgroup unavailable: %v", err)
	}
	group, err := os.Open(filepath.Join("/sys/fs/cgroup", path))
	if err != nil {
		t.Skipf("process cgroup inaccessible: %v", err)
	}
	defer group.Close()
	if err := inspectApexIdentity(pid, pidfd, proc, root, exe, group); err != nil {
		t.Fatalf("current process identity not verified: %v", err)
	}
	wrong, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	for name, args := range map[string][3]*os.File{
		"wrong root":   {wrong, exe, group},
		"wrong exe":    {root, wrong, group},
		"wrong cgroup": {root, exe, wrong},
	} {
		t.Run(name, func(t *testing.T) {
			if err := inspectApexIdentity(pid, pidfd, proc, args[0], args[1], args[2]); err == nil {
				t.Fatal("mismatched identity accepted")
			}
		})
	}
	parent, err := os.Open("/sys/fs/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	parentInfo, err := parent.Stat()
	if err != nil {
		t.Fatal(err)
	}
	groupInfo, err := group.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(parentInfo, groupInfo) {
		if err := inspectApexIdentity(pid, pidfd, proc, root, exe, parent); err == nil {
			t.Fatal("different cgroup v2 directory accepted")
		}
	}
	if err := inspectApexMembership(1<<30, proc, group); err == nil {
		t.Fatal("absent process accepted")
	}
	if err := apexProcessAlive(-1); err == nil {
		t.Fatal("invalid pidfd accepted")
	}
	closed := pidfd
	if err := unix.Close(closed); err != nil {
		t.Fatal(err)
	}
	pidfd = -1
	if err := apexProcessAlive(closed); err == nil {
		t.Fatal("closed pidfd accepted")
	}
}

func TestApexSupervisorRejectsInvalidInputs(t *testing.T) {
	limits := Limits{MemoryBytes: 1024, CPUQuotaUS: 1000, CPUPeriodUS: 1000, PIDs: 1}
	if _, err := InspectApexSupervisor(os.Getpid(), uint32(os.Geteuid()), "/", nil, nil, limits); err == nil {
		t.Fatal("caller UID and missing cgroup accepted")
	}
	s := &ApexSupervisor{pidfd: -1, closed: true}
	if err := s.Check(); err == nil {
		t.Fatal("closed inspection accepted")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var zero ApexSupervisor
	if err := zero.Check(); err == nil {
		t.Fatal("incomplete inspection accepted")
	}
	if err := zero.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestApexExitedPidfd(t *testing.T) {
	if os.Getenv("CAD_APEX_IDENTITY_CHILD") == "1" {
		time.Sleep(time.Minute)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestApexExitedPidfd$")
	cmd.Env = []string{"CAD_APEX_IDENTITY_CHILD=1"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pidfd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Skipf("pidfd unavailable: %v", err)
	}
	defer unix.Close(pidfd)
	if err := cmd.Process.Kill(); err != nil {
		_ = cmd.Wait()
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if err := apexProcessAlive(pidfd); err == nil {
		t.Fatal("exited process accepted")
	}
	if err := inspectApexIdentity(cmd.Process.Pid, pidfd, nil, nil, nil, nil); err == nil {
		t.Fatal("exited process identity accepted")
	}
}
