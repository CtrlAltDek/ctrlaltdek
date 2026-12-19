//go:build linux

package launcher

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"golang.org/x/sys/unix"
)

// This opt-in test creates one transient system unit containing only the
// synthetic test binary. It does not configure the host or run the provider.
func TestSystemdTransientProbe(t *testing.T) {
	if os.Getenv("CAD_TEST_SYSTEMD_CHILD") == "1" {
		systemdProbeChild(t)
		return
	}
	if os.Getenv("CAD_TEST_SYSTEMD") != "1" {
		t.Skip("set CAD_TEST_SYSTEMD=1 with separately authenticated sudo")
	}
	if os.Geteuid() == 0 {
		t.Fatal("run the probe as the unprivileged operator")
	}
	controllers, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
	if err != nil {
		t.Fatal("cgroup v2 controllers unavailable")
	}
	available := parseControllerList(string(controllers))
	for _, controller := range []string{"cpu", "memory", "pids"} {
		if !available[controller] {
			t.Fatalf("required cgroup controller %q unavailable; refusing to start probe", controller)
		}
	}
	if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
		t.Fatal("noninteractive sudo is required in this terminal")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	dst, err := os.OpenFile(filepath.Join(root, "probe"), os.O_CREATE|os.O_WRONLY, 0555)
	if err != nil {
		_ = src.Close()
		t.Fatal(err)
	}
	_, copyErr := io.Copy(dst, src)
	if err := errors.Join(copyErr, src.Close(), dst.Close()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"dev", "proc", "run", "tmp", "sys"} {
		if err := os.Mkdir(filepath.Join(root, path), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	unit := "ctrlaltdek-probe-" + hex.EncodeToString(random[:])
	parent, child, err := adapterprotocol.NewPrivateSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	defer child.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sudo", "-n", "systemd-run", "--system", "--quiet",
		"--pipe", "--wait", "--collect", "--expand-environment=no", "--unit="+unit,
		"--property=Type=exec", "--property=RootDirectory="+root, "--property=DynamicUser=yes",
		"--property=PrivateNetwork=yes", "--property=PrivateTmp=yes", "--property=PrivateDevices=yes",
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=NoNewPrivileges=yes",
		"--property=CapabilityBoundingSet=", "--property=AmbientCapabilities=",
		"--property=RestrictAddressFamilies=AF_UNIX", "--property=MemoryMax=64M",
		"--property=MemorySwapMax=0", "--property=CPUQuota=50%", "--property=CPUQuotaPeriodSec=100ms", "--property=TasksMax=32",
		"--property=LimitCORE=0", "--property=RuntimeMaxSec=40s",
		"--property=KillMode=control-group", "--setenv=CAD_TEST_SYSTEMD_CHILD=1",
		"/probe", "-test.run=^TestSystemdTransientProbe$")
	cmd.Stdin, cmd.Stdout = child, child
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	finished := false
	defer func() {
		if !finished {
			stop := exec.Command("sudo", "-n", "systemctl", "stop", unit)
			if output, err := stop.CombinedOutput(); err != nil {
				t.Errorf("stop probe unit: %v: %s", err, output)
			}
			_ = cmd.Wait()
		}
	}()
	if err := child.Close(); err != nil {
		t.Fatal(err)
	}
	if err := parent.SetDeadline(time.Now().Add(25 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var ready [5]byte
	if _, err := io.ReadFull(parent, ready[:]); err != nil || string(ready[:]) != "ready" {
		t.Fatalf("probe did not start: %q, %v", ready, err)
	}
	inspectSystemdProbe(t, unit)
	if _, err := parent.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	finished = true
	if err != nil {
		t.Fatalf("probe service failed: %v: %s", err, stderr.String())
	}
}

func systemdProbeChild(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("probe is running as root")
	}
	for _, path := range []string{"/home", "/etc/hostname", "/run/dbus/system_bus_socket", "/bin/sh"} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("host path %q is visible: %v", path, err)
		}
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6, unix.AF_NETLINK} {
		fd, err := unix.Socket(family, unix.SOCK_STREAM, 0)
		if err == nil {
			_ = unix.Close(fd)
			t.Fatalf("socket family %d was allowed", family)
		}
	}
	if _, err := os.Stdout.Write([]byte("ready")); err != nil {
		t.Fatal(err)
	}
	var command [1]byte
	if _, err := io.ReadFull(os.Stdin, command[:]); err != nil || command[0] != 'q' {
		t.Fatalf("probe IPC failed: %v", err)
	}
}

func inspectSystemdProbe(t *testing.T, unit string) {
	t.Helper()
	out, err := exec.Command("systemctl", "show", unit, "--property=MainPID", "--value").Output()
	pid, parseErr := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || parseErr != nil || pid <= 1 {
		t.Fatalf("cannot identify probe PID: %v", err)
	}
	proc := fmt.Sprintf("/proc/%d", pid)
	status, err := os.ReadFile(filepath.Join(proc, "status"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(status), "CapEff:\t0000000000000000\n") ||
		!strings.Contains(string(status), "NoNewPrivs:\t1\n") ||
		!strings.Contains(string(status), "Seccomp:\t2\n") {
		t.Fatal("probe capabilities or syscall isolation were not enforced")
	}
	foundUID := false
	for _, line := range strings.Split(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 5 && fields[0] == "Uid:" {
			uid, err := strconv.Atoi(fields[2])
			if err != nil || uid <= 0 {
				t.Fatal("probe effective user is root or invalid")
			}
			foundUID = true
		}
	}
	if !foundUID {
		t.Fatal("probe effective user is unavailable")
	}
	childNetRaw, err := exec.Command("sudo", "-n", "readlink", "--", filepath.Join(proc, "ns/net")).Output()
	if err != nil {
		t.Fatal(err)
	}
	childNet := strings.TrimSpace(string(childNetRaw))
	hostNet, err := os.Readlink("/proc/self/ns/net")
	if err != nil || childNet == hostNet {
		t.Fatal("probe did not enter a separate network namespace")
	}
	cgroup, err := os.ReadFile(filepath.Join(proc, "cgroup"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(cgroup), "0::/") {
		t.Fatal("probe is not in the expected cgroup v2 hierarchy")
	}
	group := strings.TrimSpace(strings.TrimPrefix(string(cgroup), "0::"))
	if !strings.HasPrefix(group, "/") || !strings.Contains(group, unit) || filepath.Clean(group) != group {
		t.Fatal("probe cgroup identity is invalid")
	}
	for name, want := range map[string]string{
		"memory.max": "67108864", "memory.swap.max": "0", "pids.max": "32", "cpu.max": "50000 100000",
	} {
		value, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", group, name))
		if err != nil || strings.TrimSpace(string(value)) != want {
			t.Fatalf("probe %s not enforced: %q %v", name, value, err)
		}
	}
}
