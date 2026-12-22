//go:build linux && amd64

package launcher

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// This opt-in test uses the deployed root, execution guard and production
// startArgs. Only the adapter entrypoint is read-only overlaid with a local
// syscall fixture; no provider request, credential or live store is involved.
func TestApexRuntimeSandboxGates(t *testing.T) {
	if os.Getenv("CAD_APEX_SANDBOX_GATES") != "1" {
		t.Skip("requires the approved Linux test deployment and authenticated sudo")
	}
	if os.Geteuid() == 0 {
		t.Fatal("run as the unprivileged deployment operator")
	}
	var deployment struct {
		Root, Manifest, ManifestSHA256, SocketDir, SystemdRun, Systemctl string
		Limits                                                           Limits
		InProcess                                                        bool
	}
	raw, err := os.ReadFile(os.Getenv("CAD_APEX_SANDBOX_CONFIG"))
	if err != nil || json.Unmarshal(raw, &deployment) != nil || !deployment.InProcess {
		t.Fatal("the deployed in-process manager configuration is required")
	}
	manifest, err := ReadApexManifest(deployment.Manifest, deployment.ManifestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := os.ReadFile(filepath.Join(deployment.Root, apexAdapterGuard))
	digest := sha256.Sum256(guard)
	if err != nil || hex.EncodeToString(digest[:]) != apexAdapterGuardHash {
		t.Fatal("deployed execution guard does not match the production pin")
	}
	cfg := ApexSystemdConfig{
		Root: deployment.Root, Manifest: manifest, SocketDir: deployment.SocketDir,
		SystemdRun: deployment.SystemdRun, Systemctl: deployment.Systemctl,
		Limits: deployment.Limits, Runtime: 15 * time.Second, ManagedLoopback: true, InProcess: true,
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(dir), 0755); err != nil {
		t.Fatal(err)
	}
	canary := filepath.Join(dir, "host-canary")
	if err := os.WriteFile(canary, []byte("synthetic host-only canary"), 0644); err != nil {
		t.Fatal(err)
	}
	hostSocket := filepath.Join(dir, "host-only.sock")
	hostListener, err := listenApexSystemdSocket(hostSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer hostListener.Close()
	positive, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: hostSocket, Net: "unix"})
	if err != nil {
		t.Fatal("host socket positive control:", err)
	}
	if err := positive.Close(); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, "probe")
	compile := exec.Command("cc", "-static", "-x", "c", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
		`-DCAD_HOST_CANARY_PATH="`+canary+`"`, `-DCAD_HOST_SOCKET_PATH="`+hostSocket+`"`,
		"-o", probe, "sandbox-gate-probe.c.txt")
	if output, err := compile.CombinedOutput(); err != nil {
		t.Fatalf("compile syscall fixture: %v: %s", err, output)
	}
	trustedProbe := filepath.Join(dir, "trusted-probe")
	if output, err := exec.Command("sudo", "-n", "install", "-m", "0555", "-o", "root", "-g", "root", probe, trustedProbe).CombinedOutput(); err != nil {
		t.Fatalf("stage syscall fixture: %v: %s", err, output)
	}
	for _, tc := range []struct {
		name    string
		mode    byte
		timeout bool
	}{
		{"denials", 'd', false},
		{"cancel", 'h', false},
		{"runtime-timeout", 'h', true},
		{"crash-with-child", 'x', false},
		{"memory-limit", 'm', false},
		{"process-limit", 'p', false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected := cfg
			if tc.mode != 'd' {
				selected.Limits.MemoryBytes = 64 << 20
				selected.Limits.PIDs = 32
			}
			if tc.timeout {
				selected.Runtime = 3 * time.Second
			}
			runSandboxGate(t, selected, trustedProbe, tc.mode, tc.timeout)
		})
	}
	t.Run("concurrent-isolation", func(t *testing.T) {
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() { runSandboxGate(t, cfg, trustedProbe, 'd', false) })
		}
		wg.Wait()
	})
}

func runSandboxGate(t *testing.T, cfg ApexSystemdConfig, probe string, mode byte, timeout bool) {
	t.Helper()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Error(err)
		return
	}
	name := "ctrlaltdek-apex-" + hex.EncodeToString(nonce[:]) + ".service"
	socket := filepath.Join(cfg.SocketDir, "gate-"+hex.EncodeToString(nonce[:])+".sock")
	listener, err := listenApexSystemdSocket(socket)
	if err != nil {
		t.Error(err)
		return
	}
	defer listener.Close()
	if err := listener.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		t.Error(err)
		return
	}
	unit := &ApexSystemdUnit{cfg: cfg, name: name, socket: socket}
	args := unit.startArgsFor(os.Getpid(), os.Geteuid())
	if mode == 'm' {
		// Retain only the failed diagnostic unit long enough to read systemd's
		// OOM result; execution and resource policies remain unchanged.
		filtered := args[:0]
		for _, arg := range args {
			if arg != "--collect" && arg != "--quiet" {
				filtered = append(filtered, arg)
			}
		}
		args = filtered
	}
	args = append([]string{"--wait"}, args...)
	for i, arg := range args {
		if strings.HasPrefix(arg, "--property=BindReadOnlyPaths=") {
			args[i] += " " + probe + ":/" + apexAdapter
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "sudo", append([]string{"-n", cfg.SystemdRun}, args...)...)
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Error(err)
		return
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	stop := func() {
		cleanup, end := context.WithTimeout(context.Background(), 8*time.Second)
		defer end()
		result, err := exec.CommandContext(cleanup, "sudo", "-n", cfg.Systemctl, "--system", "--no-pager", "stop", name).CombinedOutput()
		if err != nil && !strings.Contains(string(result), "not loaded") {
			t.Errorf("stop exact test unit: %v: %s", err, result)
		}
		if mode == 'm' {
			result, err = exec.CommandContext(cleanup, "sudo", "-n", cfg.Systemctl, "--system", "--no-pager", "reset-failed", name).CombinedOutput()
			if err != nil && !strings.Contains(string(result), "not loaded") {
				t.Errorf("collect failed diagnostic unit: %v: %s", err, result)
			}
		}
	}
	defer stop()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Errorf("guarded fixture did not connect: %v", err)
		cancel()
		<-done
		return
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Error(err)
		return
	}
	if _, err := conn.Write([]byte{mode}); err != nil {
		t.Error(err)
		return
	}
	reader := bufio.NewReader(conn)
	ready, err := reader.ReadString('\n')
	if err != nil || ready != "READY\n" {
		t.Errorf("guarded fixture readiness: %q %v", ready, err)
		return
	}
	group := filepath.Join("/sys/fs/cgroup/system.slice", name)
	for file, expected := range map[string]string{
		"memory.max": fmt.Sprint(cfg.Limits.MemoryBytes),
		"pids.max":   fmt.Sprint(cfg.Limits.PIDs),
	} {
		value, err := os.ReadFile(filepath.Join(group, file))
		if err != nil || strings.TrimSpace(string(value)) != expected {
			t.Errorf("actual %s: %q %v; expected %s", file, value, err, expected)
		}
		if mode == 'm' {
			value, err := os.ReadFile(filepath.Join(group, "cpu.max"))
			expected := fmt.Sprintf("%d %d", cfg.Limits.CPUQuotaUS, cfg.Limits.CPUPeriodUS)
			if err != nil || strings.TrimSpace(string(value)) != expected {
				t.Errorf("actual cpu.max: %q %v; expected %s", value, err, expected)
			}
		}
	}
	if _, err := conn.Write([]byte{'s'}); err != nil {
		t.Error(err)
		return
	}
	if mode == 'h' && !timeout {
		child, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(child, "CHILD ") {
			t.Errorf("cancellation child was not created: %q %v", child, err)
		}
		cancel()
		stop()
	}
	var report strings.Builder
	for {
		line, err := reader.ReadString('\n')
		report.WriteString(line)
		if err != nil {
			var deadline net.Error
			if errors.As(err, &deadline) && deadline.Timeout() {
				t.Errorf("fixture reporting timed out: %v", err)
			}
			break
		}
	}
	waitErr := <-done
	if (mode == 'd' || mode == 'p') && (waitErr != nil || strings.Contains(report.String(), "FAIL") || !strings.Contains(report.String(), "PASS")) {
		t.Errorf("sandbox negative control: %v, report=%s, manager=%s", waitErr, report.String(), output.String())
	}
	if (mode == 'x' || mode == 'm' || timeout) && waitErr == nil {
		t.Errorf("fault injection unexpectedly exited successfully: mode=%c", mode)
	}
	if mode == 'm' {
		result, err := exec.CommandContext(ctx, "sudo", "-n", cfg.Systemctl, "--system", "--no-pager",
			"show", name, "--property=Result,ExecMainCode,ExecMainStatus").CombinedOutput()
		if err != nil || !strings.Contains(string(result), "Result=oom-kill\n") ||
			!strings.Contains(string(result), "ExecMainStatus=9\n") || strings.Contains(report.String(), "FAIL") {
			t.Errorf("memory stress was not OOM-killed: %v, result=%s, report=%s, manager=%s",
				err, result, report.String(), output.String())
		}
		t.Logf("memory limit result: %s", strings.TrimSpace(string(result)))
	}
	if mode == 'x' {
		var crashed *exec.ExitError
		if !errors.As(waitErr, &crashed) || crashed.ExitCode() != 23 {
			t.Errorf("expected fixture crash was not observed: %v", waitErr)
		}
	}
	if ctx.Err() != nil && mode != 'h' {
		t.Errorf("test deadline, not the sandbox boundary, stopped the fixture: %v", ctx.Err())
	}
	stop()
	deadline := time.Now().Add(5 * time.Second)
	for {
		events, err := os.ReadFile(filepath.Join(group, "cgroup.events"))
		if errors.Is(err, os.ErrNotExist) || err == nil && strings.Contains(string(events), "populated 0") {
			break
		}
		if time.Now().After(deadline) {
			t.Errorf("test cgroup cleanup not verified: %s: %q %v", name, events, err)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("%s: mode=%c, cleanup verified; %s", name, mode, strings.TrimSpace(report.String()))
}
