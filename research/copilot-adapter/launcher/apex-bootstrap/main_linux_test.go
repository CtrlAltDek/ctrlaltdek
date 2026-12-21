//go:build linux

package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestBootstrapConnectsAsSupervisorPID(t *testing.T) {
	if os.Getenv("CAD_BOOTSTRAP_EXECED") == "1" {
		if _, err := unix.Write(0, []byte{'r'}); err != nil {
			t.Fatal(err)
		}
		var reply [1]byte
		n, err := unix.Read(0, reply[:])
		if err != nil || n != 1 || reply[0] != 'q' {
			t.Fatal("test control exchange failed after exec")
		}
		return
	}
	if os.Getenv("CAD_BOOTSTRAP_CHILD") == "1" {
		pid, _ := strconv.Atoi(os.Getenv("CAD_MANAGER_PID"))
		uid, _ := strconv.ParseUint(os.Getenv("CAD_MANAGER_UID"), 10, 32)
		inProcess := os.Getenv("CAD_INPROCESS") == "1"
		err := connectAndExecTarget(os.Getenv("CAD_SOCKET"), pid, uint32(uid), inProcess, func(path string, args, env []string) error {
			valid := path == supervisorPath && len(args) == 1 && args[0] == supervisorPath
			if inProcess {
				valid = path == adapterGuardPath && len(args) == 2 && args[0] == adapterGuardPath && args[1] == "--managed-inprocess"
			}
			if !valid || len(env) != 0 {
				return fmt.Errorf("unexpected supervisor invocation")
			}
			return unix.Exec(os.Args[0], []string{os.Args[0], "-test.run=^TestBootstrapConnectsAsSupervisorPID$"},
				[]string{"CAD_BOOTSTRAP_EXECED=1"})
		})
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	for _, mode := range []string{"supervisor", "inprocess"} {
		t.Run(mode, func(t *testing.T) { testBootstrapExec(t, mode) })
	}
}

func testBootstrapExec(t *testing.T, mode string) {
	addr := &net.UnixAddr{Name: fmt.Sprintf("@cad-bootstrap-%d-%s", os.Getpid(), mode), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestBootstrapConnectsAsSupervisorPID$")
	cmd.Env = []string{
		"CAD_BOOTSTRAP_CHILD=1", "CAD_MANAGER_PID=" + strconv.Itoa(os.Getpid()),
		"CAD_MANAGER_UID=" + strconv.Itoa(os.Geteuid()), "CAD_SOCKET=" + addr.Name,
	}
	if mode == "inprocess" {
		cmd.Env = append(cmd.Env, "CAD_INPROCESS=1")
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var peer *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || peerErr != nil || peer == nil || int(peer.Pid) != cmd.Process.Pid || peer.Uid != uint32(os.Geteuid()) {
		t.Fatalf("unexpected bootstrap peer: %+v, %v, %v", peer, peerErr, err)
	}
	var ready [1]byte
	if n, err := conn.Read(ready[:]); err != nil || n != 1 || ready[0] != 'r' {
		t.Fatalf("bootstrap fd 0 unavailable: %v", err)
	}
	if _, err := conn.Write([]byte{'q'}); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestBootstrapRejectsWrongManager(t *testing.T) {
	addr := &net.UnixAddr{Name: fmt.Sprintf("@cad-bootstrap-reject-%d", os.Getpid()), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	called := false
	err = connectAndExec(addr.Name, os.Getpid(), uint32(os.Geteuid())+1, func(string, []string, []string) error {
		called = true
		return nil
	})
	if err == nil || called {
		t.Fatal("incorrect manager identity accepted")
	}
}

func TestWatchdogKillsSyntheticSupervisor(t *testing.T) {
	switch os.Getenv("CAD_WATCHDOG_TEST") {
	case "target":
		var start [1]byte
		if _, err := io.ReadFull(os.Stdin, start[:]); err != nil {
			t.Fatal(err)
		}
		if err := unix.Exec(os.Args[0], []string{os.Args[0], "-test.run=^TestWatchdogKillsSyntheticSupervisor$"},
			[]string{"CAD_WATCHDOG_TEST=target-execed"}); err != nil {
			t.Fatal(err)
		}
		return
	case "target-execed":
		if _, err := os.Stdout.Write([]byte{'e'}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		return
	case "watchdog":
		if err := announceWatchdog(3, 4); err != nil {
			t.Fatal(err)
		}
		if err := watchSupervisor(3, time.Second); err != nil {
			t.Fatal(err)
		}
		return
	}
	target := exec.Command(os.Args[0], "-test.run=^TestWatchdogKillsSyntheticSupervisor$")
	target.Env = []string{"CAD_WATCHDOG_TEST=target"}
	stdin, err := target.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := target.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if target.ProcessState == nil {
			_ = target.Process.Kill()
			_ = target.Wait()
		}
	}()
	pidfd, err := unix.PidfdOpen(target.Process.Pid, 0)
	if err != nil {
		t.Skipf("pidfd unavailable: %v", err)
	}
	file := os.NewFile(uintptr(pidfd), "synthetic-pidfd")
	defer file.Close()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	watchdog := exec.Command(os.Args[0], "-test.run=^TestWatchdogKillsSyntheticSupervisor$")
	watchdog.Env = []string{"CAD_WATCHDOG_TEST=watchdog"}
	watchdog.ExtraFiles = []*os.File{file, writer}
	if err := watchdog.Start(); err != nil {
		_ = writer.Close()
		t.Fatal(err)
	}
	_ = writer.Close()
	defer func() {
		if watchdog.ProcessState == nil {
			_ = watchdog.Process.Kill()
			_ = watchdog.Wait()
		}
	}()
	if err := reader.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var ready [1]byte
	if n, err := reader.Read(ready[:]); err != nil || n != 1 || ready[0] != 1 {
		t.Fatalf("watchdog was not ready: %v", err)
	}
	if _, err := stdin.Write([]byte{'x'}); err != nil {
		t.Fatal(err)
	}
	var execed [1]byte
	if _, err := io.ReadFull(stdout, execed[:]); err != nil || execed[0] != 'e' {
		t.Fatal("synthetic supervisor did not exec")
	}
	if err := watchdog.Wait(); err != nil {
		t.Fatal(err)
	}
	err = target.Wait()
	status, ok := target.ProcessState.Sys().(syscall.WaitStatus)
	if err == nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("watchdog did not kill target: %v, %v", err, status)
	}
}
