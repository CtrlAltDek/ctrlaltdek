//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"golang.org/x/sys/unix"
)

func TestSupervisorChild(t *testing.T) {
	if os.Args[len(os.Args)-1] != "supervisor-test-child" {
		t.Skip("helper process")
	}
	for fd := 3; fd <= 5; fd++ {
		if _, err := unix.Write(fd, []byte{byte(fd)}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSupervisorPassesSeparateCapabilitiesAndClosesCopies(t *testing.T) {
	control, controlFile, err := adapterprotocol.NewPrivateSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	sandbox, err := net.FileConn(controlFile)
	_ = controlFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	var files [3]*os.File
	var peers [3]net.Conn
	for i := range files {
		peers[i], files[i], err = adapterprotocol.NewPrivateSocketPair()
		if err != nil {
			t.Fatal(err)
		}
		defer peers[i].Close()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- supervise(ctx, sandbox.(*net.UnixConn), os.Args[0],
			"-test.run=^TestSupervisorChild$", "--", "supervisor-test-child")
	}()
	if err := adapterprotocol.SendCapabilities(ctx, control.(*net.UnixConn), files); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		_ = file.Close()
	}
	for i, peer := range peers {
		if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(peer, b[:]); err != nil || b[0] != byte(i+3) {
			t.Fatalf("child did not receive capability %d: %v", i, err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var status [1]byte
	if _, err := io.ReadFull(control, status[:]); err != nil || status[0] != adapterprotocol.SupervisorStatusExited {
		t.Fatal("supervisor did not report bounded child status")
	}
	for _, peer := range peers {
		if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("supervisor retained capability after child exit: %v", err)
		}
	}
}

func TestWaitForCleanupPreservesChildOutcome(t *testing.T) {
	for _, childErr := range []error{nil, errors.New("adapter failed")} {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- waitForCleanup(ctx, childErr) }()
		select {
		case <-done:
			t.Fatal("supervisor exited before cleanup")
		default:
		}

		cancel()
		if err := <-done; !errors.Is(err, childErr) {
			t.Fatalf("child outcome changed: %v", err)
		}
	}
}

func TestExitStatusChild(t *testing.T) {
	if os.Getenv("CAD_EXIT_CHILD") != "1" {
		t.Skip("helper process")
	}
	code, err := strconv.Atoi(os.Args[len(os.Args)-1])
	if err != nil {
		os.Exit(1)
	}
	os.Exit(code)
}

func TestAdapterExitStatusIsBounded(t *testing.T) {
	for _, test := range []struct {
		code int
		want byte
	}{
		{adapterprotocol.AdapterExitChannels, adapterprotocol.SupervisorStatusChannels},
		{adapterprotocol.AdapterExitProxy, adapterprotocol.SupervisorStatusProxy},
		{adapterprotocol.AdapterExitExchange, adapterprotocol.SupervisorStatusExchange},
		{adapterprotocol.AdapterExitRuntime, adapterprotocol.SupervisorStatusRuntime},
		{adapterprotocol.AdapterExitSession, adapterprotocol.SupervisorStatusSession},
		{adapterprotocol.AdapterExitGuardOpen, byte(adapterprotocol.AdapterExitGuardOpen)},
		{adapterprotocol.AdapterExitRuntimeProcess, byte(adapterprotocol.AdapterExitRuntimeProcess)},
		{99, adapterprotocol.SupervisorStatusOther},
	} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestExitStatusChild$", "--", strconv.Itoa(test.code))
		cmd.Env = []string{"CAD_EXIT_CHILD=1"}
		if got := adapterExitStatus(cmd.Run()); got != test.want {
			t.Fatalf("exit %d reported status %q", test.code, got)
		}
	}
}
