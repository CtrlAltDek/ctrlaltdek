//go:build linux

package adapterprotocol

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func capabilityControlPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	left, file, err := NewPrivateSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	right, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		_ = left.Close()
		t.Fatal(err)
	}
	return left.(*net.UnixConn), right.(*net.UnixConn)
}

func TestCapabilityHandoffWithClosedStdin(t *testing.T) {
	if os.Getenv("CAD_CLOSED_STDIN_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCapabilityHandoffWithClosedStdin$")
		cmd.Env = append(os.Environ(), "CAD_CLOSED_STDIN_CHILD=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("handoff with closed stdin failed: %v: %s", err, output)
		}
		return
	}
	left, right := capabilityControlPair(t)
	defer left.Close()
	defer right.Close()
	var sent [capabilityCount]*os.File
	for i := range sent {
		peer, file, err := NewPrivateSocketPair()
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		defer file.Close()
		sent[i] = file
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := SendCapabilities(ctx, left, sent); err != nil {
		t.Fatal(err)
	}
	if err := unix.Close(0); err != nil {
		t.Fatal(err)
	}
	files, err := ReceiveCapabilities(ctx, right)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		defer file.Close()
		if file.Fd() < 3 {
			t.Fatal("received capability occupies a standard descriptor")
		}
	}
}

func TestCapabilityHandoffTransfersDistinctCloseOnExecSockets(t *testing.T) {
	left, right := capabilityControlPair(t)
	defer left.Close()
	defer right.Close()
	var sent [capabilityCount]*os.File
	var peers [capabilityCount]net.Conn
	for i := range sent {
		var err error
		peers[i], sent[i], err = NewPrivateSocketPair()
		if err != nil {
			t.Fatal(err)
		}
		defer peers[i].Close()
		defer sent[i].Close()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	type result struct {
		files [capabilityCount]*os.File
		err   error
	}
	received := make(chan result, 1)
	go func() {
		files, err := ReceiveCapabilities(ctx, right)
		received <- result{files, err}
	}()
	if err := SendCapabilities(ctx, left, sent); err != nil {
		t.Fatal(err)
	}
	res := <-received
	if res.err != nil {
		t.Fatal(res.err)
	}
	for i, file := range res.files {
		defer file.Close()
		flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("received capability is not close-on-exec")
		}
		if _, err := peers[i].Write([]byte{byte(i + 1)}); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(file, b[:]); err != nil || b[0] != byte(i+1) {
			t.Fatalf("capability %d: %v", i, err)
		}
	}
}

func TestCapabilityHandoffRejectsAliasesAndMalformedRights(t *testing.T) {
	left, right := capabilityControlPair(t)
	defer left.Close()
	defer right.Close()
	peer, file, err := NewPrivateSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	defer file.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := SendCapabilities(ctx, left, [capabilityCount]*os.File{file, file, file}); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("aliased capabilities accepted: %v", err)
	}
	controlFile, err := left.File()
	if err != nil {
		t.Fatal(err)
	}
	defer controlFile.Close()
	otherPeer, otherFile, err := NewPrivateSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer otherPeer.Close()
	defer otherFile.Close()
	if err := SendCapabilities(ctx, left, [capabilityCount]*os.File{file, otherFile, controlFile}); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("control socket accepted as capability: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReceiveCapabilities(ctx, right)
		done <- err
	}()
	if _, _, err := left.WriteMsgUnix([]byte{1}, unix.UnixRights(int(file.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("short rights message accepted: %v", err)
	}
}
