//go:build linux

package providerproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func controlPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	left, file, err := unixStreamPair()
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

func TestControlDenialReportsOnlyKnownDestinationClass(t *testing.T) {
	server := startProxy(t, func(http.ResponseWriter, *http.Request) {
		t.Error("proxy contacted for denied destination")
	})
	broker, err := New(testConfig(server, testDestination))
	if err != nil {
		t.Fatal(err)
	}
	serverControl, clientControl := controlPair(t)
	client, err := NewControlClient(clientControl)
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 1)
	done := make(chan error, 1)
	go func() { done <- broker.ServeControl(t.Context(), serverControl, func(err error) { results <- err }) }()
	for _, tt := range []struct{ destination, class string }{
		{"github.com:443", "github_com"},
		{"copilot-proxy.githubusercontent.com:443", "copilot_proxy"},
		{"exp.individual.githubcopilot.com:443", "copilot_individual_experimentation"},
		{"private-synthetic-value.githubcopilot.com:443", "other_githubcopilot_host"},
		{"private-synthetic-value.github.com:443", "other_github_host"},
		{"private-synthetic-value.otherprovider.com:443", ""},
		{"github.com:8443", ""},
	} {
		if _, err := client.Dial(t.Context(), tt.destination); !errors.Is(err, ErrDestinationDenied) {
			t.Fatalf("destination was not denied: %v", err)
		}
		reported := <-results
		if !errors.Is(reported, ErrDestinationDenied) || DeniedDestinationClass(reported) != tt.class ||
			strings.Contains(reported.Error(), tt.destination) {
			t.Fatalf("unsafe or unexpected diagnostic: %v, %q", reported, DeniedDestinationClass(reported))
		}
	}
	_ = client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestControlWaitForPeerClose(t *testing.T) {
	server, peer := controlPair(t)
	client, err := NewControlClient(peer)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	done := make(chan error, 1)
	go func() { done <- client.WaitForPeerClose(t.Context()) }()
	select {
	case err := <-done:
		t.Fatalf("returned while broker was connected: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("did not observe broker close")
	}
}

func TestControlWaitForPeerCloseCancellation(t *testing.T) {
	server, peer := controlPair(t)
	defer server.Close()
	client, err := NewControlClient(peer)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- client.WaitForPeerClose(ctx) }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("wait was not canceled: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled wait did not return")
	}
}

func TestControlDenialDoesNotInterruptApprovedTunnel(t *testing.T) {
	server := startProxy(t, func(w http.ResponseWriter, _ *http.Request) { echoTunnel(w) })
	cfg := testConfig(server, testDestination)
	cfg.MaxConnections = 1
	broker, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	serverControl, clientControl := controlPair(t)
	client, err := NewControlClient(clientControl)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	results := make(chan error, 4)
	done := make(chan error, 1)
	go func() { done <- broker.ServeControl(t.Context(), serverControl, func(err error) { results <- err }) }()

	for _, destination := range []string{"127.0.0.1:443", "other.provider.com:443"} {
		if _, err := client.Dial(t.Context(), destination); !errors.Is(err, ErrDestinationDenied) {
			t.Fatalf("denied tunnel %q: %v", destination, err)
		}
		if err := <-results; !errors.Is(err, ErrPrivateAddress) && !errors.Is(err, ErrDestinationDenied) {
			t.Fatalf("missing denial evidence: %v", err)
		}
	}
	conn, err := client.Dial(t.Context(), testDestination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.(interface {
		SyscallConn() (syscall.RawConn, error)
	}).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var fdFlags int
	var fdErr error
	if err := raw.Control(func(fd uintptr) { fdFlags, fdErr = unix.FcntlInt(fd, unix.F_GETFD, 0) }); err != nil || fdErr != nil || fdFlags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("tunnel descriptor is not close-on-exec: %v %v %v", err, fdErr, fdFlags)
	}
	if _, err := client.Dial(t.Context(), testDestination); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("over-capacity tunnel: %v", err)
	}
	if err := <-results; !errors.Is(err, ErrCapacity) {
		t.Fatalf("missing capacity evidence: %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("opaque")); err != nil {
		t.Fatal(err)
	}
	var reply [6]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "opaque" {
		t.Fatalf("approved tunnel disrupted: %q, %v", reply, err)
	}
	_ = conn.Close()
	if err := <-results; err != nil {
		t.Fatalf("closed tunnel did not stop cleanly: %v", err)
	}
	conn, err = client.Dial(t.Context(), testDestination)
	if err != nil {
		t.Fatal("tunnel slot not released:", err)
	}
	defer conn.Close()
	_ = client.Close()
	if err := <-done; err != nil {
		t.Fatalf("control close: %v", err)
	}
	if _, err := conn.Read(reply[:]); err == nil {
		t.Fatal("tunnel survived control closure")
	}
}

func TestControlDialCancellationWhileWaitingForAnotherDial(t *testing.T) {
	entered := make(chan struct{})
	server := startProxy(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		close(entered)
		_, _ = io.Copy(io.Discard, rw.Reader)
	})
	broker := newBroker(t, server, testDestination)
	serverControl, clientControl := controlPair(t)
	client, err := NewControlClient(clientControl)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	done := make(chan error, 1)
	go func() { done <- broker.ServeControl(t.Context(), serverControl, func(error) {}) }()
	firstCtx, cancelFirst := context.WithCancel(t.Context())
	firstDone := make(chan error, 1)
	go func() {
		_, err := client.Dial(firstCtx, testDestination)
		firstDone <- err
	}()
	<-entered
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := client.Dial(ctx, testDestination); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting dial returned %v", err)
	}
	cancelFirst()
	if err := <-firstDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("first dial cancellation: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("control close: %v", err)
	}
}
