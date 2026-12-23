//go:build linux && amd64

package adapter

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
	"golang.org/x/sys/unix"
)

// This opt-in test must run inside the isolated Apex test root, not on a host.
func TestApexInProcessOffline(t *testing.T) {
	if os.Getenv("CAD_APEX_INPROCESS_TEST") != "1" {
		t.Skip("requires the isolated Apex test root")
	}
	if os.Geteuid() == 0 {
		t.Fatal("offline runtime test requires an unprivileged user")
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err == nil {
			_ = unix.Close(fd)
			t.Fatal("offline runtime test requires IP sockets to be denied")
		}
		if !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EAFNOSUPPORT) {
			t.Fatalf("socket isolation check failed: %v", err)
		}
	}
	library, err := os.Open("/opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/prebuilds/linux-x64/runtime.node")
	if err != nil {
		t.Fatal("pinned runtime library is unavailable")
	}
	hash := sha256.New()
	_, hashErr := io.Copy(hash, library)
	closeErr := library.Close()
	if hashErr != nil || closeErr != nil || hex.EncodeToString(hash.Sum(nil)) != "5ed825be285326462830f01a1442b865f299e8662289e81044217f92f61b2aeb" {
		t.Fatal("pinned runtime library does not match the approved fixture")
	}
	state := t.TempDir()
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal("cannot protect synthetic runtime state")
	}
	os.Clearenv()
	for key, value := range map[string]string{
		"HOME": state, "XDG_CONFIG_HOME": state, "XDG_CACHE_HOME": state, "XDG_DATA_HOME": state,
		"COPILOT_CLI_PATH": "/opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/index.js",
	} {
		if err := os.Setenv(key, value); err != nil {
			t.Fatal("cannot configure isolated runtime environment")
		}
	}
	options, err := SyntheticOptions(state, denyOfflineTransport{})
	if err != nil {
		t.Fatal("cannot configure synthetic runtime")
	}
	options.Runtime = copilot.InProcessConnection{BaseDirectory: state}
	options.Network = &copilot.NetworkConfig{
		Scope: copilot.NetworkScopeRuntime,
		ResolveProxy: func(context.Context, copilot.NetworkResolveProxyRequest) (string, error) {
			return "", errors.New("offline proxy denied")
		},
	}
	client := copilot.NewClient(options)
	defer client.ForceStop()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatalf("in-process runtime did not start in the offline worker: %v", err)
	}
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil || !strings.Contains(string(maps), "/opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/prebuilds/linux-x64/runtime.node") {
		t.Fatal("pinned in-process runtime library was not mapped")
	}
	_, _, errno := unix.Syscall6(unix.SYS_EXECVEAT, 0, 0, 0, 0, 0, 0)
	if errno != unix.EPERM {
		t.Fatalf("execution guard was not active: %v", errno)
	}
	if err := client.Stop(); err != nil {
		t.Fatalf("in-process runtime did not stop cleanly: %v", err)
	}
}

// This test uses a rejecting synthetic broker in a private network namespace.
func TestApexInProcessManagedOffline(t *testing.T) {
	if os.Getenv("CAD_APEX_INPROCESS_MANAGED_TEST") != "1" {
		t.Skip("requires the isolated Apex test root and private network")
	}
	if os.Geteuid() == 0 {
		t.Fatal("managed runtime test requires an unprivileged user")
	}
	_, _, errno := unix.Syscall6(unix.SYS_EXECVE, 0, 0, 0, 0, 0, 0)
	if errno != unix.EPERM {
		t.Fatalf("execution guard is not active: %v", errno)
	}
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err == nil {
		_ = unix.Close(fd)
		t.Fatal("IPv6 unexpectedly allowed")
	}
	library, err := os.Open("/opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/prebuilds/linux-x64/runtime.node")
	if err != nil {
		t.Fatal("pinned runtime library is unavailable")
	}
	hash := sha256.New()
	_, hashErr := io.Copy(hash, library)
	closeErr := library.Close()
	if hashErr != nil || closeErr != nil || hex.EncodeToString(hash.Sum(nil)) != "5ed825be285326462830f01a1442b865f299e8662289e81044217f92f61b2aeb" {
		t.Fatal("pinned runtime library does not match the approved fixture")
	}
	state := t.TempDir()
	os.Clearenv()
	for key, value := range map[string]string{
		"HOME": state, "TMPDIR": state, "XDG_CONFIG_HOME": state,
		"XDG_DATA_HOME": state, "XDG_CACHE_HOME": state,
		"COPILOT_CLI_PATH": "/opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/index.js",
	} {
		if err := os.Setenv(key, value); err != nil {
			t.Fatal("cannot configure isolated runtime environment")
		}
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	toConn := func(fd int) net.Conn {
		t.Helper()
		file := os.NewFile(uintptr(fd), "synthetic-control")
		conn, err := net.FileConn(file)
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	broker, worker := toConn(fds[0]), toConn(fds[1])
	defer broker.Close()
	control, err := providerproxy.NewControlClient(worker.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	requested := make(chan struct{}, 1)
	go func() {
		var header [2]byte
		if _, err := io.ReadFull(broker, header[:]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(header[:]))
		if size < 1 || size > 260 {
			return
		}
		if _, err := io.CopyN(io.Discard, broker, int64(size)); err != nil {
			return
		}
		if _, err := broker.Write([]byte{0}); err == nil {
			requested <- struct{}{}
		}
	}()
	proxy, err := StartLoopbackProxy(ctx, control, func(error) { cancel() })
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	options, err := ManagedInProcessClientOptions("/opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/index.js", state, proxy)
	if err != nil {
		t.Fatal(err)
	}
	client := copilot.NewClient(options)
	defer client.ForceStop()
	if err := client.Start(ctx); err != nil {
		t.Fatalf("managed in-process runtime startup failed: %v", err)
	}
	session, err := client.CreateSession(ctx, SyntheticSessionOptions())
	if err == nil && session != nil {
		_, _ = session.SendAndWait(ctx, copilot.MessageOptions{Prompt: "synthetic offline test"})
	}
	select {
	case <-requested:
	case <-ctx.Done():
		select {
		case <-requested:
		default:
			t.Fatal("runtime did not use the rejecting synthetic broker")
		}
	}
}

type denyOfflineTransport struct{}

func (denyOfflineTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("offline transport denied")
}
