//go:build linux

package adapter

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
	"golang.org/x/sys/unix"
)

func TestManagedClientUsesOnlyLocalProxyAndNativeInference(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	file := os.NewFile(uintptr(fds[1]), "provider-control")
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	control, err := providerproxy.NewControlClient(conn.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := StartLoopbackProxy(t.Context(), control, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	options, err := ManagedClientOptions("/runtime/copilot", "/state", proxy)
	if err != nil {
		t.Fatal(err)
	}
	if got := proxy.NetworkFailureClass(); got != "session_network_no_resolve" {
		t.Fatalf("unexpected initial network class: %s", got)
	}
	if options.Mode != copilot.ModeEmpty || options.Models.RequestHandler != nil ||
		options.GitHub.UseLoggedInUser == nil || *options.GitHub.UseLoggedInUser ||
		options.Network == nil || options.Network.Scope != copilot.NetworkScopeRuntime {
		t.Fatal("unsafe managed SDK configuration")
	}
	route, err := options.Network.ResolveProxy(t.Context(), copilot.NetworkResolveProxyRequest{})
	if err != nil || !strings.HasPrefix(route, "PROXY 127.0.0.1:") || strings.Contains(route, "DIRECT") {
		t.Fatalf("unexpected runtime route %q: %v", route, err)
	}
	if got := proxy.NetworkFailureClass(); got != "session_network_no_connect" {
		t.Fatalf("unexpected resolved network class: %s", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if route, err := options.Network.ResolveProxy(ctx, copilot.NetworkResolveProxyRequest{}); err == nil || route != "" {
		t.Fatal("cancelled proxy lookup was accepted")
	}
	t.Setenv("COPILOT_CLI_PATH", "/runtime/other.js")
	if _, err := ManagedInProcessClientOptions("/runtime/index.js", "/state", proxy); err == nil {
		t.Fatal("mismatched in-process runtime path accepted")
	}
	t.Setenv("COPILOT_CLI_PATH", "/runtime/index.js")
	inProcess, err := ManagedInProcessClientOptions("/runtime/index.js", "/state", proxy)
	if err != nil {
		t.Fatal(err)
	}
	runtime, ok := inProcess.Runtime.(copilot.InProcessConnection)
	if !ok || runtime.BaseDirectory != "/state" || inProcess.Models.RequestHandler != nil {
		t.Fatal("in-process runtime did not retain managed native inference")
	}
	route, err = inProcess.Network.ResolveProxy(t.Context(), copilot.NetworkResolveProxyRequest{})
	if err != nil || !strings.HasPrefix(route, "PROXY 127.0.0.1:") || strings.Contains(route, "DIRECT") {
		t.Fatalf("unexpected in-process runtime route %q: %v", route, err)
	}
	if err := proxy.Close(); err != nil {
		t.Fatal(err)
	}
	if route, err := options.Network.ResolveProxy(t.Context(), copilot.NetworkResolveProxyRequest{}); err == nil || route != "" {
		t.Fatal("closed proxy was accepted")
	}
	if _, err := ManagedClientOptions("/runtime/copilot", "/state", proxy); err == nil {
		t.Fatal("closed relay accepted for a new client")
	}
	if _, err := ManagedInProcessClientOptions("/runtime/index.js", "/state", proxy); err == nil {
		t.Fatal("closed relay accepted for a new in-process client")
	}
}
