//go:build linux

package adapter

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
	"golang.org/x/sys/unix"
)

func TestLoopbackProxyRelaysOnlyBrokerApprovedCONNECT(t *testing.T) {
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}

		defer conn.Close()
		_, _ = io.WriteString(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if rw.Flush() == nil {
			_, _ = io.Copy(conn, rw.Reader)
		}
	}))
	defer proxy.Close()
	roots := x509.NewCertPool()
	roots.AddCert(proxy.Certificate())
	_, port, err := net.SplitHostPort(proxy.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	broker, err := providerproxy.New(providerproxy.Config{
		ProxyURL: "https://127.0.0.1:" + port, ProxyAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		ProxyRoots: roots, AllowedDestinations: []string{"api.provider.com:443"}, ProxyEnforcesPublicDestinations: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	toConn := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "control")
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		return c.(*net.UnixConn)
	}
	serverControl, clientControl := toConn(fds[0]), toConn(fds[1])
	tunnelResults := make(chan error, 4)
	serverDone := make(chan error, 1)
	go func() {
		serverDone <- broker.ServeControl(t.Context(), serverControl, func(err error) { tunnelResults <- err })
	}()
	client, err := providerproxy.NewControlClient(clientControl)
	if err != nil {
		t.Fatal(err)
	}
	errorsSeen := make(chan error, 4)
	local, err := StartLoopbackProxy(t.Context(), client, func(err error) { errorsSeen <- err })
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	options, err := ManagedClientOptions("/runtime/copilot", "/state", local)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := options.Network.ResolveProxy(t.Context(), copilot.NetworkResolveProxyRequest{}); err != nil {
		t.Fatal(err)
	}
	addr, err := url.Parse(local.URL())
	if err != nil || addr.Hostname() != "127.0.0.1" {
		t.Fatalf("unexpected local endpoint: %s", local.URL())
	}
	connect := func(target, extra string) (net.Conn, *bufio.Reader, *http.Response) {
		t.Helper()
		conn, err := net.DialTimeout("tcp4", addr.Host, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n%s", target, target, extra); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		return conn, reader, response
	}
	denied, _, response := connect("other.provider.com:443", "")
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("unexpected denial: %s", response.Status)
	}
	_ = denied.Close()
	if err := <-tunnelResults; !errors.Is(err, providerproxy.ErrDestinationDenied) {
		t.Fatalf("missing broker denial: %v", err)
	}
	if err := <-errorsSeen; !errors.Is(err, errProxyRequest) {
		t.Fatalf("missing local denial: %v", err)
	}
	if got := local.NetworkFailureClass(); got != "session_network_no_tunnel" {
		t.Fatalf("unexpected denied network class: %s", got)
	}
	conn, reader, response := connect("api.provider.com:443", "buffered")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("approved CONNECT: %s", response.Status)
	}
	if got := local.NetworkFailureClass(); got != "session_network_tunnel" {
		t.Fatalf("unexpected tunneled network class: %s", got)
	}
	var result [8]byte
	if _, err := io.ReadFull(reader, result[:]); err != nil || string(result[:]) != "buffered" {
		t.Fatalf("buffered tunnel bytes lost: %q, %v", result, err)
	}
	_ = conn.Close()
	if err := local.Close(); err != nil && !strings.Contains(err.Error(), "closed") {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestLoopbackProxyRejectsNonCONNECTAndClosesOnCancellation(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	serverFile := os.NewFile(uintptr(fds[0]), "broker-control")
	clientFile := os.NewFile(uintptr(fds[1]), "adapter-control")
	server, err := net.FileConn(serverFile)
	_ = serverFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	control, err := net.FileConn(clientFile)
	_ = clientFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	client, err := providerproxy.NewControlClient(control.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	reports := make(chan error, 1)
	local, err := StartLoopbackProxy(ctx, client, func(err error) { reports <- err })
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	endpoint, _ := url.Parse(local.URL())
	conn, err := net.DialTimeout("tcp4", endpoint.Host, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("non-CONNECT request was not rejected: %v", err)
	}
	if err := <-reports; !errors.Is(err, errProxyRequest) {
		t.Fatalf("missing rejection: %v", err)
	}
	cancel()
	if err := server.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("control capability remained open: %v", err)
	}
}
