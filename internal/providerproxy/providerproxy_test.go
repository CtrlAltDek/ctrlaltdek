package providerproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/netguard"
)

const testDestination = "api.provider.com:443"

func TestApexDirectGitHubTLS(t *testing.T) {
	if os.Getenv("CAD_TEST_APEX_DIRECT") != "1" {
		t.Skip("explicit Apex direct-route check only")
	}
	b, err := New(Config{Direct: true, AllowedDestinations: []string{"api.github.com:443"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	stream, peer := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- b.Serve(ctx, stream, "api.github.com:443") }()
	conn := tls.Client(peer, &tls.Config{ServerName: "api.github.com", MinVersion: tls.VersionTLS12})
	if err := conn.HandshakeContext(ctx); err != nil {
		conn.Close()
		t.Fatalf("direct TLS handshake: %v", err)
	}
	if _, err := fmt.Fprint(conn, "HEAD /user HTTP/1.1\r\nHost: api.github.com\r\nUser-Agent: CtrlAltDek\r\nConnection: close\r\n\r\n"); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodHead})
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	resp.Body.Close()
	conn.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	t.Logf("verified TLS to api.github.com; unauthenticated HEAD status %d", resp.StatusCode)
}

func clearProxyEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(name, "")
	}
}

func TestDirectRouteRequiresExplicitSafeConfiguration(t *testing.T) {
	clearProxyEnvironment(t)
	for _, cfg := range []Config{
		{},
		{Direct: true},
		{Direct: true, AllowedDestinations: []string{"api.provider.com:80"}},
		{Direct: true, AllowedDestinations: []string{"8.8.8.8:443"}},
		{Direct: true, AllowedDestinations: []string{testDestination}, ProxyURL: "https://proxy.provider.com:443"},
	} {
		if _, err := New(cfg); err == nil {
			t.Fatalf("accepted unsafe direct configuration: %+v", cfg)
		}
	}
	t.Setenv("HTTPS_PROXY", "http://proxy.provider.com:8080")
	if _, err := New(Config{Direct: true, AllowedDestinations: []string{testDestination}}); !errors.Is(err, netguard.ErrProxyConfigured) {
		t.Fatalf("direct route bypassed configured proxy: %v", err)
	}
}

func TestDirectRouteAllowsOnlyRegisteredDestination(t *testing.T) {
	clearProxyEnvironment(t)
	b, err := New(Config{Direct: true, AllowedDestinations: []string{testDestination}})
	if err != nil {
		t.Fatal(err)
	}
	connected := make(chan string, 1)
	b.directDial = func(_ context.Context, destination string) (net.Conn, error) {
		connected <- destination
		conn, upstream := net.Pipe()
		go func() {
			defer upstream.Close()
			_, _ = io.Copy(upstream, upstream)
		}()
		return conn, nil
	}
	denied, deniedPeer := net.Pipe()
	defer deniedPeer.Close()
	if err := b.Serve(context.Background(), denied, "other.provider.com:443"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("unregistered destination: %v", err)
	}
	stream, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- b.ServeWithReady(ctx, stream, testDestination, func(context.Context) error {
			close(ready)
			return nil
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("direct tunnel failed: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("direct tunnel timed out")
	}
	if destination := <-connected; destination != testDestination {
		t.Fatalf("unexpected destination %q", destination)
	}
	if _, err := peer.Write([]byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("synthetic"))
	if _, err := io.ReadFull(peer, got); err != nil || string(got) != "synthetic" {
		t.Fatalf("tunnel bytes: %q, %v", got, err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled tunnel: %v", err)
	}
}

func TestDirectRouteBlocksPrivateAddressesAndNewProxy(t *testing.T) {
	clearProxyEnvironment(t)
	b, err := New(Config{Direct: true, AllowedDestinations: []string{testDestination}})
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"127.0.0.1:443", "169.254.169.254:443", "[::1]:443"} {
		conn, err := b.dialDirect(context.Background(), addr)
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, ErrPrivateAddress) {
			t.Fatalf("private address %s: %v", addr, err)
		}
	}
	t.Setenv("ALL_PROXY", "http://proxy.provider.com:8080")
	stream, peer := net.Pipe()
	defer peer.Close()
	if err := b.Serve(context.Background(), stream, testDestination); !errors.Is(err, netguard.ErrProxyConfigured) {
		t.Fatalf("direct route bypassed new proxy: %v", err)
	}
}

func TestHTTPSProxyBasicAuthentication(t *testing.T) {
	const encoded = "Basic " + "b3BlcmF0b3I6c3ludGhldGlj"
	seen := make(chan string, 1)
	server := startProxy(t, func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("Proxy-Authorization")
		echoTunnel(w)
	})
	cfg := testConfig(server, testDestination)
	credential := []byte(encoded)
	cfg.ProxyAuthorization = func(context.Context) ([]byte, error) { return credential, nil }
	broker, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	stream, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		done <- broker.ServeWithReady(ctx, stream, testDestination, func(context.Context) error {
			close(ready)
			return nil
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("authenticated CONNECT failed: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("authenticated CONNECT timed out")
	}
	if got := <-seen; got != encoded {
		t.Fatalf("proxy authorization was not transmitted correctly")
	}
	for _, b := range credential {
		if b != 0 {
			t.Fatal("authorization buffer was retained after CONNECT")
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled tunnel returned %v", err)
	}
}

func TestHTTPSProxyRejectsInvalidOrUnavailableCredentials(t *testing.T) {
	seen := make(chan struct{}, 1)
	server := startProxy(t, func(w http.ResponseWriter, _ *http.Request) {
		seen <- struct{}{}
		http.Error(w, "unexpected CONNECT", http.StatusBadRequest)
	})
	for _, tc := range []struct {
		name  string
		value []byte
		err   error
	}{
		{"missing", nil, nil},
		{"wrong scheme", []byte("Bearer secret"), nil},
		{"injected header", []byte("Basic b3BlcmF0b3I6c3ludGhldGlj\r\nX-Injected: yes"), nil},
		{"base64 newline", []byte("Basic b3BlcmF0b3I6\r\nc3ludGhldGlj"), nil},
		{"no username", []byte("Basic " + base64.StdEncoding.EncodeToString([]byte(":secret"))), nil},
		{"control in decoded value", []byte("Basic " + base64.StdEncoding.EncodeToString([]byte("user:secret\n"))), nil},
		{"custody error", []byte("sensitive"), errors.New("secret custody detail")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(server, testDestination)
			cfg.ProxyAuthorization = func(context.Context) ([]byte, error) { return tc.value, tc.err }
			broker, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			stream, peer := net.Pipe()
			defer peer.Close()
			if err := broker.Serve(context.Background(), stream, testDestination); !errors.Is(err, ErrProxyRejected) || err.Error() != ErrProxyRejected.Error() {
				t.Fatalf("invalid authorization returned %v", err)
			}
			for _, b := range tc.value {
				if b != 0 {
					t.Fatal("rejected authorization buffer was not cleared")
				}
			}
		})
	}
	select {
	case <-seen:
		t.Fatal("invalid credentials reached proxy")
	default:
	}
}

func TestHTTPSProxyRejectsAuthenticationWithoutFallback(t *testing.T) {
	server := startProxy(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="synthetic"`)
		http.Error(w, "untrusted proxy detail", http.StatusProxyAuthRequired)
	})
	cfg := testConfig(server, testDestination)
	credential := []byte("Basic b3BlcmF0b3I6c3ludGhldGlj")
	cfg.ProxyAuthorization = func(context.Context) ([]byte, error) { return credential, nil }
	broker, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	stream, peer := net.Pipe()
	defer peer.Close()
	ready := false
	err = broker.ServeWithReady(context.Background(), stream, testDestination, func(context.Context) error {
		ready = true
		return nil
	})
	if !errors.Is(err, ErrProxyRejected) || ready {
		t.Fatalf("rejected authentication enabled a tunnel: %v", err)
	}
	for _, b := range credential {
		if b != 0 {
			t.Fatal("proxy credential retained after rejection")
		}
	}
}

func TestServeAllowsOnlyConfiguredDestinationAndPreservesBytes(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
	seen := make(chan string, 1)
	server := startProxy(t, func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Host
		echoTunnel(w)
	})
	broker := newBroker(t, server, testDestination)

	deniedStream, deniedPeer := net.Pipe()
	if err := broker.Serve(context.Background(), deniedStream, "other.provider.com:443"); !errors.Is(err, ErrDestinationDenied) {
		t.Fatalf("unconfigured destination: got %v", err)
	}
	_ = deniedPeer.Close()

	stream, peer := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		done <- broker.ServeWithReady(ctx, stream, testDestination, func(context.Context) error {
			close(ready)
			return nil
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("tunnel ended before ready callback: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not establish tunnel")
	}
	if got := <-seen; got != testDestination {
		t.Fatalf("proxy CONNECT target = %q, want %q", got, testDestination)
	}
	payload := []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x01, 0xfe, 0x00, 0x7f}
	writeDone := make(chan error, 1)
	go func() {
		_, err := peer.Write(payload)
		writeDone <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(peer, got); err != nil {
		t.Fatalf("read opaque tunnel bytes: %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("write opaque tunnel bytes: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("tunnel changed bytes: got %x, want %x", got, payload)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled tunnel returned %v", err)
	}
	_ = peer.Close()
}

func TestPrivateDestinationsAreRejected(t *testing.T) {
	server := startProxy(t, func(w http.ResponseWriter, _ *http.Request) { echoTunnel(w) })
	broker := newBroker(t, server, testDestination)
	for _, destination := range []string{
		"127.0.0.1:443",
		"10.2.3.4:443",
		"[::1]:443",
		"localhost:443",
		"metadata.internal:443",
	} {
		stream, peer := net.Pipe()
		err := broker.Serve(context.Background(), stream, destination)
		_ = peer.Close()
		if !errors.Is(err, ErrPrivateAddress) {
			t.Errorf("%s: got %v, want private-address denial", destination, err)
		}
	}
	if _, err := New(testConfig(server, "192.168.1.5:443")); !errors.Is(err, ErrPrivateAddress) {
		t.Fatalf("private configured address: got %v", err)
	}
}

func TestProxyFailureDoesNotFallBack(t *testing.T) {
	server := startProxy(t, func(w http.ResponseWriter, _ *http.Request) { echoTunnel(w) })
	cfg := testConfig(server, testDestination)
	server.Close()

	broker, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	stream, peer := net.Pipe()
	defer peer.Close()
	err = broker.Serve(context.Background(), stream, testDestination)
	if !errors.Is(err, ErrProxyUnavailable) {
		t.Fatalf("failed proxy returned %v, want no-route failure", err)
	}
}

func TestMalformedCONNECTIsRejected(t *testing.T) {
	server := startProxy(t, func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(rw, "not an HTTP response\r\n\r\n")
		_ = rw.Flush()
	})
	broker := newBroker(t, server, testDestination)
	stream, peer := net.Pipe()
	defer peer.Close()
	err := broker.Serve(context.Background(), stream, testDestination)
	if !errors.Is(err, ErrMalformedCONNECT) {
		t.Fatalf("malformed CONNECT response returned %v", err)
	}
}

func TestCancellationClosesTunnel(t *testing.T) {
	entered := make(chan struct{}, 1)
	server := startProxy(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if rw.Flush() != nil {
			return
		}
		entered <- struct{}{}
		_, _ = io.Copy(io.Discard, rw.Reader)
	})
	broker := newBroker(t, server, testDestination)
	stream, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- broker.Serve(ctx, stream, testDestination) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("proxy did not establish CONNECT")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled tunnel returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled tunnel did not stop")
	}
}

func TestCancellationWhileWaitingForCONNECT(t *testing.T) {
	entered := make(chan struct{}, 1)
	server := startProxy(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		entered <- struct{}{}
		_, _ = io.Copy(io.Discard, rw.Reader)
	})
	broker := newBroker(t, server, testDestination)
	stream, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- broker.Serve(ctx, stream, testDestination) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("proxy did not receive CONNECT")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled CONNECT returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled CONNECT did not stop")
	}
}

func TestConfiguredDurationLimit(t *testing.T) {
	server := startProxy(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, rw.Reader)
	})
	cfg := testConfig(server, testDestination)
	cfg.Timeout = 100 * time.Millisecond
	broker, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	stream, peer := net.Pipe()
	defer peer.Close()
	err = broker.Serve(context.Background(), stream, testDestination)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("duration limit returned %v", err)
	}
}

func TestByteAndConnectionLimits(t *testing.T) {
	entered := make(chan struct{}, 1)
	received := make(chan []byte, 1)
	server := startProxy(t, func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if rw.Flush() != nil {
			return
		}
		entered <- struct{}{}
		data, _ := io.ReadAll(rw.Reader)
		received <- data
	})
	cfg := testConfig(server, testDestination)
	cfg.MaxConnections = 1
	cfg.MaxBytesPerDirection = 4
	broker, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	stream, peer := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- broker.Serve(ctx, stream, testDestination) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not establish CONNECT")
	}

	secondStream, secondPeer := net.Pipe()
	if err := broker.Serve(context.Background(), secondStream, testDestination); !errors.Is(err, ErrCapacity) {
		t.Fatalf("over-capacity connection returned %v", err)
	}
	_ = secondPeer.Close()

	writeDone := make(chan error, 1)
	go func() {
		_, err := peer.Write([]byte("12345"))
		writeDone <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrByteLimit) {
			t.Fatalf("byte limit returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("byte limit did not stop tunnel")
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("write oversized payload: %v", err)
	}
	select {
	case got := <-received:
		if string(got) != "1234" {
			t.Fatalf("proxy received %q, want first four bytes", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not observe bounded payload")
	}
	_ = peer.Close()
}

func TestConfigurationRequiresExplicitTrustAndProxyPolicy(t *testing.T) {
	server := startProxy(t, func(w http.ResponseWriter, _ *http.Request) { echoTunnel(w) })
	cfg := testConfig(server, testDestination)
	cfg.ProxyEnforcesPublicDestinations = false
	if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing proxy destination policy returned %v", err)
	}
	cfg = testConfig(server, testDestination)
	cfg.ProxyRoots = x509.NewCertPool()
	if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty explicit roots returned %v", err)
	}
}

func TestProxyTLSVerifiesConfiguredHost(t *testing.T) {
	server := startProxy(t, func(w http.ResponseWriter, _ *http.Request) { echoTunnel(w) })
	cfg := testConfig(server, testDestination)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProxyURL = fmt.Sprintf("https://proxy.provider.example:%s", port)
	broker, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	stream, peer := net.Pipe()
	defer peer.Close()
	if err := broker.Serve(context.Background(), stream, testDestination); !errors.Is(err, ErrProxyTLS) {
		t.Fatalf("untrusted proxy certificate returned %v", err)
	}
}

func startProxy(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(server.Close)
	return server
}

func newBroker(t *testing.T, server *httptest.Server, destinations ...string) *Broker {
	t.Helper()
	broker, err := New(testConfig(server, destinations...))
	if err != nil {
		t.Fatal(err)
	}
	return broker
}

func testConfig(server *httptest.Server, destinations ...string) Config {
	certPool := x509.NewCertPool()
	certPool.AddCert(server.Certificate())
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	return Config{
		ProxyURL:                        fmt.Sprintf("https://127.0.0.1:%s", port),
		ProxyAddresses:                  []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		ProxyRoots:                      certPool,
		AllowedDestinations:             destinations,
		ProxyEnforcesPublicDestinations: true,
	}
}

func echoTunnel(w http.ResponseWriter) {
	conn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = io.WriteString(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
	if rw.Flush() != nil {
		return
	}
	_, _ = io.Copy(conn, rw.Reader)
}

func TestDestinationMatchingIsExact(t *testing.T) {
	server := startProxy(t, func(w http.ResponseWriter, _ *http.Request) { echoTunnel(w) })
	broker := newBroker(t, server, testDestination)
	for _, destination := range []string{
		"api.provider.com:444",
		"API.provider.com:443",
		"api.provider.com:443/path",
		"api.provider.com:0443",
	} {
		stream, peer := net.Pipe()
		err := broker.Serve(context.Background(), stream, destination)
		_ = peer.Close()
		if !errors.Is(err, ErrDestinationDenied) && !errors.Is(err, ErrPrivateAddress) {
			t.Errorf("%q was not rejected by local exact-match validation: %v", destination, err)
		}
	}
}
