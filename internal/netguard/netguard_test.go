package netguard

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/egress"
)

func TestPublicAddr(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8": true, "1.1.1.1": true, "2606:4700:4700::1111": true, "::ffff:8.8.8.8": true,
		"64:ff9b::808:808": true, "2002:808:808::1": true,
		"127.0.0.1": false, "127.1.2.3": false, "10.1.2.3": false, "172.16.0.1": false, "172.31.255.255": false,
		"192.168.1.1": false, "169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "255.255.255.255": false,
		"224.0.0.1": false, "198.18.0.1": false, "192.0.2.1": false, "240.0.0.1": false,
		"::1": false, "::": false, "::ffff:127.0.0.1": false, "::ffff:169.254.169.254": false, "fe80::1": false,
		"fd00:ec2::254": false, "fc00::1": false, "ff02::1": false, "2001:db8::1": false, "2001::1": false,
		"64:ff9b::7f00:1": false, "64:ff9b::a9fe:a9fe": false, "2002:7f00:1::": false, "2002:c0a8:101::": false,
	}
	for s, want := range cases {
		if got := PublicAddr(netip.MustParseAddr(s)); got != want {
			t.Errorf("PublicAddr(%s) = %v, want %v", s, got, want)
		}
	}
}

type srv struct {
	*httptest.Server
	hits atomic.Int64
}

func newSrv(t *testing.T, h http.HandlerFunc) *srv {
	s := &srv{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		h(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func host(s *httptest.Server) string { u, _ := url.Parse(s.URL); return u.Host }

func loopbackOK(a netip.Addr) bool { return a.IsLoopback() }

func TestLoopbackBlockedAtDialByDefault(t *testing.T) {
	s := newSrv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("secret")) })
	c, err := New(Policy{AllowedHosts: []string{host(s.Server)}, AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Get(context.Background(), s.URL, ""); !errors.Is(err, ErrAddressBlocked) {
		t.Fatalf("want ErrAddressBlocked, got %v", err)
	}
	if s.hits.Load() != 0 {
		t.Fatal("request reached the internal server")
	}
}

// A registered hostname that resolves to an internal address (DNS rebinding) is blocked at dial time.
func TestHostnameResolvingToLoopbackBlocked(t *testing.T) {
	s := newSrv(t, func(w http.ResponseWriter, r *http.Request) {})
	u, _ := url.Parse(s.URL)
	h := "localhost:" + u.Port()
	c, _ := New(Policy{AllowedHosts: []string{h}, AllowHTTP: true})
	if _, _, err := c.Get(context.Background(), "http://"+h+"/", ""); !errors.Is(err, ErrAddressBlocked) {
		t.Fatalf("want ErrAddressBlocked, got %v", err)
	}
	if s.hits.Load() != 0 {
		t.Fatal("request reached the internal server")
	}
}

func TestAllowlistSchemeAndUserinfo(t *testing.T) {
	s := newSrv(t, func(w http.ResponseWriter, r *http.Request) {})
	c, _ := New(Policy{AllowedHosts: []string{"example.com"}, AllowHTTP: true, AllowAddr: loopbackOK})
	if _, _, err := c.Get(context.Background(), s.URL, ""); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("want ErrHostNotAllowed, got %v", err)
	}
	strict, _ := New(Policy{AllowedHosts: []string{host(s.Server)}})
	if _, _, err := strict.Get(context.Background(), s.URL, ""); !errors.Is(err, ErrSchemeNotAllowed) {
		t.Fatalf("want ErrSchemeNotAllowed, got %v", err)
	}
	for _, raw := range []string{"file:///etc/passwd", "gopher://example.com/", "ftp://example.com/"} {
		if _, _, err := strict.Get(context.Background(), raw, ""); !errors.Is(err, ErrSchemeNotAllowed) {
			t.Errorf("%s: want ErrSchemeNotAllowed, got %v", raw, err)
		}
	}
	if _, _, err := c.Get(context.Background(), "http://user:pw@"+host(s.Server)+"/", ""); err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatalf("want credential rejection, got %v", err)
	}
	if s.hits.Load() != 0 {
		t.Fatal("rejected requests reached the server")
	}
}

func TestRedirects(t *testing.T) {
	other := newSrv(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("other")) })
	s := newSrv(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/cross":
			http.Redirect(w, r, other.URL+"/", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	})
	c, _ := New(Policy{AllowedHosts: []string{host(s.Server), host(other.Server)}, AllowHTTP: true, AllowAddr: loopbackOK})
	if b, _, err := c.Get(context.Background(), s.URL+"/same", ""); err != nil || string(b) != "ok" {
		t.Fatalf("same-origin redirect: %q %v", b, err)
	}
	if _, _, err := c.Get(context.Background(), s.URL+"/cross", ""); !errors.Is(err, ErrRedirectNotAllowed) {
		t.Fatalf("cross-origin redirect: want ErrRedirectNotAllowed, got %v", err)
	}
	if other.hits.Load() != 0 {
		t.Fatal("cross-origin redirect was followed")
	}
	if _, _, err := c.Get(context.Background(), s.URL+"/loop", ""); err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Fatalf("redirect loop: got %v", err)
	}
}

func TestSizeLimits(t *testing.T) {
	big := strings.Repeat("x", 2048)
	s := newSrv(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/chunked" {
			w.(http.Flusher).Flush()
		}
		_, _ = w.Write([]byte(big))
	})
	c, _ := New(Policy{AllowedHosts: []string{host(s.Server)}, AllowHTTP: true, AllowAddr: loopbackOK, MaxBytes: 1024})
	for _, p := range []string{"/", "/chunked"} {
		if _, _, err := c.Get(context.Background(), s.URL+p, ""); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: want ErrTooLarge, got %v", p, err)
		}
	}
	ok, _ := New(Policy{AllowedHosts: []string{host(s.Server)}, AllowHTTP: true, AllowAddr: loopbackOK, MaxBytes: 4096})
	if b, _, err := ok.Get(context.Background(), s.URL, ""); err != nil || len(b) != 2048 {
		t.Fatalf("within limit: %d %v", len(b), err)
	}
}

func TestNon2xxIsAnError(t *testing.T) {
	s := newSrv(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "nope", http.StatusForbidden) })
	c, _ := New(Policy{AllowedHosts: []string{host(s.Server)}, AllowHTTP: true, AllowAddr: loopbackOK})
	if _, _, err := c.Get(context.Background(), s.URL, ""); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("want status error, got %v", err)
	}
}

func TestProxyEnvironmentFailsClosed(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.example:3128")
	if _, err := New(Policy{AllowedHosts: []string{"example.com"}}); !errors.Is(err, ErrProxyConfigured) {
		t.Fatalf("want ErrProxyConfigured, got %v", err)
	}
}

func TestSourceReadRecordsEgressAttribution(t *testing.T) {
	s := newSrv(t, func(w http.ResponseWriter, r *http.Request) {})
	var got []egress.Event
	defer egress.SetObserver(func(e egress.Event) { got = append(got, e) })()
	c, _ := New(Policy{AllowedHosts: []string{host(s.Server)}, AllowHTTP: true, AllowAddr: loopbackOK})
	if _, _, err := c.Get(context.Background(), s.URL+"/secret/path?token=x", ""); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Purpose != egress.SourceRead || got[0].Destination != host(s.Server) ||
		got[0].Remote != host(s.Server) {
		t.Fatalf("events = %+v", got)
	}
	if strings.Contains(got[0].Destination+got[0].Remote, "secret") || strings.Contains(got[0].Destination, "token") {
		t.Fatal("path or query recorded")
	}
}
