package brokernet

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func testConfig(t *testing.T, server *httptest.Server) (map[Operation]Endpoint, Route) {
	t.Helper()
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return map[Operation]Endpoint{"inference": {
		URL: server.URL + "/approved", Method: http.MethodPost,
		AllowedHeaders: []string{"Authorization", "Content-Type"}, MaxRequest: 64, MaxResponse: 64,
	}}, Route{Mode: Direct, Roots: roots,
		Addresses: map[string][]netip.Addr{authority(u): {netip.MustParseAddr("127.0.0.1")}}}
}

func TestFixedOperationRouteAndRequestDenial(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/approved" || r.Header.Get("Authorization") != "Bearer synthetic" {
			t.Error("unexpected request reached the server")
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"synthetic":true}` {
			t.Error("unexpected body")
		}
		w.Header().Set("X-Oauth-Scopes", "scope-a")
		w.Header().Set("GitHub-Authentication-Token-Expiration", "2099-01-02 03:04:05 UTC")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer server.Close()
	config, route := testConfig(t, server)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	client, err := New(config, route)
	if err != nil {
		t.Fatal(err)
	}
	// Subsequent mutation of trusted configuration cannot widen this client.
	config["inference"] = Endpoint{URL: "https://example.com/other"}
	route.Addresses[authorityMust(t, server.URL)][0] = netip.MustParseAddr("127.0.0.2")
	headers := http.Header{"Authorization": {"Bearer synthetic"}, "Content-Type": {"application/json"}}
	got, err := client.Do(t.Context(), "inference", []byte(`{"synthetic":true}`), headers)
	if err != nil || got.Status != http.StatusOK || string(got.Body) != `{"ok":true}` || got.Headers.Get("X-Oauth-Scopes") != "scope-a" ||
		got.Headers.Get("GitHub-Authentication-Token-Expiration") != "2099-01-02 03:04:05 UTC" {
		t.Fatalf("fixed endpoint request failed: status=%d err=%v", got.Status, err)
	}
	for name, attempt := range map[string]func() error{
		"unknown operation": func() error { _, err := client.Do(t.Context(), "telemetry", nil, nil); return err },
		"oversized body": func() error {
			_, err := client.Do(t.Context(), "inference", []byte(strings.Repeat("x", 65)), nil)
			return err
		},
		"unapproved header": func() error {
			_, err := client.Do(t.Context(), "inference", nil, http.Header{"Cookie": {"synthetic"}})
			return err
		},
		"duplicate header": func() error {
			_, err := client.Do(t.Context(), "inference", nil, http.Header{"Authorization": {"a"}, "authorization": {"b"}})
			return err
		},
		"invalid header": func() error {
			_, err := client.Do(t.Context(), "inference", nil, http.Header{"Authorization": {"bad\r\nvalue"}})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := attempt(); !errors.Is(err, ErrDenied) {
				t.Fatalf("request was not denied: %v", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.Do(ctx, "inference", nil, nil); !errors.Is(err, ErrDenied) || calls.Load() != 1 {
		t.Fatal("denied or cancelled request reached the server")
	}
}

func authorityMust(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return authority(u)
}

func TestExplicitIPDoesNotResolveEndpointHostname(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	}))
	defer server.Close()
	config, route := testConfig(t, server)
	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = net.JoinHostPort("example.com", u.Port())
	endpoint := config["inference"]
	endpoint.URL = u.String() + "/approved"
	config["inference"] = endpoint
	route.Addresses = map[string][]netip.Addr{authority(u): {netip.MustParseAddr("127.0.0.1")}}

	var dnsCalls atomic.Int32
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		dnsCalls.Add(1)
		return nil, errors.New("unexpected DNS lookup")
	}}
	defer func() { net.DefaultResolver = previous }()
	client, err := New(config, route)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(t.Context(), "inference", nil, nil); err != nil || dnsCalls.Load() != 0 {
		t.Fatalf("fixed IP route performed DNS resolution or failed: %v", err)
	}
}

func TestRejectsRedirectsAndUnboundedResponses(t *testing.T) {
	for _, mode := range []string{"redirect", "oversized", "compressed"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				switch mode {
				case "redirect":
					http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
				case "oversized":
					_, _ = io.WriteString(w, strings.Repeat("x", 65))
				case "compressed":
					w.Header().Set("Content-Encoding", "gzip")
					_, _ = io.WriteString(w, "not accepted")
				}
			}))
			defer server.Close()
			config, route := testConfig(t, server)
			client, err := New(config, route)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Do(t.Context(), "inference", nil, nil); !errors.Is(err, ErrUnknown) || calls.Load() != 1 {
				t.Fatalf("unsafe response was accepted or retried: %v", err)
			}
		})
	}
}

func TestExplicitProxyFailureNeverFallsBackToDirect(t *testing.T) {
	var originCalls, proxyCalls atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { originCalls.Add(1) }))
	defer origin.Close()
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalls.Add(1)
		if r.Method != http.MethodConnect {
			t.Error("proxy received a non-CONNECT request")
		}
		http.Error(w, "proxy denied", http.StatusForbidden)
	}))
	defer proxy.Close()
	config, route := testConfig(t, origin)
	route.Mode, route.ProxyURL = HTTPSProxy, proxy.URL
	route.Roots.AddCert(proxy.Certificate())
	route.Addresses = map[string][]netip.Addr{authorityMust(t, proxy.URL): {netip.MustParseAddr("127.0.0.1")}}
	client, err := New(config, route)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(t.Context(), "inference", nil, nil); !errors.Is(err, ErrUnknown) ||
		proxyCalls.Load() != 1 || originCalls.Load() != 0 {
		t.Fatalf("proxy failure bypassed the proxy: %v", err)
	}
}

func TestRejectsUnsafeConfigurationAndRedactsResponses(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	config, route := testConfig(t, server)
	for name, mutate := range map[string]func(map[Operation]Endpoint, *Route){
		"implicit route": func(_ map[Operation]Endpoint, r *Route) { r.Mode = "" },
		"implicit roots": func(_ map[Operation]Endpoint, r *Route) { r.Roots = nil },
		"missing addresses": func(_ map[Operation]Endpoint, r *Route) {
			r.Addresses = nil
		},
		"unsafe proxy": func(_ map[Operation]Endpoint, r *Route) { r.Mode, r.ProxyURL = HTTPSProxy, "http://localhost:8080" },
		"arbitrary URL": func(e map[Operation]Endpoint, _ *Route) {
			v := e["inference"]
			v.URL = "https://user:password@example.com/path"
			e["inference"] = v
		},
		"unapproved header": func(e map[Operation]Endpoint, _ *Route) {
			v := e["inference"]
			v.AllowedHeaders = []string{"Proxy-Authorization"}
			e["inference"] = v
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := make(map[Operation]Endpoint, len(config))
			for k, v := range config {
				e[k] = v
			}
			r := route
			mutate(e, &r)
			if _, err := New(e, r); !errors.Is(err, ErrDenied) {
				t.Fatalf("unsafe configuration accepted: %v", err)
			}
		})
	}
	response := Response{Status: 200, Body: []byte("synthetic-secret"), Headers: http.Header{"Authorization": {"synthetic-secret"}}}
	raw, err := json.Marshal(response)
	if err != nil || strings.Contains(string(raw), "synthetic-secret") ||
		strings.Contains(fmt.Sprintf("%+v %#v %s", response, response, response), "synthetic-secret") {
		t.Fatal("response formatting exposed sensitive content")
	}
}
