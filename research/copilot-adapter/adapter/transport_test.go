package adapter

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPolicyTransportOnlySendsAuthorizedOperationToControlledEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/inference" || r.Method != http.MethodPost {
			t.Errorf("unexpected controlled request %s %s", r.Method, r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"result":"synthetic"}`)
	}))
	defer server.Close()

	transport, err := NewPolicyTransport(server.URL, OperationPolicy{OperationInference: true})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/inference", strings.NewReader(`{"prompt":"synthetic"}`))
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != `{"result":"synthetic"}` {
		t.Fatalf("unexpected synthetic response %q", body)
	}

	for _, path := range []string{"/auth", "/refresh", "/models", "/telemetry", "/unknown"} {
		req, _ := http.NewRequest(http.MethodPost, server.URL+path, nil)
		if _, err := transport.RoundTrip(req); err == nil {
			t.Fatalf("unauthorized operation %s accepted", path)
		}
	}
}

func TestPolicyTransportRequiresSeparateGrantForEachOperation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	}))
	defer server.Close()
	cases := []struct {
		op     Operation
		path   string
		method string
	}{
		{OperationAuth, "/auth", http.MethodPost},
		{OperationRefresh, "/refresh", http.MethodPost},
		{OperationCatalog, "/models", http.MethodGet},
		{OperationInference, "/inference", http.MethodPost},
		{OperationTelemetry, "/telemetry", http.MethodPost},
	}
	for _, tc := range cases {
		t.Run(string(tc.op), func(t *testing.T) {
			transport, err := NewPolicyTransport(server.URL, OperationPolicy{tc.op: true})
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequest(tc.method, server.URL+tc.path, nil)
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			deniedPath := "/inference"
			if deniedPath == tc.path {
				deniedPath = "/auth"
			}
			deniedMethod := http.MethodPost
			if deniedPath == "/models" {
				deniedMethod = http.MethodGet
			}
			denied, _ := http.NewRequest(deniedMethod, server.URL+deniedPath, nil)
			if _, err := transport.RoundTrip(denied); err == nil {
				t.Fatal("operation outside the grant was permitted")
			}
		})
	}
}

func TestPolicyTransportRejectsAlternatePathsAndCredentialHeaders(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	transport, err := NewPolicyTransport(server.URL, OperationPolicy{OperationInference: true})
	if err != nil {
		t.Fatal(err)
	}
	cases := []*http.Request{}
	otherHost, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:1/inference", nil)
	cases = append(cases, otherHost)
	ipv6Host, _ := http.NewRequest(http.MethodPost, "http://[::1]:1/inference", nil)
	cases = append(cases, ipv6Host)
	query, _ := http.NewRequest(http.MethodPost, server.URL+"/inference?next=http://127.0.0.1", nil)
	cases = append(cases, query)
	trailingSlash, _ := http.NewRequest(http.MethodPost, server.URL+"/inference/", nil)
	cases = append(cases, trailingSlash)
	withAuth, _ := http.NewRequest(http.MethodPost, server.URL+"/inference", nil)
	withAuth.Header.Set("Authorization", "Bearer synthetic-invalid")
	cases = append(cases, withAuth)
	withProxyAuth, _ := http.NewRequest(http.MethodPost, server.URL+"/inference", nil)
	withProxyAuth.Header.Set("Proxy-Authorization", "Bearer synthetic-invalid")
	cases = append(cases, withProxyAuth)
	for i, req := range cases {
		if _, err := transport.RoundTrip(req); err == nil {
			t.Fatalf("alternate request %d accepted", i)
		}
	}
}

func TestPolicyTransportBoundsBodiesAndRejectsRedirects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/inference":
			_, _ = io.WriteString(w, `{"result":"`+strings.Repeat("x", maxSyntheticResponse)+`"}`)
		case "/models":
			http.Redirect(w, r, "/inference", http.StatusFound)
		}
	}))
	defer server.Close()

	transport, err := NewPolicyTransport(server.URL, OperationPolicy{
		OperationInference: true, OperationCatalog: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	largeRequest, _ := http.NewRequest(http.MethodPost, server.URL+"/inference",
		strings.NewReader(strings.Repeat("x", maxSyntheticRequest+1)))
	if _, err := transport.RoundTrip(largeRequest); err == nil {
		t.Fatal("oversized request accepted")
	}
	largeResponse, _ := http.NewRequest(http.MethodPost, server.URL+"/inference", nil)
	if _, err := transport.RoundTrip(largeResponse); err == nil {
		t.Fatal("oversized response accepted")
	}
	redirect, _ := http.NewRequest(http.MethodGet, server.URL+"/models", nil)
	if _, err := transport.RoundTrip(redirect); err == nil {
		t.Fatal("redirect accepted")
	}
}

func TestPolicyTransportCancellationFailsClosed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("cancelled request reached the controlled endpoint")
	}))
	defer server.Close()
	transport, err := NewPolicyTransport(server.URL, OperationPolicy{OperationInference: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/inference", nil)
	if _, err := transport.RoundTrip(req); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("expected sanitized failed operation, got %v", err)
	}
}

func TestPolicyTransportRequiresLoopbackIPLiteral(t *testing.T) {
	for _, endpoint := range []string{
		"https://127.0.0.1:7317",
		"http://localhost:7317",
		"http://192.0.2.1:7317",
		"http://127.0.0.1",
		"http://user@127.0.0.1:7317",
	} {
		if _, err := NewPolicyTransport(endpoint, OperationPolicy{}); err == nil {
			t.Fatalf("unsafe endpoint %q accepted", endpoint)
		}
	}
}
