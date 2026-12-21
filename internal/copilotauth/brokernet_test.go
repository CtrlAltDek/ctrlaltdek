package copilotauth

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/brokernet"
)

type fakeBrokerHTTP struct {
	badRoute brokernet.Operation
	op       brokernet.Operation
	body     string
	reply    []byte
	calls    int
}

func (c *fakeBrokerHTTP) Matches(op brokernet.Operation, method, endpoint string) bool {
	if c.badRoute == op {
		return false
	}
	switch op {
	case DeviceOperation:
		return method == http.MethodPost && endpoint == deviceEndpoint
	case PollOperation, RefreshOperation:
		return method == http.MethodPost && endpoint == tokenEndpoint
	case IdentityOperation:
		return method == http.MethodGet && endpoint == identityURL
	case RevokeOperation:
		return method == http.MethodDelete && endpoint == "https://api.github.com/applications/app-id/grant"
	default:
		return false
	}
}

func (c *fakeBrokerHTTP) Do(_ context.Context, op brokernet.Operation, body []byte, _ http.Header) (brokernet.Response, error) {
	c.calls++
	c.op, c.body = op, string(body)
	c.reply = []byte(`{"synthetic":"secret"}`)
	return brokernet.Response{Status: http.StatusOK, Body: c.reply, Headers: http.Header{"Content-Type": {"application/json"}}}, nil
}

func TestBrokerIdentityRouteRequiresExactOperation(t *testing.T) {
	if _, err := BrokerIdentityRoute(nil); err == nil {
		t.Fatal("nil broker accepted")
	}
	route := brokernet.Route{Mode: brokernet.Direct, Roots: x509.NewCertPool(),
		Addresses: map[string][]netip.Addr{"api.github.com:443": {netip.MustParseAddr("8.8.8.8")}}}
	for _, tc := range []struct {
		name     string
		endpoint brokernet.Endpoint
		wantErr  bool
	}{
		{"identity", brokernet.Endpoint{URL: identityURL, Method: http.MethodGet, MaxResponse: 100}, false},
		{"wrong path", brokernet.Endpoint{URL: "https://api.github.com/other", Method: http.MethodGet, MaxResponse: 100}, true},
		{"wrong method", brokernet.Endpoint{URL: identityURL, Method: http.MethodPost, MaxResponse: 100}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := brokernet.New(map[brokernet.Operation]brokernet.Endpoint{IdentityOperation: tc.endpoint}, route)
			if err != nil {
				t.Fatal(err)
			}
			_, err = BrokerIdentityRoute(client)
			if (err != nil) != tc.wantErr {
				t.Fatalf("unexpected identity route result: %v", err)
			}
		})
	}
}

func TestBrokerRoutesBindOperationsAndClearResponseBytes(t *testing.T) {
	client := &fakeBrokerHTTP{}
	routes, err := brokerRoutes(client, "app-id")
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tokenEndpoint, strings.NewReader("synthetic-body"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := routes.Refresh.RoundTrip(req)
	if err != nil || client.op != RefreshOperation || client.body != "synthetic-body" || resp.StatusCode != http.StatusOK {
		t.Fatalf("incorrect broker route: %v", err)
	}
	result, err := io.ReadAll(resp.Body)
	if err != nil || string(result) != `{"synthetic":"secret"}` {
		t.Fatal("response was not delivered")
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	for _, b := range client.reply {
		if b != 0 {
			t.Fatal("broker response buffer was not cleared")
		}
	}
	if _, err := resp.Body.Read(make([]byte, 1)); !errors.Is(err, http.ErrBodyReadAfterClose) {
		t.Fatal("closed response body remained readable")
	}
}

func TestBrokerRoutesRejectRouteSubstitutionAndBadRequests(t *testing.T) {
	for _, op := range []brokernet.Operation{DeviceOperation, PollOperation, IdentityOperation, RefreshOperation, RevokeOperation} {
		if _, err := brokerRoutes(&fakeBrokerHTTP{badRoute: op}, "app-id"); err == nil {
			t.Fatalf("mismatched route %q accepted", op)
		}
	}
	client := &fakeBrokerHTTP{}
	routes, err := brokerRoutes(client, "app-id")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, endpoint string }{
		{http.MethodGet, tokenEndpoint},
		{http.MethodPost, tokenEndpoint + "?other=1"},
		{http.MethodPost, "https://example.com/login/oauth/access_token"},
	} {
		req, err := http.NewRequestWithContext(t.Context(), tc.method, tc.endpoint, strings.NewReader("synthetic"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := routes.Refresh.RoundTrip(req); err == nil {
			t.Fatal("mismatched OAuth request accepted")
		}
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, tokenEndpoint, strings.NewReader(strings.Repeat("x", maxBody+1)))
	if _, err := routes.Refresh.RoundTrip(req); err == nil || client.calls != 0 {
		t.Fatal("oversized or mismatched request reached the broker")
	}
}
