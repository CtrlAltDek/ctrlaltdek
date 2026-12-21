package copilotauth

import (
	"errors"
	"net/http"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/netguard"
)

func TestDirectIdentityRouteRechecksProxyPolicy(t *testing.T) {
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(name, "")
	}
	calls := 0
	route := directIdentityRoute{route: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusOK}, nil
	})}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, identityURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := route.RoundTrip(req); err != nil || calls != 1 {
		t.Fatalf("direct request failed: %v", err)
	}
	t.Setenv("HTTPS_PROXY", "http://proxy.example")
	if _, err := route.RoundTrip(req); !errors.Is(err, netguard.ErrProxyConfigured) || calls != 1 {
		t.Fatalf("direct request bypassed proxy policy: %v", err)
	}
}
