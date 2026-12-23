package copilotauth

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"

	"github.com/ctrlaltdek/ctrlaltdek/internal/brokernet"
	"github.com/ctrlaltdek/ctrlaltdek/internal/netguard"
)

// DirectIdentityRoute pins public GitHub addresses for the fixed identity
// operation. It refuses configured proxies and never falls back to another route.
func DirectIdentityRoute(ctx context.Context) (http.RoundTripper, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("active context required for GitHub identity route")
	}
	if netguard.ProxyConfigured() {
		return nil, netguard.ErrProxyConfigured
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", "api.github.com")
	if err != nil || len(addresses) == 0 || len(addresses) > 16 {
		return nil, errors.New("GitHub identity address resolution failed")
	}
	for _, address := range addresses {
		if !netguard.PublicAddr(address) {
			return nil, errors.New("GitHub identity resolved to a non-public address")
		}
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		return nil, errors.New("system TLS trust roots unavailable")
	}
	client, err := brokernet.New(map[brokernet.Operation]brokernet.Endpoint{
		IdentityOperation: {
			URL: identityURL, Method: http.MethodGet,
			AllowedHeaders: []string{"Authorization", "Accept", "User-Agent", "X-GitHub-Api-Version"},
			MaxResponse:    64 << 10,
		},
	}, brokernet.Route{Mode: brokernet.Direct, Roots: roots,
		Addresses: map[string][]netip.Addr{"api.github.com:443": addresses}})
	if err != nil {
		return nil, err
	}
	route, err := BrokerIdentityRoute(client)
	if err != nil {
		return nil, err
	}
	return directIdentityRoute{route: route}, nil
}

type directIdentityRoute struct {
	route http.RoundTripper
}

func (r directIdentityRoute) RoundTrip(req *http.Request) (*http.Response, error) {
	if netguard.ProxyConfigured() {
		if req != nil && req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, netguard.ErrProxyConfigured
	}
	return r.route.RoundTrip(req)
}
