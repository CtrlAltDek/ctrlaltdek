// Package brokernet provides a fixed-destination HTTP primitive for trusted
// broker code. It does not authorize disclosures or accept adapter requests.
package brokernet

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/egress"
)

var (
	ErrDenied  = errors.New("broker network request denied")
	ErrUnknown = errors.New("broker network request outcome unknown")
)

type Operation string

type Endpoint struct {
	URL                     string
	Method                  string
	AllowedHeaders          []string
	MaxRequest, MaxResponse int64
}

type RouteMode string

const (
	Direct     RouteMode = "direct"
	HTTPSProxy RouteMode = "https-proxy"
)

// Route is trusted configuration. Addresses explicitly bind dial targets to
// IP literals, so neither the runtime nor this transport performs DNS lookup.
// In proxy mode Addresses refer only to the proxy, not the destination.
type Route struct {
	Mode      RouteMode
	ProxyURL  string
	Addresses map[string][]netip.Addr
	Roots     *x509.CertPool
}

type target struct {
	url            string
	method         string
	allowedHeaders map[string]bool
	maxRequest     int64
	maxResponse    int64
	client         *http.Client
}

type Client struct{ targets map[Operation]target }

// Matches lets trusted integration code verify an operation's fixed route.
// It does not authorize dispatch.
func (c *Client) Matches(op Operation, method, endpoint string) bool {
	if c == nil {
		return false
	}
	t, ok := c.targets[op]
	return ok && t.method == method && t.url == endpoint
}

// Response can contain credentials. Formatting and JSON serialization redact
// it; trusted callers must still handle Body and Headers as sensitive.
type Response struct {
	Status  int
	Body    []byte
	Headers http.Header
}

func (Response) String() string               { return "[REDACTED broker response]" }
func (Response) GoString() string             { return "[REDACTED broker response]" }
func (Response) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED broker response]"`), nil }
func (Response) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, "[REDACTED broker response]") }

// New requires an explicit route, certificate roots, and one fixed endpoint
// per operation. Config must be constructed by trusted broker wiring, never
// by an adapter, view or model. It does not use ambient proxy or DNS settings.
func New(endpoints map[Operation]Endpoint, route Route) (*Client, error) {
	if len(endpoints) == 0 || len(endpoints) > 16 || route.Roots == nil ||
		(route.Mode != Direct && route.Mode != HTTPSProxy) || (route.Mode == Direct && route.ProxyURL != "") {
		return nil, ErrDenied
	}
	var proxy *url.URL
	if route.Mode == HTTPSProxy {
		var err error
		proxy, err = parseOrigin(route.ProxyURL, false)
		if err != nil {
			return nil, ErrDenied
		}
	}
	out := &Client{targets: make(map[Operation]target, len(endpoints))}
	for op, endpoint := range endpoints {
		if !validOperation(op) || (endpoint.Method != http.MethodGet && endpoint.Method != http.MethodPost &&
			endpoint.Method != http.MethodDelete) || endpoint.MaxRequest < 0 || endpoint.MaxRequest > 1<<20 ||
			endpoint.MaxResponse < 1 || endpoint.MaxResponse > 4<<20 {
			return nil, ErrDenied
		}
		dest, err := parseOrigin(endpoint.URL, true)
		if err != nil {
			return nil, ErrDenied
		}
		headers := make(map[string]bool, len(endpoint.AllowedHeaders))
		for _, name := range endpoint.AllowedHeaders {
			name = http.CanonicalHeaderKey(name)
			if !permittedHeader(name) || headers[name] {
				return nil, ErrDenied
			}
			headers[name] = true
		}
		dialHost := authority(dest)
		if proxy != nil {
			dialHost = authority(proxy)
		}
		addrs := append([]netip.Addr(nil), route.Addresses[dialHost]...)
		if len(addrs) == 0 || len(addrs) > 16 {
			return nil, ErrDenied
		}
		for _, addr := range addrs {
			if !addr.IsValid() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
				return nil, ErrDenied
			}
		}
		tr := &http.Transport{
			Proxy:                  nil,
			DisableKeepAlives:      true,
			DisableCompression:     true,
			TLSClientConfig:        &tls.Config{RootCAs: route.Roots.Clone(), MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  30 * time.Second,
			MaxResponseHeaderBytes: 32 << 10,
			DialContext:            fixedDial(dialHost, addrs),
		}
		if proxy != nil {
			tr.Proxy = http.ProxyURL(proxy)
		}
		out.targets[op] = target{
			url: dest.String(), method: endpoint.Method, allowedHeaders: headers,
			maxRequest: endpoint.MaxRequest, maxResponse: endpoint.MaxResponse,
			client: &http.Client{Transport: tr, Timeout: time.Minute,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		}
	}
	return out, nil
}

// Do sends bytes constructed and authorized by trusted broker code. It must
// never be exposed as an adapter-controlled URL, header or payload relay.
// Errors after dispatch are ambiguous and must not trigger automatic retries.
func (c *Client) Do(ctx context.Context, op Operation, body []byte, headers http.Header) (Response, error) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return Response{}, ErrDenied
	}
	t, ok := c.targets[op]
	if !ok || int64(len(body)) > t.maxRequest || (t.method == http.MethodGet && len(body) != 0) {
		return Response{}, ErrDenied
	}
	safeHeaders := make(http.Header, len(headers))
	for name, values := range headers {
		canonical := http.CanonicalHeaderKey(name)
		if !t.allowedHeaders[canonical] || safeHeaders[canonical] != nil || len(values) != 1 ||
			len(values[0]) > 8192 || !validHeaderValue(values[0]) {
			return Response{}, ErrDenied
		}
		safeHeaders[canonical] = []string{values[0]}
	}
	req, err := http.NewRequestWithContext(ctx, t.method, t.url, bytes.NewReader(body))
	if err != nil {
		return Response{}, ErrDenied
	}
	req.Header = safeHeaders
	resp, err := t.client.Do(req)
	if err != nil {
		return Response{}, ErrUnknown
	}
	encodings := resp.Header.Values("Content-Encoding")
	if resp.StatusCode < 200 || (resp.StatusCode >= 300 && resp.StatusCode < 400) ||
		len(encodings) > 1 || (len(encodings) == 1 && encodings[0] != "identity") {
		_ = resp.Body.Close()
		return Response{}, ErrUnknown
	}
	result, err := io.ReadAll(io.LimitReader(resp.Body, t.maxResponse+1))
	closeErr := resp.Body.Close()
	if err != nil || closeErr != nil || int64(len(result)) > t.maxResponse {
		return Response{}, ErrUnknown
	}
	outHeaders := make(http.Header)
	for _, name := range []string{"Content-Type", "Retry-After", "X-Oauth-Scopes", "Github-Authentication-Token-Expiration"} {
		if values := resp.Header.Values(name); len(values) == 1 && len(values[0]) <= 1024 && validHeaderValue(values[0]) {
			outHeaders.Set(name, values[0])
		}
	}
	return Response{Status: resp.StatusCode, Body: result, Headers: outHeaders}, nil
}

func fixedDial(expected string, addresses []netip.Addr) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if (network != "tcp" && network != "tcp4" && network != "tcp6") || !strings.EqualFold(address, expected) {
			return nil, ErrDenied
		}
		_, port, err := net.SplitHostPort(expected)
		if err != nil {
			return nil, ErrDenied
		}
		dialer := net.Dialer{Timeout: 5 * time.Second}
		for _, ip := range addresses {
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
			if err == nil {
				egress.Record(egress.ProviderCall, expected, conn.RemoteAddr())
				return conn, nil
			}
			if ctx.Err() != nil {
				break
			}
		}
		return nil, ErrUnknown
	}
}

func parseOrigin(raw string, path bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || u.RawPath != "" || u.Opaque != "" ||
		(!path && u.Path != "") || (path && (!strings.HasPrefix(u.Path, "/") || u.Path == "/")) {
		return nil, ErrDenied
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, ErrDenied
		}
	}
	return u, nil
}

func authority(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func validOperation(op Operation) bool {
	if len(op) == 0 || len(op) > 64 {
		return false
	}
	for _, c := range op {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func permittedHeader(name string) bool {
	switch name {
	case "Accept", "Authorization", "Content-Type", "User-Agent", "X-Github-Api-Version":
		return true
	default:
		return false
	}
}

func validHeaderValue(value string) bool {
	for _, b := range []byte(value) {
		if b < 32 || b > 126 {
			return false
		}
	}
	return true
}
