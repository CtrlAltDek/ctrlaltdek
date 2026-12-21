// Package netguard provides the only HTTP client the broker uses for outbound
// reads. It enforces an exact host allowlist, HTTPS, dial-time IP checks (so DNS
// rebinding cannot reach internal addresses), same-origin redirects, response
// size and time limits, and refuses to run behind an environment proxy whose
// resolution it cannot check.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/egress"
)

// Defaults.
const (
	DefaultMaxBytes     = 2 << 20
	DefaultTimeout      = 15 * time.Second
	DefaultMaxRedirects = 3
)

// Errors.
var (
	ErrHostNotAllowed     = errors.New("netguard: host is not in the allowlist")
	ErrAddressBlocked     = errors.New("netguard: destination address is not publicly routable")
	ErrSchemeNotAllowed   = errors.New("netguard: only https is permitted")
	ErrRedirectNotAllowed = errors.New("netguard: redirect leaves the registered origin")
	ErrTooLarge           = errors.New("netguard: response exceeds the size limit")
	ErrProxyConfigured    = errors.New("netguard: an HTTP(S)_PROXY environment variable is set; proxied egress is not supported yet, refusing to bypass or trust it")
)

// Policy describes what one client may reach.
type Policy struct {
	// AllowedHosts are exact host[:port] values (lowercase). Port 443 is implied when absent.
	AllowedHosts []string
	MaxBytes     int64
	Timeout      time.Duration
	MaxRedirects int
	// AllowAddr overrides the public-address check. Tests only; never set from configuration.
	AllowAddr func(netip.Addr) bool
	// AllowHTTP permits plain http (tests only; never set from configuration).
	AllowHTTP bool
}

// Client is a guarded HTTP client.
type Client struct {
	p     Policy
	hosts map[string]bool
	hc    *http.Client
}

// ProxyConfigured reports whether a proxy environment variable is set, in which
// case New refuses to build a client.
func ProxyConfigured() bool {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		if os.Getenv(k) != "" {
			return true
		}
	}
	return false
}

// New builds a client. It fails closed when an environment proxy is configured.
func New(p Policy) (*Client, error) {
	if ProxyConfigured() {
		return nil, ErrProxyConfigured
	}
	if p.MaxBytes <= 0 {
		p.MaxBytes = DefaultMaxBytes
	}
	if p.Timeout <= 0 {
		p.Timeout = DefaultTimeout
	}
	if p.MaxRedirects < 0 {
		p.MaxRedirects = 0
	} else if p.MaxRedirects == 0 {
		p.MaxRedirects = DefaultMaxRedirects
	}
	c := &Client{p: p, hosts: map[string]bool{}}
	for _, h := range p.AllowedHosts {
		c.hosts[normHost(h)] = true
	}
	allow := p.AllowAddr
	if allow == nil {
		allow = PublicAddr
	}
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("%w: %s", ErrAddressBlocked, address)
			}
			if !allow(ap.Addr().Unmap()) {
				return fmt.Errorf("%w: %s", ErrAddressBlocked, ap.Addr())
			}
			return nil
		},
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, address)
			if err == nil {
				egress.Record(egress.SourceRead, address, conn.RemoteAddr())
			}
			return conn, err
		},
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           16,
		IdleConnTimeout:        60 * time.Second,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	c.hc = &http.Client{
		Transport: tr,
		Timeout:   p.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > p.MaxRedirects {
				return fmt.Errorf("netguard: more than %d redirects", p.MaxRedirects)
			}
			if req.URL.Scheme != via[0].URL.Scheme || normHost(req.URL.Host) != normHost(via[0].URL.Host) {
				return ErrRedirectNotAllowed
			}
			return c.checkURL(req.URL)
		},
	}
	return c, nil
}

func normHost(h string) string {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if _, _, err := net.SplitHostPort(h); err != nil {
		h = net.JoinHostPort(strings.Trim(h, "[]"), "443")
	}
	return h
}

func (c *Client) checkURL(u *url.URL) error {
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && c.p.AllowHTTP:
	default:
		return ErrSchemeNotAllowed
	}
	if u.User != nil {
		return fmt.Errorf("netguard: credentials in URLs are not permitted")
	}
	host := u.Host
	if u.Port() == "" && u.Scheme == "http" {
		host = net.JoinHostPort(u.Hostname(), "80")
	}
	if !c.hosts[normHost(host)] {
		return fmt.Errorf("%w: %s", ErrHostNotAllowed, u.Host)
	}
	return nil
}

// Get fetches a registered URL and returns at most MaxBytes of body.
func (c *Client) Get(ctx context.Context, rawURL string, accept string) ([]byte, http.Header, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, err
	}
	if err := c.checkURL(u); err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "CtrlAltDek/0 (+https://github.com/ctrlaltdek)")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, resp.Header, fmt.Errorf("netguard: unexpected status %d", resp.StatusCode)
	}
	if resp.ContentLength > c.p.MaxBytes {
		return nil, resp.Header, ErrTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, c.p.MaxBytes+1))
	if err != nil {
		return nil, resp.Header, err
	}
	if int64(len(b)) > c.p.MaxBytes {
		return nil, resp.Header, ErrTooLarge
	}
	return b, resp.Header, nil
}

var blocked = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
		"::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// PublicAddr reports whether addr is a publicly routable unicast address.
// IPv4-mapped, NAT64 (64:ff9b::/96) and 6to4 (2002::/16) addresses are checked
// against their embedded IPv4 address.
func PublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	if a.Is6() {
		b := a.As16()
		if netip.MustParsePrefix("64:ff9b::/96").Contains(a) {
			return PublicAddr(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		}
		if netip.MustParsePrefix("2002::/16").Contains(a) {
			return PublicAddr(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
		}
	}
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return a.IsGlobalUnicast()
}
