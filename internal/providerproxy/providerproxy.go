// Package providerproxy carries a private adapter stream through a broker-owned
// direct route or an explicitly configured HTTPS CONNECT proxy. It forwards
// traffic only to registered destinations without terminating its TLS.
package providerproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/egress"
	"github.com/ctrlaltdek/ctrlaltdek/internal/netguard"
)

const (
	defaultConnections       = 16
	maxConnections           = 128
	defaultBytesPerDirection = 8 << 20
	maxBytesPerDirection     = 64 << 20
	defaultTimeout           = 2 * time.Minute
	maxTimeout               = 10 * time.Minute
	defaultDialTimeout       = 5 * time.Second
	maxDialTimeout           = 30 * time.Second
	maxProxyAddresses        = 8
	maxConnectHeaderBytes    = 16 << 10
)

var (
	ErrInvalidConfig     = errors.New("providerproxy: invalid trusted configuration")
	ErrDestinationDenied = errors.New("providerproxy: destination is not allowed")
	ErrPrivateAddress    = errors.New("providerproxy: private destination is not allowed")
	ErrCapacity          = errors.New("providerproxy: connection capacity reached")
	ErrProxyUnavailable  = errors.New("providerproxy: configured proxy is unavailable")
	ErrDirectUnavailable = errors.New("providerproxy: direct destination is unavailable")
	ErrProxyTLS          = errors.New("providerproxy: proxy TLS verification failed")
	ErrMalformedCONNECT  = errors.New("providerproxy: malformed CONNECT response")
	ErrProxyRejected     = errors.New("providerproxy: proxy rejected CONNECT")
	ErrByteLimit         = errors.New("providerproxy: byte limit exceeded")
	ErrTunnelFailed      = errors.New("providerproxy: tunnel failed")
)

type deniedDestinationDiagnostic struct{ class string }

func (e deniedDestinationDiagnostic) Error() string { return ErrDestinationDenied.Error() }
func (e deniedDestinationDiagnostic) Unwrap() error { return ErrDestinationDenied }

// DeniedDestinationClass returns only fixed, documented provider host classes.
// It never returns the untrusted requested destination.
func DeniedDestinationClass(err error) string {
	var diagnostic deniedDestinationDiagnostic
	if errors.As(err, &diagnostic) {
		return diagnostic.class
	}
	return ""
}

func classifyDeniedDestination(destination string) error {
	class := ""
	switch destination {
	case "github.com:443":
		class = "github_com"
	case "github.githubassets.com:443":
		class = "github_assets"
	case "avatars.githubusercontent.com:443":
		class = "github_avatars"
	case "collector.github.com:443":
		class = "github_collector"
	case "copilot-telemetry.githubusercontent.com:443":
		class = "copilot_telemetry"
	case "default.exp-tas.com:443":
		class = "copilot_experimentation"
	case "copilot-proxy.githubusercontent.com:443":
		class = "copilot_proxy"
	case "origin-tracker.githubusercontent.com:443":
		class = "copilot_origin_tracker"
	case "exp.individual.githubcopilot.com:443":
		class = "copilot_individual_experimentation"
	case "api.mcp.github.com:443":
		class = "github_mcp"
	case "copilot.github.com:443":
		class = "github_copilot"
	}
	if class == "" {
		host, port, err := net.SplitHostPort(destination)
		if err == nil && port == "443" {
			switch {
			case strings.HasSuffix(host, ".githubcopilot.com"):
				class = "other_githubcopilot_host"
			case strings.HasSuffix(host, ".githubusercontent.com"):
				class = "other_githubusercontent_host"
			case strings.HasSuffix(host, ".github.com"):
				class = "other_github_host"
			}
		}
	}
	if class == "" {
		return ErrDestinationDenied
	}
	return deniedDestinationDiagnostic{class: class}
}

// Config is broker-owned configuration. Direct explicitly selects a personal
// broker-mediated direct route. It cannot be combined with proxy settings and
// refuses to bypass an environment proxy. Direct destinations must be named
// hosts on port 443; each resolved address is checked at dial time.
//
// Otherwise ProxyAddresses are literal addresses for ProxyURL's host and avoid
// runtime DNS. ProxyRoots must be an explicitly supplied trust pool.
//
// AllowedDestinations contains exact canonical host:port values. Hostnames are
// sent only in CONNECT requests to the configured proxy. The proxy must itself
// enforce public-only destination policy; set ProxyEnforcesPublicDestinations
// only after that policy has been verified. This package cannot validate DNS
// performed by the proxy.
type Config struct {
	Direct                          bool
	ProxyURL                        string
	ProxyAddresses                  []netip.Addr
	ProxyRoots                      *x509.CertPool
	AllowedDestinations             []string
	ProxyEnforcesPublicDestinations bool
	// ProxyAuthorization supplies a broker-owned Basic authorization value
	// for the HTTPS proxy. It must honor ctx and never log or retain secrets.
	// Ownership of the returned buffer transfers to the broker; it is cleared
	// immediately after the CONNECT is sent or rejected.
	ProxyAuthorization func(context.Context) ([]byte, error)

	MaxConnections       int
	MaxBytesPerDirection int64
	Timeout              time.Duration
	DialTimeout          time.Duration
}

// Broker owns the immutable trusted route and its bounded connection capacity.
type Broker struct {
	direct         bool
	directDial     func(context.Context, string) (net.Conn, error)
	proxyURL       *url.URL
	proxyPort      string
	proxyAddresses []netip.Addr
	roots          *x509.CertPool
	proxyAuth      func(context.Context) ([]byte, error)
	destinations   map[string]struct{}
	maxBytes       int64
	timeout        time.Duration
	dialTimeout    time.Duration
	active         chan struct{}
}

// New validates an explicitly selected route and exact destination configuration.
func New(cfg Config) (*Broker, error) {
	var proxyURL *url.URL
	var proxyPort string
	if cfg.Direct {
		if cfg.ProxyURL != "" || len(cfg.ProxyAddresses) != 0 || cfg.ProxyRoots != nil ||
			cfg.ProxyEnforcesPublicDestinations || cfg.ProxyAuthorization != nil {
			return nil, ErrInvalidConfig
		}
		if netguard.ProxyConfigured() {
			return nil, netguard.ErrProxyConfigured
		}
	} else {
		var err error
		proxyURL, proxyPort, err = parseProxyURL(cfg.ProxyURL)
		if err != nil || cfg.ProxyRoots == nil || cfg.ProxyRoots.Equal(x509.NewCertPool()) ||
			!cfg.ProxyEnforcesPublicDestinations || len(cfg.ProxyAddresses) == 0 ||
			len(cfg.ProxyAddresses) > maxProxyAddresses {
			return nil, ErrInvalidConfig
		}
	}
	if len(cfg.AllowedDestinations) == 0 || len(cfg.AllowedDestinations) > 256 {
		return nil, ErrInvalidConfig
	}

	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = defaultConnections
	}
	if cfg.MaxConnections < 1 || cfg.MaxConnections > maxConnections {
		return nil, ErrInvalidConfig
	}
	if cfg.MaxBytesPerDirection == 0 {
		cfg.MaxBytesPerDirection = defaultBytesPerDirection
	}
	if cfg.MaxBytesPerDirection < 1 || cfg.MaxBytesPerDirection > maxBytesPerDirection {
		return nil, ErrInvalidConfig
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.Timeout <= 0 || cfg.Timeout > maxTimeout {
		return nil, ErrInvalidConfig
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.DialTimeout <= 0 || cfg.DialTimeout > maxDialTimeout {
		return nil, ErrInvalidConfig
	}

	addresses := make([]netip.Addr, 0, len(cfg.ProxyAddresses))
	seenAddresses := make(map[netip.Addr]struct{}, len(cfg.ProxyAddresses))
	for _, address := range cfg.ProxyAddresses {
		if !address.IsValid() || address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() {
			return nil, ErrInvalidConfig
		}
		address = address.Unmap()
		if _, exists := seenAddresses[address]; exists {
			return nil, ErrInvalidConfig
		}
		seenAddresses[address] = struct{}{}
		addresses = append(addresses, address)
	}

	destinations := make(map[string]struct{}, len(cfg.AllowedDestinations))
	for _, destination := range cfg.AllowedDestinations {
		canonical, err := canonicalDestination(destination)
		if err != nil {
			return nil, err
		}
		if cfg.Direct {
			host, port, _ := net.SplitHostPort(canonical)
			if port != "443" {
				return nil, ErrInvalidConfig
			}
			if _, err := netip.ParseAddr(host); err == nil {
				return nil, ErrInvalidConfig
			}
		}
		if _, exists := destinations[canonical]; exists {
			return nil, ErrInvalidConfig
		}
		destinations[canonical] = struct{}{}
	}

	b := &Broker{
		direct:         cfg.Direct,
		proxyURL:       proxyURL,
		proxyPort:      proxyPort,
		proxyAddresses: addresses,
		proxyAuth:      cfg.ProxyAuthorization,
		destinations:   destinations,
		maxBytes:       cfg.MaxBytesPerDirection,
		timeout:        cfg.Timeout,
		dialTimeout:    cfg.DialTimeout,
		active:         make(chan struct{}, cfg.MaxConnections),
	}
	if cfg.Direct {
		b.directDial = b.dialDirect
	} else {
		b.roots = cfg.ProxyRoots.Clone()
	}
	return b, nil
}

// Serve carries stream bytes to an exact broker-registered destination.
// The private stream is closed on return. TLS on the stream is not inspected.
func (b *Broker) Serve(ctx context.Context, stream net.Conn, destination string) error {
	return b.ServeWithReady(ctx, stream, destination, nil)
}

// ServeWithReady notifies broker code after the route is established and
// before stream bytes begin flowing. A private relay may
// use ready to acknowledge its own client-side CONNECT. The callback is trusted
// broker code and must honor ctx; it is not invoked for rejected tunnels.
func (b *Broker) ServeWithReady(ctx context.Context, stream net.Conn, destination string, ready func(context.Context) error) error {
	if stream == nil {
		return ErrDestinationDenied
	}
	defer stream.Close()
	if b == nil || ctx == nil || ctx.Err() != nil {
		return ErrDestinationDenied
	}
	canonical, err := canonicalDestination(destination)
	if err != nil {
		return err
	}
	if _, ok := b.destinations[canonical]; !ok {
		return ErrDestinationDenied
	}
	select {
	case b.active <- struct{}{}:
		defer func() { <-b.active }()
	default:
		return ErrCapacity
	}

	tunnelCtx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	deadline, ok := tunnelCtx.Deadline()
	if ok {
		if err := stream.SetDeadline(deadline); err != nil {
			return ErrTunnelFailed
		}
	}
	stopClose := context.AfterFunc(tunnelCtx, func() { _ = stream.Close() })
	defer stopClose()

	if b.direct {
		if netguard.ProxyConfigured() {
			return netguard.ErrProxyConfigured
		}
		conn, err := b.directDial(tunnelCtx, canonical)
		if err != nil {
			if ctxErr := contextError(tunnelCtx); ctxErr != nil {
				return ctxErr
			}
			return ErrDirectUnavailable
		}
		defer conn.Close()
		stopCloseDirect := context.AfterFunc(tunnelCtx, func() {
			_ = stream.Close()
			_ = conn.Close()
		})
		defer stopCloseDirect()
		if ok {
			_ = conn.SetDeadline(deadline)
		}
		if ready != nil {
			if err := ready(tunnelCtx); err != nil {
				if ctxErr := contextError(tunnelCtx); ctxErr != nil {
					return ctxErr
				}
				return ErrTunnelFailed
			}
		}
		return bridge(tunnelCtx, stream, conn, b.maxBytes)
	}

	proxyConn, err := b.dialProxy(tunnelCtx)
	if err != nil {
		if ctxErr := contextError(tunnelCtx); ctxErr != nil {
			return ctxErr
		}
		return ErrProxyUnavailable
	}
	defer proxyConn.Close()
	stopClose()
	stopCloseProxy := context.AfterFunc(tunnelCtx, func() {
		_ = stream.Close()
		_ = proxyConn.Close()
	})
	defer stopCloseProxy()
	if ok {
		_ = proxyConn.SetDeadline(deadline)
	}
	proxyTLS := tls.Client(proxyConn, &tls.Config{
		RootCAs:    b.roots.Clone(),
		ServerName: b.proxyURL.Hostname(),
		MinVersion: tls.VersionTLS12,
	})
	if err := proxyTLS.HandshakeContext(tunnelCtx); err != nil {
		if ctxErr := contextError(tunnelCtx); ctxErr != nil {
			return ctxErr
		}
		return ErrProxyTLS
	}

	var authorization []byte
	if b.proxyAuth != nil {
		authorization, err = b.proxyAuth(tunnelCtx)
		defer clear(authorization)
		if ctxErr := contextError(tunnelCtx); ctxErr != nil {
			return ctxErr
		}
		if err != nil || !validBasicAuthorization(authorization) {
			return ErrProxyRejected
		}
	}
	err = writeConnect(proxyTLS, canonical, authorization)
	clear(authorization)
	if err != nil {
		if ctxErr := contextError(tunnelCtx); ctxErr != nil {
			return ctxErr
		}
		return ErrProxyUnavailable
	}
	reader := bufio.NewReaderSize(proxyTLS, 4096)
	status, err := readConnectResponse(reader)
	if err != nil {
		if ctxErr := contextError(tunnelCtx); ctxErr != nil {
			return ctxErr
		}
		return ErrMalformedCONNECT
	}
	if status != 200 {
		return ErrProxyRejected
	}
	if ready != nil {
		if err := ready(tunnelCtx); err != nil {
			if ctxErr := contextError(tunnelCtx); ctxErr != nil {
				return ctxErr
			}
			return ErrTunnelFailed
		}
	}

	tunnel := &bufferedConn{Conn: proxyTLS, reader: reader}
	return bridge(tunnelCtx, stream, tunnel, b.maxBytes)
}

func (b *Broker) dialDirect(ctx context.Context, destination string) (net.Conn, error) {
	dialer := net.Dialer{
		Timeout: b.dialTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			peer, err := netip.ParseAddrPort(address)
			if err != nil || !netguard.PublicAddr(peer.Addr()) {
				return ErrPrivateAddress
			}
			return nil
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", destination)
	if err == nil {
		egress.Record(egress.ModelInference, destination, conn.RemoteAddr())
	}
	return conn, err
}

func contextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (b *Broker) dialProxy(ctx context.Context) (net.Conn, error) {
	dialer := net.Dialer{Timeout: b.dialTimeout}
	var lastErr error
	for _, address := range b.proxyAddresses {
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(address.String(), b.proxyPort))
		if err == nil {
			egress.Record(egress.ModelInferenceVia, conn.RemoteAddr().String(), conn.RemoteAddr())
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

func parseProxyURL(raw string) (*url.URL, string, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme != "https" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" ||
		u.Opaque != "" || u.Host == "" {
		return nil, "", ErrInvalidConfig
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return nil, "", ErrInvalidConfig
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 || strconv.Itoa(portNumber) != port {
		return nil, "", ErrInvalidConfig
	}
	return u, port, nil
}

func canonicalDestination(destination string) (string, error) {
	if strings.TrimSpace(destination) != destination || destination == "" {
		return "", ErrDestinationDenied
	}
	host, port, err := net.SplitHostPort(destination)
	if err != nil || host == "" {
		return "", ErrDestinationDenied
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 || strconv.Itoa(portNumber) != port {
		return "", ErrDestinationDenied
	}
	if address, err := netip.ParseAddr(host); err == nil {
		if !netguard.PublicAddr(address) {
			return "", ErrPrivateAddress
		}
		return net.JoinHostPort(address.String(), port), nil
	}
	if host != strings.ToLower(host) || strings.HasSuffix(host, ".") || len(host) > 253 {
		return "", ErrDestinationDenied
	}
	if host == "localhost" || !strings.Contains(host, ".") ||
		strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".lan") ||
		strings.HasSuffix(host, ".home.arpa") || strings.HasSuffix(host, ".test") ||
		strings.HasSuffix(host, ".example") || strings.HasSuffix(host, ".invalid") ||
		strings.HasSuffix(host, ".onion") {
		return "", ErrPrivateAddress
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrDestinationDenied
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
				return "", ErrDestinationDenied
			}
		}
	}
	lastLabel := host[strings.LastIndexByte(host, '.')+1:]
	if !strings.ContainsAny(lastLabel, "abcdefghijklmnopqrstuvwxyz") {
		return "", ErrPrivateAddress
	}
	return net.JoinHostPort(host, port), nil
}

func validBasicAuthorization(value []byte) bool {
	if len(value) < len("Basic ")+4 || len(value) > 4096 || string(value[:6]) != "Basic " {
		return false
	}
	for _, b := range value[6:] {
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') ||
			(b >= '0' && b <= '9') || b == '+' || b == '/' || b == '=') {
			return false
		}
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(value)-6))
	n, err := base64.StdEncoding.Strict().Decode(decoded, value[6:])
	defer clear(decoded)
	if err != nil || n == 0 {
		return false
	}
	colon := -1
	for i, b := range decoded[:n] {
		if b < 0x20 || b == 0x7f {
			return false
		}
		if b == ':' && colon < 0 {
			colon = i
		}
	}
	return colon > 0
}

func writeConnect(w io.Writer, destination string, authorization []byte) error {
	parts := [][]byte{[]byte("CONNECT " + destination + " HTTP/1.1\r\nHost: " + destination + "\r\n")}
	if len(authorization) != 0 {
		parts = append(parts, []byte("Proxy-Authorization: "), authorization, []byte("\r\n"))
	}
	parts = append(parts, []byte("\r\n"))
	for _, part := range parts {
		for len(part) > 0 {
			n, err := w.Write(part)
			if err != nil {
				return err
			}
			if n <= 0 || n > len(part) {
				return io.ErrShortWrite
			}
			part = part[n:]
		}
	}
	return nil
}

func readConnectResponse(r *bufio.Reader) (int, error) {
	total := 0
	statusLine, err := readHeaderLine(r, &total)
	if err != nil {
		return 0, err
	}
	parts := strings.SplitN(statusLine, " ", 3)
	if len(parts) < 2 || (parts[0] != "HTTP/1.0" && parts[0] != "HTTP/1.1") ||
		len(parts[1]) != 3 || parts[1][0] < '0' || parts[1][0] > '9' ||
		parts[1][1] < '0' || parts[1][1] > '9' || parts[1][2] < '0' || parts[1][2] > '9' {
		return 0, ErrMalformedCONNECT
	}
	status, _ := strconv.Atoi(parts[1])
	// A rejected CONNECT is never forwarded or retried. Do not interpret its
	// body or headers as an established tunnel.
	if status != 200 {
		return status, nil
	}
	contentLength := ""
	for {
		line, err := readHeaderLine(r, &total)
		if err != nil {
			return 0, err
		}
		if line == "" {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			return 0, ErrMalformedCONNECT
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return 0, ErrMalformedCONNECT
		}
		name := line[:colon]
		for i := 0; i < len(name); i++ {
			if !isTokenByte(name[i]) {
				return 0, ErrMalformedCONNECT
			}
		}
		value := strings.TrimSpace(line[colon+1:])
		for _, c := range value {
			if (c < 0x20 && c != '\t') || c == 0x7f {
				return 0, ErrMalformedCONNECT
			}
		}
		switch strings.ToLower(name) {
		case "transfer-encoding":
			return 0, ErrMalformedCONNECT
		case "content-length":
			if contentLength != "" || value != "0" {
				return 0, ErrMalformedCONNECT
			}
			contentLength = value
		}
	}
	return status, nil
}

func readHeaderLine(r *bufio.Reader, total *int) (string, error) {
	line, err := r.ReadSlice('\n')
	if err != nil {
		return "", ErrMalformedCONNECT
	}
	*total += len(line)
	if *total > maxConnectHeaderBytes || len(line) < 2 ||
		line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
		return "", ErrMalformedCONNECT
	}
	for _, c := range line[:len(line)-2] {
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return "", ErrMalformedCONNECT
		}
	}
	return string(line[:len(line)-2]), nil
}

func isTokenByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func bridge(ctx context.Context, left, right net.Conn, maxBytes int64) error {
	results := make(chan error, 2)
	go func() { results <- copyBounded(right, left, maxBytes) }()
	go func() { results <- copyBounded(left, right, maxBytes) }()

	first := <-results
	// CONNECT over TLS cannot safely propagate a TCP half-close while keeping
	// the opposite direction alive; terminate this one-shot tunnel instead.
	_ = left.Close()
	_ = right.Close()
	second := <-results
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(first, ErrByteLimit) || errors.Is(second, ErrByteLimit) {
		return ErrByteLimit
	}
	if first == nil {
		return nil
	}
	return ErrTunnelFailed
}

func copyBounded(dst, src net.Conn, limit int64) error {
	buf := make([]byte, 32<<10)
	var copied int64
	emptyReads := 0
	for {
		readSize := len(buf)
		remaining := limit - copied
		if remaining < int64(readSize) {
			readSize = int(remaining) + 1
		}
		n, readErr := src.Read(buf[:readSize])
		if n > 0 {
			emptyReads = 0
			toWrite := n
			overflow := int64(n) > remaining
			if overflow {
				toWrite = int(remaining)
			}
			written := 0
			for written < toWrite {
				m, err := dst.Write(buf[written:toWrite])
				if err != nil {
					return err
				}
				if m <= 0 || m > toWrite-written {
					return io.ErrShortWrite
				}
				written += m
			}
			copied += int64(written)
			if overflow {
				return ErrByteLimit
			}
		} else if readErr == nil {
			emptyReads++
			if emptyReads >= 100 {
				return io.ErrNoProgress
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}
