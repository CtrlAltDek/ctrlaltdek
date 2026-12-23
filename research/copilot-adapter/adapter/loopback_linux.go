//go:build linux

package adapter

import (
	"bufio"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
)

const (
	proxyHeaderLimit = 16 << 10
	proxyConnections = 16
	proxySetupTime   = 10 * time.Second
)

var errProxyRequest = errors.New("provider proxy request rejected")

// LoopbackProxy is an adapter-local CONNECT relay, not an isolation boundary.
// The launcher must put the entire adapter process tree in a private network
// namespace with no external routes or unrelated listeners before starting it.
type LoopbackProxy struct {
	listener net.Listener
	client   *providerproxy.ControlClient
	cancel   context.CancelFunc
	done     chan struct{}
	resolved atomic.Uint64
	accepted atomic.Uint64
	tunneled atomic.Uint64
}

// StartLoopbackProxy owns client until Close. report must not include request
// data in logs and must return promptly. The broker independently validates
// destinations and opens each bounded tunnel.
func StartLoopbackProxy(ctx context.Context, client *providerproxy.ControlClient, report func(error)) (*LoopbackProxy, error) {
	if ctx == nil || ctx.Err() != nil || client == nil || report == nil {
		return nil, errProxyRequest
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	proxyCtx, cancel := context.WithCancel(ctx)
	p := &LoopbackProxy{listener: listener, client: client, cancel: cancel, done: make(chan struct{})}
	go p.serve(proxyCtx, report)
	return p, nil
}

// URL returns the only local endpoint to hand to the confined SDK runtime.
func (p *LoopbackProxy) URL() string { return "http://" + p.listener.Addr().String() }

// NetworkFailureClass reports only aggregate route progress, not request data.
func (p *LoopbackProxy) NetworkFailureClass() string {
	switch {
	case p.resolved.Load() == 0:
		return "session_network_no_resolve"
	case p.accepted.Load() == 0:
		return "session_network_no_connect"
	case p.tunneled.Load() == 0:
		return "session_network_no_tunnel"
	default:
		return "session_network_tunnel"
	}
}

// Close cancels pending requests and waits for every local connection to stop.
func (p *LoopbackProxy) Close() error {
	p.cancel()
	listenerErr := p.listener.Close()
	clientErr := p.client.Close()
	<-p.done
	if errors.Is(listenerErr, net.ErrClosed) {
		listenerErr = nil
	}
	if errors.Is(clientErr, net.ErrClosed) {
		clientErr = nil
	}
	return errors.Join(listenerErr, clientErr)
}

func (p *LoopbackProxy) serve(ctx context.Context, report func(error)) {
	defer close(p.done)
	stop := context.AfterFunc(ctx, func() {
		_ = p.listener.Close()
		_ = p.client.Close()
	})
	defer stop()
	var active sync.WaitGroup
	defer active.Wait()
	slots := make(chan struct{}, proxyConnections)
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			if ctx.Err() == nil {
				report(errProxyRequest)
			}
			return
		}
		p.accepted.Add(1)
		select {
		case slots <- struct{}{}:
		default:
			_ = conn.Close()
			report(errProxyRequest)
			continue
		}
		active.Add(1)
		go func() {
			defer active.Done()
			defer func() { <-slots }()
			if err := p.serveOne(ctx, conn); err != nil && ctx.Err() == nil {
				report(err)
			}
		}()
	}
}

func (p *LoopbackProxy) serveOne(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(proxySetupTime)); err != nil {
		return errProxyRequest
	}
	limited := &io.LimitedReader{R: conn, N: proxyHeaderLimit}
	reader := bufio.NewReader(limited)
	req, err := http.ReadRequest(reader)
	if err != nil || req.Method != http.MethodConnect || req.URL == nil ||
		req.URL.Host == "" || req.Host != req.URL.Host || req.URL.Path != "" ||
		req.URL.RawQuery != "" || req.ContentLength > 0 || len(req.TransferEncoding) != 0 ||
		req.Header.Get("Proxy-Authorization") != "" {
		return errProxyRequest
	}
	limited.N = math.MaxInt64
	dialCtx, cancel := context.WithTimeout(ctx, proxySetupTime)
	tunnel, err := p.client.Dial(dialCtx, req.URL.Host)
	cancel()
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return errProxyRequest
	}
	defer tunnel.Close()
	p.tunneled.Add(1)
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return errProxyRequest
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return errProxyRequest
	}
	results := make(chan error, 2)
	go func() { _, err := io.Copy(tunnel, reader); results <- err }()
	go func() { _, err := io.Copy(conn, tunnel); results <- err }()
	first := <-results
	_ = conn.Close()
	_ = tunnel.Close()
	<-results
	if first != nil && ctx.Err() == nil {
		return errProxyRequest
	}
	return nil
}
