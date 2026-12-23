//go:build linux

package broker_test

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
)

const syntheticDestination = "api.provider.com:443"

func syntheticManagedProxy(t *testing.T, handler http.HandlerFunc) *providerproxy.Broker {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, err := providerproxy.New(providerproxy.Config{
		ProxyURL: "https://127.0.0.1:" + port, ProxyAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		ProxyRoots: pool, AllowedDestinations: []string{syntheticDestination}, ProxyEnforcesPublicDestinations: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func syntheticControlClient(t *testing.T, conn net.Conn) *providerproxy.ControlClient {
	t.Helper()
	client, err := providerproxy.NewControlClient(conn.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func duplicateManagedSocket(t *testing.T, conn net.Conn) net.Conn {
	t.Helper()
	file, err := conn.(*net.UnixConn).File()
	if err != nil {
		t.Fatal(err)
	}
	copy, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = copy.Close() })
	return copy
}

func TestManagedEgressAuditedHandoffAndCleanup(t *testing.T) {
	cfg := adapterConfig()
	manager := credentialManager(t, &cfg)
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	observed := make(chan bool, 1)
	proxy := syntheticManagedProxy(t, func(w http.ResponseWriter, r *http.Request) {
		audited := false
		for _, record := range liveAudit(t, cfg).List(20) {
			if record.Kind == "model.transfer" && record.AdapterRequestID != "" && record.AdapterOutcomeUnconfirmed {
				audited = true
			}
		}
		observed <- audited && r.Method == http.MethodConnect && r.Host == syntheticDestination
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if rw.Flush() == nil {
			_, _ = io.Copy(conn, rw.Reader)
		}
	})
	request, requestPeer := credentialSocketPair(t)
	credentials, credentialPeer := credentialSocketPair(t)
	control, controlPeer := credentialSocketPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	serverDone := make(chan error, 1)
	go func() {
		controlClient := syntheticControlClient(t, controlPeer)
		defer controlClient.Close()
		err := adapterprotocol.ServeOne(ctx, requestPeer, func(ctx context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			client, err := adapterprotocol.NewCredentialClient(ctx, credentialPeer, req)
			if err != nil {
				return adapterprotocol.Response{}, err
			}
			secret, _, err := client.Get("github.com", "initial")
			if err != nil || secret != syntheticAccess {
				return adapterprotocol.Response{}, errors.New("synthetic credential handoff failed")
			}
			_ = client.Close()
			stream, err := controlClient.Dial(ctx, syntheticDestination)
			if err != nil {
				return adapterprotocol.Response{}, err
			}
			defer stream.Close()
			if _, err := stream.Write([]byte("synthetic-opaque")); err != nil {
				return adapterprotocol.Response{}, err
			}
			var echo [16]byte
			if _, err := io.ReadFull(stream, echo[:]); err != nil || string(echo[:]) != "synthetic-opaque" {
				return adapterprotocol.Response{}, errors.New("synthetic tunnel mismatch")
			}
			return correlated(req), nil
		})
		if err == nil {
			err = controlClient.WaitForPeerClose(ctx)
		}
		serverDone <- err
	}()
	resp, err := a.ExchangeWithManagedEgress(ctx, "Synthetic managed request.", request, credentials, control, manager, proxy)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeCompleted {
		t.Fatalf("managed exchange failed: %v", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	if !<-observed {
		t.Fatal("proxy accepted traffic before the audited handoff")
	}
	_ = controlPeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := controlPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("control channel remained open after completion")
	}
	for _, record := range liveAudit(t, cfg).List(100) {
		text := fmt.Sprintf("%+v", record)
		if strings.Contains(text, syntheticAccess) || strings.Contains(text, "synthetic-opaque") ||
			strings.Contains(text, "Synthetic managed request.") {
			t.Fatal("credential or payload leaked into audit")
		}
	}
}

func TestManagedEgressRejectsAliasedOrUnverifiedChannels(t *testing.T) {
	cfg := adapterConfig()
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	proxy := syntheticManagedProxy(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected proxy request") })
	for _, alias := range []string{"request-credential", "request-control", "credential-control", "unverified", "typed-nil", "nil-proxy"} {
		t.Run(alias, func(t *testing.T) {
			request, _ := credentialSocketPair(t)
			credentials, _ := credentialSocketPair(t)
			control, _ := credentialSocketPair(t)
			switch alias {
			case "request-credential":
				_ = credentials.Close()
				credentials = duplicateManagedSocket(t, request)
			case "request-control":
				_ = control.Close()
				control = duplicateManagedSocket(t, request)
			case "credential-control":
				_ = control.Close()
				control = duplicateManagedSocket(t, credentials)
			case "unverified":
				_ = credentials.Close()
				var peer net.Conn
				credentials, peer = net.Pipe()
				defer peer.Close()
			case "typed-nil":
				_ = credentials.Close()
				var nilConn *net.UnixConn
				credentials = nilConn
			}
			selectedProxy := proxy
			if alias == "nil-proxy" {
				selectedProxy = nil
			}
			_, err := a.ExchangeWithManagedEgress(t.Context(), "Synthetic.", request, credentials, control, &copilotauth.Manager{}, selectedProxy)
			if !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatalf("invalid channels accepted: %v", err)
			}
		})
	}
	if _, ok := b.CopilotAutoTransfer(); !ok {
		t.Fatal("invalid channels consumed transfer authority")
	}
}

func TestManagedEgressDeniedRequestNeverStartsProxy(t *testing.T) {
	cfg := adapterConfig()
	manager := credentialManager(t, &cfg)
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	connected := make(chan struct{}, 1)
	proxy := syntheticManagedProxy(t, func(http.ResponseWriter, *http.Request) { connected <- struct{}{} })
	request, _ := credentialSocketPair(t)
	credentials, _ := credentialSocketPair(t)
	control, controlPeer := credentialSocketPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	raw := make([]byte, 2+len(syntheticDestination))
	binary.BigEndian.PutUint16(raw, uint16(len(syntheticDestination)))
	copy(raw[2:], syntheticDestination)
	if _, err := controlPeer.Write(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ExchangeWithManagedEgress(ctx, "", request, credentials, control, manager, proxy); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("invalid request was not denied: %v", err)
	}
	_ = controlPeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := controlPeer.Read(make([]byte, 1)); err == nil {
		t.Fatal("denied handoff obtained a tunnel")
	}
	select {
	case <-connected:
		t.Fatal("proxy contacted for denied handoff")
	default:
	}
}

func TestManagedEgressDenialsAndControlErrorsFailClosed(t *testing.T) {
	for _, mode := range []string{"unlisted", "unlisted-github", "proxy-rejected", "control-closed", "control-closed-immediate"} {
		t.Run(mode, func(t *testing.T) {
			cfg := adapterConfig()
			manager := credentialManager(t, &cfg)
			b := newLiveBroker(t, cfg)
			a, _ := b.CopilotAutoTransfer()
			contacted := make(chan struct{}, 1)
			proxy := syntheticManagedProxy(t, func(w http.ResponseWriter, _ *http.Request) {
				contacted <- struct{}{}
				w.WriteHeader(http.StatusForbidden)
			})
			request, requestPeer := credentialSocketPair(t)
			credentials, credentialPeer := credentialSocketPair(t)
			control, controlPeer := credentialSocketPair(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			serverDone := make(chan error, 1)
			go func() {
				serverDone <- adapterprotocol.ServeOne(ctx, requestPeer, func(ctx context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
					_ = credentialPeer.Close()
					if mode == "control-closed" || mode == "control-closed-immediate" {
						_ = controlPeer.Close()
						if mode == "control-closed" {
							time.Sleep(100 * time.Millisecond)
						}
						return correlated(req), nil
					}
					destination := syntheticDestination
					if mode == "unlisted" {
						destination = "other.provider.com:443"
					} else if mode == "unlisted-github" {
						destination = "github.com:443"
					}
					stream, err := syntheticControlClient(t, controlPeer).Dial(ctx, destination)
					if stream != nil {
						_ = stream.Close()
						return adapterprotocol.Response{}, errors.New("unexpected tunnel")
					}
					if err == nil {
						return adapterprotocol.Response{}, errors.New("missing denial")
					}
					_ = controlPeer.SetReadDeadline(time.Now().Add(time.Second))
					_, _ = controlPeer.Read(make([]byte, 1))
					return correlated(req), nil
				})
			}()
			_, err := a.ExchangeWithManagedEgress(ctx, "Synthetic.", request, credentials, control, manager, proxy)
			if !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
				t.Fatalf("managed proxy failure returned %v", err)
			}
			<-serverDone
			expectedCode := map[string]string{
				"unlisted": "destination_denied", "unlisted-github": "destination_denied_github_com",
				"proxy-rejected": "proxy_rejected",
			}[mode]
			if expectedCode != "" {
				var got string
				for _, record := range liveAudit(t, cfg).List(100) {
					if record.Kind == "model.adapter.outcome" {
						got = record.EgressErrorCode
						break
					}
				}
				if got != expectedCode {
					t.Fatalf("egress diagnostic = %q, want %q", got, expectedCode)
				}
			}
			select {
			case <-contacted:
				if mode != "proxy-rejected" {
					t.Fatal("proxy contacted for a forbidden destination")
				}
			default:
				if mode == "proxy-rejected" {
					t.Fatal("configured proxy was not reached")
				}
			}
		})
	}
}

func TestManagedEgressRevocationAndDeadlineCloseTunnel(t *testing.T) {
	for _, mode := range []string{"revoke", "failed-revoke", "cancel", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			cfg := adapterConfig()
			manager := credentialManager(t, &cfg)
			if mode == "failed-revoke" {
				cfg.Persist.(*memPolicy).fail = func(r audit.Record) error {
					if r.Kind == "processor.revoked" {
						return errUnavailable
					}
					return nil
				}
			}
			b := newLiveBroker(t, cfg)
			a, _ := b.CopilotAutoTransfer()
			proxy := syntheticManagedProxy(t, func(w http.ResponseWriter, _ *http.Request) {
				conn, rw, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = io.WriteString(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
				if rw.Flush() == nil {
					_, _ = io.Copy(io.Discard, rw.Reader)
				}
			})
			request, requestPeer := credentialSocketPair(t)
			credentials, credentialPeer := credentialSocketPair(t)
			control, controlPeer := credentialSocketPair(t)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			ready, closed := make(chan struct{}), make(chan struct{})
			serverDone := make(chan error, 1)
			go func() {
				serverDone <- adapterprotocol.ServeOne(ctx, requestPeer, func(ctx context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
					_ = credentialPeer.Close()
					stream, err := syntheticControlClient(t, controlPeer).Dial(ctx, syntheticDestination)
					if err != nil {
						return adapterprotocol.Response{}, err
					}
					defer stream.Close()
					close(ready)
					_, _ = io.Copy(io.Discard, stream)
					close(closed)
					return correlated(req), nil
				})
			}()
			exchangeDone := make(chan error, 1)
			go func() {
				_, err := a.ExchangeWithManagedEgress(ctx, "Synthetic.", request, credentials, control, manager, proxy)
				exchangeDone <- err
			}()
			select {
			case <-ready:
			case <-ctx.Done():
				t.Fatal("tunnel was not established")
			}
			if mode == "cancel" {
				cancel()
			} else if mode != "deadline" {
				err := b.RevokeProcessor(cfg.LiveTransfer.Scope.ID)
				if mode == "revoke" && err != nil || mode == "failed-revoke" && !errors.Is(err, errUnavailable) {
					t.Fatalf("revocation: %v", err)
				}
			}
			if err := <-exchangeDone; !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
				t.Fatalf("interrupted exchange returned %v", err)
			}
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatal("tunnel survived exchange cancellation")
			}
			<-serverDone
		})
	}
}
