//go:build linux

package broker_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

const syntheticAccess = "synthetic-invalid-access-not-a-credential"

type blockedCredentialSend struct {
	net.Conn
	entered, closed      chan struct{}
	writeOnce, closeOnce sync.Once
}

func (c *blockedCredentialSend) Write([]byte) (int, error) {
	c.writeOnce.Do(func() { close(c.entered) })
	<-c.closed
	return 0, net.ErrClosed
}

func (c *blockedCredentialSend) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *blockedCredentialSend) SyscallConn() (syscall.RawConn, error) {
	return c.Conn.(syscall.Conn).SyscallConn()
}

type syntheticCredentialProvider struct{ subject string }

func (p syntheticCredentialProvider) Acquire(context.Context) (copilotauth.Tokens, error) {
	return copilotauth.Tokens{Access: copilotauth.Secret(syntheticAccess), Refresh: copilotauth.Secret("synthetic-invalid-refresh"),
		Subject: p.subject, Scopes: []string{}, Expires: time.Now().Add(8 * time.Hour), RefreshExpires: time.Now().Add(24 * time.Hour)}, nil
}
func (syntheticCredentialProvider) Refresh(context.Context, copilotauth.Secret) (copilotauth.Tokens, error) {
	return copilotauth.Tokens{}, errors.New("unexpected synthetic refresh")
}
func (syntheticCredentialProvider) Revoke(context.Context, copilotauth.Secret) error { return nil }

func credentialManager(t *testing.T, cfg *broker.Config) *copilotauth.Manager {
	t.Helper()
	dir := "test-vault-" + strings.ReplaceAll(t.Name(), "/", "-")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	v, err := vault.NewLocal(dir, profile.Identity{Installation: "live-installation",
		Profile: profile.ProfileID(cfg.LiveTransfer.ProfileID), Mode: profile.Live,
		Operator: profile.LocalOperator, Persistent: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Initialize(t.Context(), []byte("synthetic-test-passphrase-not-a-secret")); err != nil {
		t.Fatal(err)
	}
	if err := v.Unlock(t.Context(), []byte("synthetic-test-passphrase-not-a-secret")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Lock() })
	m, err := copilotauth.New(v, syntheticCredentialProvider{cfg.LiveTransfer.Processor.Principal},
		copilotauth.Binding{Profile: cfg.LiveTransfer.ProfileID, ClientID: cfg.LiveTransfer.Processor.Client,
			Subject: cfg.LiveTransfer.Processor.Principal})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	generation, _, err := m.Prepare(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	cfg.LiveTransfer.CredentialGeneration = generation
	cfg.LiveTransfer.Consent.AllowCredentialHandoff = true
	return m
}

func TestRequestBoundCredentialHandoffFinalUseAndDenials(t *testing.T) {
	for _, scenario := range []string{"final-use", "revoked", "failed-revocation", "channel-mismatch", "hook-replaced", "blocked-send"} {
		t.Run(scenario, func(t *testing.T) {
			cfg := adapterConfig()
			manager := credentialManager(t, &cfg)
			b := newLiveBroker(t, cfg)
			a, ok := b.CopilotAutoTransfer()
			if !ok {
				t.Fatal("missing adapter handoff")
			}

			if scenario == "failed-revocation" {
				cfg.Persist.(*memPolicy).fail = func(r audit.Record) error {
					if r.Kind == "processor.revoked" {
						return errUnavailable
					}
					return nil
				}
			}
			if scenario == "revoked" || scenario == "failed-revocation" || scenario == "hook-replaced" {
				h := hooks.Hook{ID: "credential-check", Approved: true, Required: true,
					Operations: []string{broker.ModelCredentialOp}}
				cfg.Hooks.Add(h, func(ctx context.Context, req hooks.Request) (string, string) {
					if _, err := manager.State(ctx); err != nil {
						t.Error("credential hook could not reenter manager outside its lock")
					}
					if req.Operation != broker.ModelCredentialOp || !strings.Contains(req.Payload, "Synthetic credential turn.") {
						t.Error("credential hook lost audited request binding")
					}
					if scenario == "revoked" || scenario == "failed-revocation" {
						if err := b.RevokeProcessor(cfg.LiveTransfer.Scope.ID); scenario == "failed-revocation" && !errors.Is(err, errUnavailable) ||
							scenario == "revoked" && err != nil {
							t.Error(err)
						}
					} else {
						cfg.Hooks.Add(h, func(context.Context, hooks.Request) (string, string) { return hooks.Deny, "" })
					}
					return hooks.Pass, ""
				})
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			requestBroker, requestPeer := credentialSocketPair(t)
			credentialBroker, credentialPeer := credentialSocketPair(t)
			var credentialChannel net.Conn = credentialBroker
			var revokedAfterSend chan error
			if scenario == "blocked-send" {
				channel := &blockedCredentialSend{Conn: credentialBroker, entered: make(chan struct{}), closed: make(chan struct{})}
				credentialChannel = channel
				revokedAfterSend = make(chan error, 1)
				go func() {
					select {
					case <-channel.entered:
						cancel()
						revokedAfterSend <- b.RevokeProcessor(cfg.LiveTransfer.Scope.ID)
					case <-ctx.Done():
						revokedAfterSend <- errors.New("credential send did not start")
					}
				}()
			}
			done := make(chan error, 1)
			go func() {
				done <- adapterprotocol.ServeOne(ctx, requestPeer, func(ctx context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
					if _, ok := b.CopilotAutoTransfer(); ok {
						t.Error("final-use release did not consume request authority")
					}
					if scenario == "channel-mismatch" {
						req.RequestID = "different-request-001"
					}
					client, err := adapterprotocol.NewCredentialClient(ctx, credentialPeer, req)
					if err != nil {
						return adapterprotocol.Response{}, err
					}
					defer client.Close()
					token, _, err := client.Get("github.com", "initial")
					if scenario == "final-use" {
						if err != nil || token != syntheticAccess {
							t.Error("final-use audited request did not receive its synthetic generation")
						}
					} else if err == nil || token != "" {
						t.Error("denied callback released a credential")
					}
					return correlated(req), nil
				})
			}()
			resp, err := a.ExchangeWithCredentials(ctx, "Synthetic credential turn.", requestBroker, credentialChannel, manager)
			if scenario == "final-use" {
				if err != nil || resp.Outcome != adapterprotocol.OutcomeCompleted {
					t.Fatalf("authorized credential turn failed: %v", err)
				}
			} else if !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
				t.Fatalf("denied credential turn did not fail closed: %v", err)
			}
			<-done
			if revokedAfterSend != nil {
				if err := <-revokedAfterSend; err != nil {
					t.Fatal(err)
				}
			}
			released := false
			for _, r := range liveAudit(t, cfg).List(100) {
				if strings.Contains(fmt.Sprintf("%+v", r), syntheticAccess) {
					t.Error("credential leaked into audit")
				}
				if r.Kind == "model.credential.outcome" && r.Outcome == "released" {
					released = true
					if r.AdapterRequestID == "" || r.CredentialGeneration != cfg.LiveTransfer.CredentialGeneration ||
						r.AdapterCredentialSequence != 1 || r.CredentialExpiresMS <= time.Now().Add(time.Hour).UnixMilli() {
						t.Error("credential outcome is not request and generation bound")
					}
				}
			}
			if released != (scenario == "final-use") {
				t.Error("credential release evidence contradicts authorization")
			}
		})
	}
}
