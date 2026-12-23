package copilotauth

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
)

func TestSyntheticHandoffUsesTrustedBrokerGeneration(t *testing.T) {
	req := adapterprotocol.Request{Version: adapterprotocol.Version, RequestID: "request-12345678",
		ProfileID: "profile-123", ProcessorID: "processor-123", CredentialGeneration: "gen-0001",
		DeadlineUnixMS: time.Now().Add(time.Minute).UnixMilli(), ModelPolicy: adapterprotocol.ModelFixed,
		ModelID: "synthetic", UnknownProcessorPolicy: adapterprotocol.DenyUnknownProcessor,
		PayloadJSON: `{}`, MaxOutputBytes: 16}
	if err := adapterprotocol.ValidateRequest(req, time.Now()); err != nil {
		t.Fatal(err)
	}
	broker, peer := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeSyntheticHandoff(t.Context(), broker, req, "generation-other", func(context.Context, adapterprotocol.CredentialAttempt) error {
			t.Error("authorization called for a stale generation")
			return nil
		})
	}()
	defer peer.Close()
	if err := <-done; err == nil {
		t.Fatal("mismatched generation accepted")
	}
}

func TestBoundHandoffRechecksAuthorityAndGeneration(t *testing.T) {
	manager, _, _, now := setup(t)
	*now = time.Now().UTC()
	if err := manager.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	generation, _, err := manager.Prepare(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	req := adapterprotocol.Request{Version: adapterprotocol.Version, RequestID: "request-12345678",
		ProfileID: manager.binding.Profile, ProcessorID: "processor-123", CredentialGeneration: generation,
		DeadlineUnixMS: time.Now().Add(time.Minute).UnixMilli(), ModelPolicy: adapterprotocol.ModelFixed,
		ModelID: "synthetic", UnknownProcessorPolicy: adapterprotocol.DenyUnknownProcessor,
		PayloadJSON: `{}`, MaxOutputBytes: 16}
	broker, peer := net.Pipe()
	done := make(chan error, 1)
	var attempts int
	go func() {
		done <- ServeBoundHandoff(t.Context(), broker, req, manager,
			func(context.Context, adapterprotocol.CredentialAttempt) (CredentialSendGuard, error) {
				if _, err := manager.State(t.Context()); err != nil {
					t.Error("preflight could not reenter manager")
					return nil, err
				}
				return func(_ context.Context, a adapterprotocol.CredentialAttempt, release func() error) error {
					attempts++
					if a.CredentialGeneration != generation || a.RequestID != req.RequestID ||
						a.ProfileID != req.ProfileID || a.ProcessorID != req.ProcessorID ||
						a.ExpiresUnixMS <= time.Now().Add(time.Hour).UnixMilli() {
						t.Error("authorization binding is incorrect")
					}
					if attempts == 2 {
						return ErrUnavailable
					}
					return release()
				}, nil
			})
	}()
	client, err := adapterprotocol.NewCredentialClient(t.Context(), peer, req)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if token, expiry, err := client.Get("github.com", "initial"); err != nil ||
		token != "access-one" || expiry.UnixMilli() != now.Add(8*time.Hour).UnixMilli() {
		t.Fatal("authorized generation was not delivered")
	}
	if token, _, err := client.Get("github.com", "refresh"); err == nil || token != "" {
		t.Fatal("revoked policy delivered a credential")
	}
	if <-done == nil || attempts != 2 {
		t.Fatal("per-delivery denial was not observed")
	}
}

func TestBoundHandoffCapsLongCredentialLifetime(t *testing.T) {
	manager, provider, _, now := setup(t)
	*now = time.Now().UTC()
	provider.modify = func(tokens *Tokens) { tokens.Expires = now.Add(30 * 24 * time.Hour) }
	if err := manager.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	generation, _, err := manager.Prepare(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	req := adapterprotocol.Request{Version: adapterprotocol.Version, RequestID: "request-12345678",
		ProfileID: manager.binding.Profile, ProcessorID: "processor-123", CredentialGeneration: generation,
		DeadlineUnixMS: time.Now().Add(time.Minute).UnixMilli(), ModelPolicy: adapterprotocol.ModelFixed,
		ModelID: "synthetic", UnknownProcessorPolicy: adapterprotocol.DenyUnknownProcessor,
		PayloadJSON: `{}`, MaxOutputBytes: 16}
	broker, peer := net.Pipe()
	done := make(chan error, 1)
	var authorizedExpiry int64
	go func() {
		done <- ServeBoundHandoff(t.Context(), broker, req, manager,
			func(context.Context, adapterprotocol.CredentialAttempt) (CredentialSendGuard, error) {
				return func(_ context.Context, attempt adapterprotocol.CredentialAttempt, release func() error) error {
					authorizedExpiry = attempt.ExpiresUnixMS
					return release()
				}, nil
			})
	}()
	client, err := adapterprotocol.NewCredentialClient(t.Context(), peer, req)
	if err != nil {
		t.Fatal(err)
	}
	token, expiry, err := client.Get("github.com", "initial")
	if err != nil || token != "access-one" || expiry.Before(now.Add(22*time.Hour)) ||
		expiry.After(now.Add(24*time.Hour)) || expiry.After(now.Add(30*24*time.Hour)) {
		t.Fatalf("long-lived credential handoff failed or extended expiry: expiry=%v err=%v", expiry, err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if authorizedExpiry != expiry.UnixMilli() {
		t.Fatal("authorized and delivered expiries differ")
	}
}

func TestBoundHandoffRejectsGenerationChangedDuringPreflight(t *testing.T) {
	manager, _, _, now := setup(t)
	*now = time.Now().UTC()
	if err := manager.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	generation, _, err := manager.Prepare(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	req := adapterprotocol.Request{Version: adapterprotocol.Version, RequestID: "request-12345678",
		ProfileID: manager.binding.Profile, ProcessorID: "processor-123", CredentialGeneration: generation,
		DeadlineUnixMS: time.Now().Add(time.Minute).UnixMilli(), ModelPolicy: adapterprotocol.ModelFixed,
		ModelID: "synthetic", UnknownProcessorPolicy: adapterprotocol.DenyUnknownProcessor,
		PayloadJSON: `{}`, MaxOutputBytes: 16}
	broker, peer := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeBoundHandoff(t.Context(), broker, req, manager,
			func(context.Context, adapterprotocol.CredentialAttempt) (CredentialSendGuard, error) {
				*now = now.Add(7 * time.Hour)
				next, _, err := manager.Prepare(t.Context())
				if err != nil || next == generation {
					t.Error("credential was not refreshed during preflight")
					return nil, ErrUnavailable
				}
				return func(context.Context, adapterprotocol.CredentialAttempt, func() error) error {
					t.Error("stale generation reached serialized send")
					return nil
				}, nil
			})
	}()
	client, err := adapterprotocol.NewCredentialClient(t.Context(), peer, req)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if token, _, err := client.Get("github.com", "initial"); err == nil || token != "" {
		t.Fatal("stale generation was delivered")
	}
	if err := <-done; err == nil {
		t.Fatal("stale generation was accepted")
	}
}
