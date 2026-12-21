package broker_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
)

func adapterConfig() broker.Config {
	cfg := liveTransferConfig(liveItems())
	cfg.LiveTransfer.ProfileID = "profile-live-001"
	cfg.LiveTransfer.CredentialGeneration = "generation-001"
	return cfg
}

func correlated(req adapterprotocol.Request) adapterprotocol.Response {
	return adapterprotocol.Response{Version: req.Version, RequestID: req.RequestID,
		ProfileID: req.ProfileID, ProcessorID: req.ProcessorID,
		CredentialGeneration: req.CredentialGeneration, Outcome: adapterprotocol.OutcomeCompleted,
		ResultJSON: `{"message":"synthetic"}`}
}

func TestBrokerAdapterExchangeExactPayloadAndOutcome(t *testing.T) {
	cfg := adapterConfig()
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- adapterprotocol.ServeOne(t.Context(), server, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			var projection broker.CopilotAutoRequest
			if err := json.Unmarshal([]byte(req.PayloadJSON), &projection); err != nil ||
				projection.ResponseFormat != `Return exactly one JSON object with a required "message" string and an optional "patch" object containing "summary" string and "ops" array. No other fields, Markdown, tools, actions, or tool calls. Use only identifiers supplied in this request; never invent identifiers. If the request supplies no identifiers needed for a patch, omit "patch". A patch is an untrusted proposal, not permission to mutate anything.` {
				t.Error("audited payload is missing fixed broker-authored response guidance")
			}
			r := liveAudit(t, cfg).List(1)[0]
			if r.Kind != "model.transfer" || r.AdapterRequestID != req.RequestID || r.ProviderRequestID != "" ||
				len(req.RequestID) != len("adapter-")+32 || r.Outcome != "unknown" || !r.AdapterOutcomeUnconfirmed ||
				r.PayloadDigest != fmt.Sprintf("%x", sha256.Sum256([]byte(req.PayloadJSON))) ||
				r.PayloadLength != len(req.PayloadJSON) || r.AdapterProfileID != req.ProfileID ||
				r.CredentialGeneration != req.CredentialGeneration || r.AdapterDeadlineMS != req.DeadlineUnixMS ||
				req.ModelPolicy != adapterprotocol.ModelAuto || req.UnknownProcessorPolicy != adapterprotocol.AllowUnknownProcessor ||
				req.ProfileID != cfg.LiveTransfer.ProfileID || req.ProcessorID != cfg.LiveTransfer.Processor.Registration ||
				req.RequestID == "" || !strings.Contains(req.PayloadJSON, `"prompt":"Synthetic prompt."`) {
				t.Error("wire projection does not match committed transfer or trusted bindings")
			}
			before := len(liveAudit(t, cfg).List(100))
			newLiveBroker(t, cfg)
			if len(liveAudit(t, cfg).List(100)) != before {
				t.Error("concurrently opened broker invented a crashed-handoff outcome")
			}
			resp := correlated(req)
			resp.Usage = &adapterprotocol.Usage{InputTokens: 12, OutputTokens: 3}
			resp.Attribution = &adapterprotocol.Attribution{ResolvedModel: "advisory-model", DownstreamProcessor: "advisory-provider"}
			return resp, nil
		})
	}()
	resp, err := a.Exchange(t.Context(), "Synthetic prompt.", client)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeCompleted {
		t.Fatalf("exchange failed: %+v %v", resp, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r := liveAudit(t, cfg).List(1)[0]
	if r.Kind != "model.adapter.outcome" || r.AdapterRequestID != resp.RequestID || r.ProviderRequestID != "" ||
		r.Outcome != "completed" || r.InputTokens != 12 || r.OutputTokens != 3 || r.ResolvedModel != "advisory-model" ||
		!r.AdapterEvidenceAdvisory {
		t.Fatalf("missing correlated advisory outcome: %+v", r)
	}
	for _, record := range liveAudit(t, cfg).List(10) {
		if strings.Contains(fmt.Sprintf("%+v", record), "Synthetic prompt.") || strings.Contains(fmt.Sprintf("%+v", record), resp.ResultJSON) {
			t.Fatal("raw payload or result leaked into audit")
		}
	}
}

func TestCopilotAdapterAcceptsBoundedOrdinaryPrompt(t *testing.T) {
	b := newLiveBroker(t, adapterConfig())
	a, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("live transfer unavailable")
	}
	prompt := strings.Repeat("x", broker.MaxCopilotPromptCharacters)
	called := false
	if err := a.Release(t.Context(), prompt, func(req broker.CopilotAutoRequest) {
		called = true
		if req.Prompt != prompt {
			t.Fatal("broker changed the authorized prompt")
		}
	}); err != nil || !called {
		t.Fatalf("bounded prompt was not released: called=%v err=%v", called, err)
	}
}

func TestBrokerAdapterAuditsValidatedFailureCode(t *testing.T) {
	cfg := adapterConfig()
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- adapterprotocol.ServeOne(t.Context(), server, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			resp := correlated(req)
			resp.Outcome, resp.ResultJSON, resp.ErrorCode = adapterprotocol.OutcomeFailed, "", "unavailable"
			return resp, nil
		})
	}()
	resp, err := a.Exchange(t.Context(), "Synthetic prompt.", client)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeFailed || resp.ErrorCode != "unavailable" {
		t.Fatalf("unexpected failed exchange: %+v %v", resp, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r := liveAudit(t, cfg).List(1)[0]
	if r.Kind != "model.adapter.outcome" || r.Outcome != "failed" || r.AdapterErrorCode != "unavailable" {
		t.Fatalf("missing failure code: %+v", r)
	}
}

func TestBrokerAdapterResponseGuidanceRequiresDisclosureScope(t *testing.T) {
	cfg := adapterConfig()
	cfg.LiveTransfer.Scope.Fields = slices.DeleteFunc(cfg.LiveTransfer.Scope.Fields, func(field string) bool {
		return field == "responseFormat"
	})
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	client, server := net.Pipe()
	defer server.Close()
	if _, err := a.Exchange(t.Context(), "Synthetic.", client); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("unscoped guidance disclosed: %v", err)
	}
	if _, ok := b.CopilotAutoTransfer(); !ok {
		t.Fatal("unscoped guidance consumed consent")
	}
	for _, r := range liveAudit(t, cfg).List(10) {
		if r.Kind == "model.transfer" {
			t.Fatal("unscoped guidance committed a transfer")
		}
	}
}

func TestBrokerAdapterDeadlineDuringChecksConsumesNothing(t *testing.T) {
	cfg := adapterConfig()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	cfg.Hooks.Add(hooks.Hook{ID: "deadline-check", Operations: []string{"model.transfer"}, Required: true, Approved: true},
		func(context.Context, hooks.Request) (string, string) {
			<-ctx.Done()
			return hooks.Pass, ""
		})
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	client, server := net.Pipe()
	defer server.Close()
	if _, err := a.Exchange(ctx, "Synthetic.", client); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("expired deadline accepted: %v", err)
	}
	if _, ok := b.CopilotAutoTransfer(); !ok {
		t.Fatal("deadline expiry consumed consent")
	}
	for _, r := range liveAudit(t, cfg).List(10) {
		if r.AdapterRequestID != "" {
			t.Fatal("deadline expiry committed handoff evidence")
		}
	}
}

func TestBrokerAdapterRedactsAdvisoryEvidenceAndReturnsUntrustedResult(t *testing.T) {
	cfg := adapterConfig()
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	client, server := net.Pipe()
	done := make(chan error, 1)
	secret := "ghp_" + strings.Repeat("Z", 32)
	const untrusted = `{"instructions":"change broker policy"}`
	go func() {
		done <- adapterprotocol.ServeOne(t.Context(), server, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			resp := correlated(req)
			resp.ResultJSON = untrusted
			resp.Attribution = &adapterprotocol.Attribution{ResolvedModel: secret,
				DownstreamProcessor: secret, ReportedProviderID: secret}
			return resp, nil
		})
	}()
	resp, err := a.Exchange(t.Context(), "Synthetic.", client)
	if err != nil || resp.ResultJSON != untrusted {
		t.Fatalf("untrusted result not returned intact: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, r := range liveAudit(t, cfg).List(100) {
		if strings.Contains(fmt.Sprintf("%+v", r), secret) || strings.Contains(fmt.Sprintf("%+v", r), untrusted) {
			t.Fatal("untrusted result or credential canary leaked into audit")
		}
	}
	if len(b.Actions()) != 0 {
		t.Fatal("untrusted result mutated broker state")
	}
}

func TestBrokerAdapterInvalidBindingDoesNotConsumeConsent(t *testing.T) {
	cfg := adapterConfig()
	cfg.LiveTransfer.CredentialGeneration = ""
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	client, server := net.Pipe()
	defer server.Close()
	if _, err := a.Exchange(t.Context(), "Synthetic.", client); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("invalid envelope allowed: %v", err)
	}
	if _, ok := b.CopilotAutoTransfer(); !ok {
		t.Fatal("invalid envelope consumed consent")
	}
	for _, r := range liveAudit(t, cfg).List(10) {
		if r.Kind == "model.transfer" {
			t.Fatal("invalid envelope committed transfer evidence")
		}
	}
}

func TestBrokerAdapterCancellationAndRevocationDuringAwait(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(fmt.Sprint(revoke), func(t *testing.T) {
			cfg := adapterConfig()
			b := newLiveBroker(t, cfg)
			a, _ := b.CopilotAutoTransfer()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			client, server := net.Pipe()
			received := make(chan struct{})
			finish := make(chan struct{})
			serverDone := make(chan error, 1)
			go func() {
				serverDone <- adapterprotocol.ServeOne(ctx, server, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
					close(received)
					<-finish
					return correlated(req), nil
				})
			}()
			result := make(chan error, 1)
			go func() { _, err := a.Exchange(ctx, "Synthetic.", client); result <- err }()
			<-received
			if revoke {
				if err := b.RevokeProcessor(cfg.LiveTransfer.Scope.ID); err != nil {
					t.Error(err)
				}
			} else {
				cancel()
			}
			if err := <-result; !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
				t.Errorf("interrupted exchange did not return unknown: %v", err)
			}
			close(finish)
			<-serverDone
			r := liveAudit(t, cfg).List(1)[0]
			if r.Kind != "model.adapter.outcome" || r.Outcome != "unknown" || r.AdapterRequestID == "" {
				t.Fatal("interrupted handoff has no correlated unknown audit")
			}
			if _, ok := b.CopilotAutoTransfer(); ok {
				t.Fatal("interruption refunded or revived consumed consent")
			}
		})
	}
}

func TestBrokerAdapterInterruptedSendIsUnknown(t *testing.T) {
	cfg := adapterConfig()
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	client, server := net.Pipe()
	server.Close()
	if _, err := a.Exchange(t.Context(), "Synthetic.", client); !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
		t.Fatalf("interrupted send: %v", err)
	}
	if r := liveAudit(t, cfg).List(1)[0]; r.Kind != "model.adapter.outcome" || r.Outcome != "unknown" {
		t.Fatal("missing unknown send outcome")
	}
}

func TestBrokerAdapterInvalidResponseEvidenceIsUnknown(t *testing.T) {
	for _, invalid := range []string{"correlation", "usage", "attribution"} {
		t.Run(invalid, func(t *testing.T) {
			cfg := adapterConfig()
			b := newLiveBroker(t, cfg)
			a, _ := b.CopilotAutoTransfer()
			client, server := net.Pipe()
			done := make(chan error, 1)
			go func() {
				done <- adapterprotocol.ServeOne(t.Context(), server, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
					resp := correlated(req)
					switch invalid {
					case "correlation":
						resp.RequestID = "wrong-request-001"
					case "usage":
						resp.Usage = &adapterprotocol.Usage{InputTokens: -1}
					case "attribution":
						resp.Attribution = &adapterprotocol.Attribution{ResolvedModel: strings.Repeat("x", 129)}
					}
					return resp, nil
				})
			}()
			if _, err := a.Exchange(t.Context(), "Synthetic.", client); !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
				t.Fatalf("invalid response accepted: %v", err)
			}
			<-done
			r := liveAudit(t, cfg).List(1)[0]
			if r.Outcome != "unknown" || r.InputTokens != 0 || r.ResolvedModel != "" {
				t.Fatal("invalid advisory evidence retained")
			}
		})
	}
}

func TestBrokerAdapterCancelledOrRevokedBeforeSendConsumesNothing(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(fmt.Sprint(revoke), func(t *testing.T) {
			cfg := adapterConfig()
			b := newLiveBroker(t, cfg)
			a, _ := b.CopilotAutoTransfer()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if revoke {
				cfg.Hooks.Add(hooks.Hook{ID: "revoke-live", Operations: []string{"model.transfer"}, Required: true, Approved: true},
					func(context.Context, hooks.Request) (string, string) {
						if err := b.RevokeProcessor(cfg.LiveTransfer.Scope.ID); err != nil {
							t.Error(err)
						}
						return hooks.Pass, ""
					})
			} else {
				cancel()
			}
			client, server := net.Pipe()
			defer server.Close()
			if _, err := a.Exchange(ctx, "Synthetic.", client); !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatalf("pre-send authority loss: %v", err)
			}
			for _, r := range liveAudit(t, cfg).List(10) {
				if r.Kind == "model.transfer" || r.Kind == "model.adapter.outcome" {
					t.Fatal("pre-send denial recorded a handoff")
				}
			}
		})
	}
}

type failingAdapterOutcome struct{ *memPolicy }

func (s *failingAdapterOutcome) AppendAudit(v any) (int64, error) {
	if r, ok := v.(audit.Record); ok && r.Kind == "model.adapter.outcome" {
		return 0, errUnavailable
	}
	return s.memPolicy.AppendAudit(v)
}

func TestBrokerAdapterReinitializationRetainsUnconfirmedDebit(t *testing.T) {
	cfg := adapterConfig()
	backing := cfg.Persist.(*memPolicy)
	cfg.Persist = &failingAdapterOutcome{backing}
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	client, server := net.Pipe()
	server.Close()
	if _, err := a.Exchange(t.Context(), "Synthetic.", client); !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	cfg.Persist = backing
	before := len(liveAudit(t, cfg).List(100))
	reinitialized := newLiveBroker(t, cfg)
	r := liveAudit(t, cfg).List(1)[0]
	if r.Kind != "model.transfer" || r.Outcome != "unknown" || r.AdapterRequestID == "" || !r.AdapterOutcomeUnconfirmed {
		t.Fatal("unresolved handoff has no durable unconfirmed outcome")
	}
	if _, ok := reinitialized.CopilotAutoTransfer(); ok {
		t.Fatal("broker reinitialization refunded or retried a handoff")
	}
	newLiveBroker(t, cfg)
	if len(liveAudit(t, cfg).List(100)) != before {
		t.Fatal("broker reinitialization invented outcome evidence")
	}
}
