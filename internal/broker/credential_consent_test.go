package broker_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

func TestCredentialConsentChangeInvalidatesDurablyAndCannotRollback(t *testing.T) {
	for _, initial := range []bool{false, true} {
		for _, freshDecision := range []bool{false, true} {
			t.Run(fmt.Sprintf("initial-%t/fresh-%t", initial, freshDecision), func(t *testing.T) {
				s, err := store.Open(t.Context(), store.Config{Mode: store.Memory, Vault: vault.NewFixture(),
					Profile: profile.Identity{Installation: "live-installation", Profile: "live-profile",
						Mode: profile.Live, Operator: profile.LocalOperator}})
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				cfg := adapterConfig()
				cfg.Persist = s
				cfg.LiveTransfer.Consent.AllowCredentialHandoff = initial
				original := *cfg.LiveTransfer
				newLiveBroker(t, cfg)
				states, err := s.LoadPolicy("processor-grant")
				if err != nil || len(states) != 1 {
					t.Fatalf("missing original consent: %v", err)
				}
				var saved struct{ Terms map[string]json.RawMessage }
				if err := json.Unmarshal(states[0], &saved); err != nil {
					t.Fatal(err)
				}
				if _, exists := saved.Terms["AllowCredentialHandoff"]; exists != initial {
					t.Fatal("credential consent is not persisted with backwards-compatible omission")
				}
				cfg.LiveTransfer.Consent.AllowCredentialHandoff = !initial
				if freshDecision {
					cfg.LiveTransfer.Consent.ID = "new-credential-consent"
					cfg.LiveTransfer.Scope.ID = "new-credential-scope"
				}
				_, granted := newLiveBroker(t, cfg).CopilotAutoTransfer()
				if granted != freshDecision {
					t.Fatal("changed credential consent reused authority or rejected fresh bound decision")
				}
				cfg.LiveTransfer = &original
				if _, ok := newLiveBroker(t, cfg).CopilotAutoTransfer(); ok {
					t.Fatal("credential consent rollback revived invalidated authority")
				}
				if _, ok := newLiveBroker(t, cfg).CopilotAutoTransfer(); ok {
					t.Fatal("reinitialization against SQLite revived invalidated consent")
				}
				invalidated := false
				for _, r := range liveAudit(t, cfg).List(100) {
					if r.Kind == "processor.invalidated" && r.GrantID == original.Scope.ID {
						invalidated = true
					}
				}
				if !invalidated {
					t.Fatal("changed credential consent has no durable invalidation evidence")
				}
			})
		}
	}
}
