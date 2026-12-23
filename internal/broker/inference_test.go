package broker_test

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
)

func openInference(t *testing.T, cfg broker.Config, id profile.Identity) *broker.Broker {
	t.Helper()
	var err error
	cfg.Audit, err = audit.Open(cfg.Persist)
	if err != nil {
		t.Fatal(err)
	}
	b, err := broker.NewLiveInference(cfg, id)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func userRequestedConfig(cfg broker.Config) broker.Config {
	transfer := *cfg.LiveTransfer
	transfer.UserRequested, transfer.LiveTrial = true, false
	transfer.Scope.ID, transfer.Scope.TTL = "user-requested-inference", 0
	transfer.MaxReleases, transfer.MaxTotalReleases = 0, 0
	transfer.Consent.ID, transfer.Consent.ApprovedBy = "", ""
	transfer.Consent.ApprovedAt = time.Time{}
	cfg.LiveTransfer = &transfer
	return cfg
}

func TestUserRequestedInferenceHasNoTrialExpiryOrBudget(t *testing.T) {
	cfg, storage, id := trialEnvironment(t)
	cfg = userRequestedConfig(cfg)
	b := openInference(t, cfg, id)
	b.SetClock(func() time.Time { return time.Now().Add(48 * time.Hour) })
	for range 8 {
		if err := trialRelease(b); err != nil {
			t.Fatal("user request required trial approval or exhausted a mandatory budget:", err)
		}
	}
	b = openInference(t, cfg, id)
	if err := trialRelease(b); err != nil {
		t.Fatal("restart reintroduced trial restrictions:", err)
	}
	if used, reliable := b.ModelSubmissions(); !reliable || used != 9 {
		t.Fatalf("confirmed submissions: %d %v", used, reliable)
	}
	if records, err := storage.LoadPolicy("trial-budget"); err != nil || len(records) != 0 {
		t.Fatal("normal inference created a trial budget")
	}
}

func TestUserRequestedInferencePreservesHistoricTrialLedger(t *testing.T) {
	cfg, _, id := trialEnvironment(t)
	b := openTrial(t, cfg, id)
	for range 5 {
		if err := trialRelease(b); err != nil {
			t.Fatal(err)
		}

	}
	cfg = userRequestedConfig(cfg)
	b = openInference(t, cfg, id)
	for range 8 {
		if err := trialRelease(b); err != nil {
			t.Fatal("old trial budget blocked production inference:", err)
		}
	}
	b = openInference(t, cfg, id)
	if used, reliable := b.TrialSubmissions(); !reliable || used != 5 {
		t.Fatalf("historical trial ledger changed: %d %v", used, reliable)
	}
	if used, reliable := b.ModelSubmissions(); !reliable || used != 13 {
		t.Fatalf("confirmed submissions: %d %v", used, reliable)
	}
}

func TestUserRequestedInferenceBoundsEachRequestNotLifetimeData(t *testing.T) {
	cfg, _, id := trialEnvironment(t)
	cfg = userRequestedConfig(cfg)
	existing := liveItems()
	items := selectedSourceTestItems{descriptors: []source.Descriptor{existing.desc},
		items: make(map[string][]source.Item)}
	cfg.Items = items
	cfg.LiveTransfer.Scope.MaxItems = 1
	b := openInference(t, cfg, id)
	for i := range 8 {
		item := source.Item{ID: "current-" + strconv.Itoa(i), Kind: "issue", Title: "Current item",
			Provenance: source.Provenance{Method: "http", Collector: existing.desc.ConnectionID}}
		item.Normalise(existing.desc)
		items.items[existing.desc.ID] = []source.Item{item}
		if err := trialRelease(b); err != nil {
			t.Fatalf("bounded request %d exhausted a lifetime disclosure budget: %v", i, err)
		}
	}
}

func TestUserRequestedInferenceRequiresActualPersistentProfile(t *testing.T) {
	cfg, _, id := trialEnvironment(t)
	cfg = userRequestedConfig(cfg)
	if _, err := broker.New(cfg); !errors.Is(err, broker.ErrReadOnly) {
		t.Fatal("ordinary constructor accepted user-requested authority:", err)
	}
	if _, err := broker.NewLiveTrial(cfg, id); !errors.Is(err, broker.ErrReadOnly) {
		t.Fatal("trial constructor accepted production authority:", err)
	}
	id.Profile = "other-profile"
	if _, err := broker.NewLiveInference(cfg, id); !errors.Is(err, broker.ErrReadOnly) {
		t.Fatal("production constructor accepted the wrong profile:", err)
	}
}

func TestUserRequestedInferenceRetainsRevocationAndAuditDenials(t *testing.T) {
	for _, failure := range []string{"revocation", "before", "after", "policy"} {
		t.Run(failure, func(t *testing.T) {
			cfg, storage, id := trialEnvironment(t)
			cfg = userRequestedConfig(cfg)
			if failure == "policy" {
				cfg.Org.DenyOperations = []string{broker.ModelRequestOp}
			}
			b := openInference(t, cfg, id)
			if failure == "revocation" {
				if err := b.RevokeProcessor(cfg.LiveTransfer.Scope.ID); err != nil {
					t.Fatal(err)
				}
				b = openInference(t, cfg, id)
			}
			if failure == "before" || failure == "after" {
				storage.failure = failure
			}
			transfer, available := b.CopilotAutoTransfer()
			if !available {
				if failure == "before" || failure == "after" {
					t.Fatal("audit failure test had no configured authority")
				}
				return
			}
			sent := false
			err := transfer.Release(t.Context(), "Synthetic explicit user request.", func(broker.CopilotAutoRequest) { sent = true })
			if err == nil || sent {
				t.Fatalf("deny released data: %v sent=%v", err, sent)
			}
			if failure == "revocation" && !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatal(err)
			}
			if failure == "before" || failure == "after" {
				if _, reliable := b.ModelSubmissions(); reliable {
					t.Fatal("audit failure was reported as a reliable no-send counter")
				}
			}
		})
	}
}
