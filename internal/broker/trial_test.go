package broker_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

// The SQLite store is process-memory only; the wrapper simulates the profile
// identity a disk store verifies when opened.
type trialTestStore struct {
	*store.Store
	identity profile.Identity
	mu       sync.Mutex
	failure  string
	hide     bool
}

func (s *trialTestStore) Profile() profile.Identity { return s.identity }

func (s *trialTestStore) LoadPolicy(kind string) ([]json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if kind == "trial-budget" && s.hide {
		return nil, nil
	}
	return s.Store.LoadPolicy(kind)
}

func (s *trialTestStore) CommitPolicy(r audit.Record, changes []audit.Change) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Kind == "processor.invalidated" && s.failure == "invalidate" {
		s.failure = ""
		return errors.New("synthetic invalidation failure")
	}
	if r.Kind == "model.transfer" && s.failure == "before" {
		s.failure = ""
		return errors.New("synthetic transaction failure")
	}
	err := s.Store.CommitPolicy(r, changes)
	if err == nil && r.Kind == "model.transfer" && s.failure == "after" {
		s.failure = ""
		return audit.ErrUncertain
	}
	return err
}

func trialEnvironment(t *testing.T) (broker.Config, *trialTestStore, profile.Identity) {
	t.Helper()
	cfg := adapterConfig()
	id := profile.Identity{Installation: profile.InstallationID(cfg.LiveTransfer.Installation),
		Profile: "trial-profile", Mode: profile.Live, Operator: profile.LocalOperator, Persistent: true}
	memoryID := id
	memoryID.Persistent = false
	s, err := store.Open(t.Context(), store.Config{Mode: store.Memory, Vault: vault.NewFixture(), Profile: memoryID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	storage := &trialTestStore{Store: s, identity: id}
	cfg.Persist = storage
	cfg.Audit, err = audit.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	cfg.LiveTransfer.ProfileID = string(id.Profile)
	cfg.LiveTransfer.MaxReleases = 5
	cfg.LiveTransfer.MaxTotalReleases = 5
	cfg.LiveTransfer.LiveTrial = true
	return cfg, storage, id
}

func openTrial(t *testing.T, cfg broker.Config, id profile.Identity) *broker.Broker {
	t.Helper()
	log, err := audit.Open(cfg.Persist)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit = log
	b, err := broker.NewLiveTrial(cfg, id)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func trialRelease(b *broker.Broker) error {
	a, ok := b.CopilotAutoTransfer()
	if !ok {
		return broker.ErrTransferDenied
	}
	return a.Release(context.Background(), "Synthetic trial request.", func(broker.CopilotAutoRequest) {})
}

func TestTrialEntrypointBinding(t *testing.T) {
	cfg, storage, id := trialEnvironment(t)
	if _, err := broker.New(cfg); !errors.Is(err, broker.ErrReadOnly) {
		t.Fatalf("ordinary entrypoint accepted trial config: %v", err)
	}
	for _, mutate := range []func(*broker.Config, *profile.Identity){
		func(_ *broker.Config, p *profile.Identity) { p.Profile = "other-profile" },
		func(_ *broker.Config, p *profile.Identity) { p.Installation = "other-installation" },
		func(_ *broker.Config, p *profile.Identity) { p.Persistent = false },
		func(c *broker.Config, _ *profile.Identity) { c.LiveTransfer.LiveTrial = false },
	} {
		local := cfg
		transfer := *cfg.LiveTransfer
		local.LiveTransfer = &transfer
		selected := id
		mutate(&local, &selected)
		if _, err := broker.NewLiveTrial(local, selected); !errors.Is(err, broker.ErrReadOnly) {
			t.Fatalf("incorrect trial binding accepted: %v", err)
		}
	}
	if records, err := storage.LoadPolicy("trial-budget"); err != nil || len(records) != 0 {
		t.Fatal("invalid binding changed trial state")
	}
	openTrial(t, cfg, id)
	ordinary := cfg
	transfer := *cfg.LiveTransfer
	transfer.LiveTrial = false
	ordinary.LiveTransfer = &transfer
	ordinary.Audit, _ = audit.Open(storage)
	if _, err := broker.New(ordinary); !errors.Is(err, broker.ErrReadOnly) {
		t.Fatalf("ordinary config bypassed selected profile trial: %v", err)
	}
}

func TestTrialBindingStopsPreviouslyOpenedOrdinaryBroker(t *testing.T) {
	cfg, storage, id := trialEnvironment(t)
	normal := cfg
	ordinaryTransfer := *cfg.LiveTransfer
	ordinaryTransfer.LiveTrial = false
	normal.LiveTransfer = &ordinaryTransfer
	old := newLiveBroker(t, normal)

	replacement := *cfg.LiveTransfer
	replacement.Scope.ID = "trial-new-grant"
	replacement.Consent.ID = "trial-new-consent"
	cfg.LiveTransfer = &replacement
	storage.mu.Lock()
	storage.failure = "invalidate"
	storage.mu.Unlock()
	cfg.Audit, _ = audit.Open(storage)
	if _, err := broker.NewLiveTrial(cfg, id); err == nil {
		t.Fatal("expected invalidation failure after binding")
	}
	if err := trialRelease(old); err == nil {
		t.Fatal("previously opened ordinary broker bypassed trial binding")
	}
	log, err := audit.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range log.List(100) {
		if r.Kind == "model.transfer" {
			t.Fatal("ordinary broker dispatched after trial binding")
		}
	}
}

func TestTrialMissingBudgetFailsClosed(t *testing.T) {
	cfg, storage, id := trialEnvironment(t)
	if err := trialRelease(openTrial(t, cfg, id)); err != nil {
		t.Fatal(err)
	}
	storage.mu.Lock()
	storage.hide = true
	storage.mu.Unlock()
	cfg.Audit, _ = audit.Open(storage)
	if _, err := broker.NewLiveTrial(cfg, id); err == nil {
		t.Fatal("missing durable budget accepted despite audit evidence")
	}
}

func TestTrialBudgetSurvivesGrantReplacementAndBrokerRestart(t *testing.T) {
	cfg, storage, id := trialEnvironment(t)
	b := openTrial(t, cfg, id)
	for i := 0; i < 2; i++ {
		if err := trialRelease(b); err != nil {
			t.Fatal(err)
		}
	}
	replacement := *cfg.LiveTransfer
	replacement.Scope.ID = "replacement-consent"
	replacement.Consent.ID = "replacement-approval"
	cfg.LiveTransfer = &replacement
	for i := 0; i < 3; i++ {
		if err := trialRelease(openTrial(t, cfg, id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := trialRelease(openTrial(t, cfg, id)); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("sixth trial submission accepted: %v", err)
	}
	log, err := audit.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	used := 0
	for _, r := range log.List(100) {
		if r.Kind == "model.transfer" {
			used++
			if r.TrialSubmission < 1 || r.TrialSubmission > 5 || r.TrialState == "" {
				t.Fatal("trial release missing pre-dispatch budget evidence")
			}
		}
	}
	if used != 5 {
		t.Fatalf("expected five committed submissions, got %d", used)
	}
}

func TestTrialSubmissionsCountsBrokerRecordedTransfersAcrossRestart(t *testing.T) {
	cfg, _, id := trialEnvironment(t)
	b := openTrial(t, cfg, id)
	if used, ok := b.TrialSubmissions(); !ok || used != 0 {
		t.Fatalf("fresh trial reports %d, %v", used, ok)
	}
	for i := 0; i < 2; i++ {
		if err := trialRelease(b); err != nil {
			t.Fatal(err)
		}
	}
	if used, _ := openTrial(t, cfg, id).TrialSubmissions(); used != 2 {
		t.Fatalf("reopened broker reports %d submissions, want 2", used)
	}
}

func TestNewConsentAllowsFiveAdditionalSubmissionsWithoutResettingGlobalLedger(t *testing.T) {
	cfg, _, id := trialEnvironment(t)
	cfg.LiveTransfer.MaxReleases = 2
	cfg.LiveTransfer.MaxTotalReleases = 10
	b := openTrial(t, cfg, id)
	for i := 0; i < 2; i++ {
		if err := trialRelease(b); err != nil {
			t.Fatal(err)
		}
	}
	replacement := *cfg.LiveTransfer
	replacement.Scope.ID = "additional-consent-scope"
	replacement.Consent.ID = "additional-consent"
	replacement.MaxReleases = 5
	cfg.LiveTransfer = &replacement
	for i := 0; i < 5; i++ {
		if err := trialRelease(openTrial(t, cfg, id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := trialRelease(openTrial(t, cfg, id)); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("sixth submission under the new consent was accepted: %v", err)
	}
	log, err := audit.Open(cfg.Persist)
	if err != nil {
		t.Fatal(err)
	}
	used, lastSubmission := 0, 0
	seen := map[int]bool{}
	for _, record := range log.List(100) {
		if record.Kind == "model.transfer" {
			used++
			if record.TrialSubmission < 1 || record.TrialSubmission > 7 || seen[record.TrialSubmission] {
				t.Fatalf("global trial counter reset or duplicated: %d", record.TrialSubmission)
			}
			seen[record.TrialSubmission] = true
			if record.TrialSubmission > lastSubmission {
				lastSubmission = record.TrialSubmission
			}
		}
	}
	if used != 7 || lastSubmission != 7 {
		t.Fatalf("expected the original two plus five additional submissions, got %d", used)
	}
}

func TestTrialBudgetConcurrentBrokers(t *testing.T) {
	cfg, _, id := trialEnvironment(t)
	openTrial(t, cfg, id)
	const n = 8
	brokers := make([]*broker.Broker, n)
	for i := range brokers {
		brokers[i] = openTrial(t, cfg, id)
	}
	start := make(chan struct{})
	results := make(chan error, n)
	for _, b := range brokers {
		go func(b *broker.Broker) {
			<-start
			results <- trialRelease(b)
		}(b)
	}
	close(start)
	succeeded := 0
	for range n {
		if <-results == nil {
			succeeded++
		}
	}
	if succeeded < 1 || succeeded > 5 {
		t.Fatalf("unexpected concurrent release count: %d", succeeded)
	}
	for succeeded < 5 {
		if err := trialRelease(openTrial(t, cfg, id)); err != nil {
			t.Fatal(err)
		}
		succeeded++
	}
	if err := trialRelease(openTrial(t, cfg, id)); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("concurrent/reopened trial exceeded five: %v", err)
	}
}

func TestTrialBudgetFailedAndUncertainCommits(t *testing.T) {
	for _, failure := range []string{"before", "after"} {
		t.Run(failure, func(t *testing.T) {
			cfg, storage, id := trialEnvironment(t)
			b := openTrial(t, cfg, id)
			storage.mu.Lock()
			storage.failure = failure
			storage.mu.Unlock()
			called := false
			a, _ := b.CopilotAutoTransfer()
			err := a.Release(t.Context(), "Synthetic trial request.", func(broker.CopilotAutoRequest) { called = true })
			if err == nil || called {
				t.Fatalf("ambiguous or failed commit delivered a request: %v", err)
			}
			if _, reliable := b.TrialSubmissions(); reliable {
				t.Fatal("failed commit reported a reliable submission count")
			}
			want := 5
			if failure == "after" {
				want--
			}
			for i := 0; i < want; i++ {
				if err := trialRelease(openTrial(t, cfg, id)); err != nil {
					t.Fatal(err)
				}
			}
			if err := trialRelease(openTrial(t, cfg, id)); !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatalf("incorrect budget after %s-commit failure: %v", failure, err)
			}
		})
	}
}

func TestTrialUnknownAdapterSendIsDebited(t *testing.T) {
	cfg, _, id := trialEnvironment(t)
	b := openTrial(t, cfg, id)
	a, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("trial authority unavailable")
	}
	if err := a.Release(t.Context(), "", func(broker.CopilotAutoRequest) { t.Error("denied request delivered") }); err == nil {
		t.Fatal("invalid request was accepted")
	}
	client, peer := net.Pipe()
	_ = peer.Close()
	if _, err := a.Exchange(t.Context(), "Synthetic trial request.", client); !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
		t.Fatalf("failed send returned %v", err)
	}
	for i := 0; i < 4; i++ {
		if err := trialRelease(openTrial(t, cfg, id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := trialRelease(openTrial(t, cfg, id)); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("failed send was refunded: %v", err)
	}
}
