//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

func testApexTrialFile() apexTrialFile {
	return apexTrialFile{Version: 1, Root: "/opt/apex/root", Manifest: "/opt/apex/manifest.json",
		ManifestSHA256: strings.Repeat("a", 64), SocketDir: "/opt/apex/socket", ManagerSocket: "/run/apex/manager.sock",
		Destinations: []string{"api.github.com:443"}, ConsentID: "test-consent",
		ApprovedAt: time.Now().UTC().Add(-time.Minute), TTLSeconds: 3600,
		AcceptOpaqueNativeTraffic: true, AllowUnknownDownstream: true, AllowCredentialHandoff: true}
}

func TestProductionInferenceConfigurationNeedsNoTrialApproval(t *testing.T) {
	config := testApexTrialFile()
	config.Production, config.SelectedViewOnly = true, true
	config.ConsentID, config.ApprovedAt, config.TTLSeconds = "", time.Time{}, 0
	config.IncludeSelectedPublicSourceMetadata = true
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeApexTrialFile(raw, time.Now().Add(30*24*time.Hour))
	if err != nil {
		t.Fatal("production configuration expired:", err)
	}
	startup := &apexTrialStartup{config: decoded, digest: sha256.Sum256(raw)}
	transfer := startup.trial(profile.Identity{Operator: profile.LocalOperator}, "generation", "123").Transfer
	if !startup.production() || !transfer.UserRequested || transfer.LiveTrial ||
		transfer.MaxReleases != 0 || transfer.MaxTotalReleases != 0 || transfer.Scope.TTL != 0 ||
		transfer.Consent.ID != "" || !transfer.Consent.ApprovedAt.IsZero() ||
		!transfer.Scope.SelectedViewOnly || !transfer.Scope.SelectedPublicSourceMetadata {
		t.Fatal("production formatter introduced trial restrictions or lost the selected-source projection")
	}
	if err := validateApexTrialCurrent(raw, startup.digest, time.Now().Add(30*24*time.Hour)); err != nil {
		t.Fatal("current production configuration expired:", err)
	}
	for _, change := range []func(*apexTrialFile){
		func(c *apexTrialFile) { c.ConsentID = "legacy-consent" },
		func(c *apexTrialFile) { c.ApprovedAt = time.Now() },
		func(c *apexTrialFile) { c.TTLSeconds = 3600 },
		func(c *apexTrialFile) { c.MaxTotalSubmissions = 5 },
		func(c *apexTrialFile) { c.MaxConsentSubmissions = 5 },
		func(c *apexTrialFile) { c.SelectedViewOnly = false },
		func(c *apexTrialFile) { c.AcceptOpaqueNativeTraffic = false },
		func(c *apexTrialFile) { c.AllowUnknownDownstream = false },
		func(c *apexTrialFile) { c.AllowCredentialHandoff = false },
	} {
		changed := config
		change(&changed)
		raw, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeApexTrialFile(raw, time.Now()); err == nil {
			t.Fatal("production mode silently ignored trial controls or provider configuration")
		}
		if err := validateApexTrialCurrent(raw, startup.digest, time.Now()); err == nil {
			t.Fatal("changed production configuration retained old authority")
		}
	}
}

func TestDecodeApexTrialFileRequiresExplicitCurrentConsent(t *testing.T) {
	config := testApexTrialFile()
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeApexTrialFile(raw, time.Now()); err != nil {
		t.Fatal(err)
	}
	config.SelectedViewOnly = true
	config.IncludeSelectedPublicSourceMetadata = true
	raw, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeApexTrialFile(raw, time.Now()); err != nil {
		t.Fatalf("explicit selected public-source metadata approval rejected: %v", err)
	}
	config = testApexTrialFile()
	for _, change := range []func(*apexTrialFile){
		func(c *apexTrialFile) { c.AcceptOpaqueNativeTraffic = false },
		func(c *apexTrialFile) { c.AllowUnknownDownstream = false },
		func(c *apexTrialFile) { c.AllowCredentialHandoff = false },
		func(c *apexTrialFile) { c.ApprovedAt = time.Now().Add(time.Hour) },
		func(c *apexTrialFile) { c.TTLSeconds = 1 },
		func(c *apexTrialFile) { c.TTLSeconds = 86401 },
		func(c *apexTrialFile) { c.MaxTotalSubmissions = -1 },
		func(c *apexTrialFile) { c.MaxTotalSubmissions = 10001 },
		func(c *apexTrialFile) { c.MaxConsentSubmissions = -1 },
		func(c *apexTrialFile) { c.MaxConsentSubmissions = 10001 },
		func(c *apexTrialFile) { c.IncludeSelectedViewData = true },
		func(c *apexTrialFile) { c.IncludeSyntheticViewData = true },
		func(c *apexTrialFile) { c.IncludeSelectedViewQuery = true },
		func(c *apexTrialFile) { c.IncludeSelectedPublicSourceMetadata = true },
		func(c *apexTrialFile) { c.Version = 2 },
	} {
		changed := config
		change(&changed)
		raw, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeApexTrialFile(raw, time.Now()); err == nil {
			t.Fatal("invalid trial approval accepted")
		}
	}
	if _, err := decodeApexTrialFile(append(raw[:len(raw)-1], []byte(`,"unexpected":true}`)...), time.Now()); err == nil {
		t.Fatal("unknown configuration field accepted")
	}
}

func TestApexTrialSelectedViewApproval(t *testing.T) {
	config := testApexTrialFile()
	config.SelectedViewOnly = true
	config.MaxTotalSubmissions = 200
	startup := &apexTrialStartup{config: config}
	trial := startup.trial(profile.Identity{Operator: profile.LocalOperator}, "generation", "123")
	if !trial.Transfer.Scope.SelectedViewOnly || len(trial.Transfer.Scope.Sources) != 0 ||
		trial.Transfer.MaxReleases != 5 || trial.Transfer.MaxTotalReleases != 200 ||
		trial.Transfer.Scope.SelectedViewData || trial.Transfer.Scope.SelectedPublicSourceMetadata {
		t.Fatal("selected-view consent limits or data scope were not reflected in the broker grant")
	}
}

func TestApexTrialSelectedPublicSourceMetadataNeedsExplicitApproval(t *testing.T) {
	config := testApexTrialFile()
	config.SelectedViewOnly = true
	config.IncludeSelectedPublicSourceMetadata = true
	config.MaxTotalSubmissions = 200
	trial := (&apexTrialStartup{config: config}).trial(
		profile.Identity{Operator: profile.LocalOperator}, "generation", "123")
	if !trial.Transfer.Scope.SelectedViewOnly || !trial.Transfer.Scope.SelectedPublicSourceMetadata ||
		trial.Transfer.Scope.SelectedViewData || len(trial.Transfer.Scope.Sources) != 0 ||
		trial.Transfer.Consent.Purpose != "selected-view metadata and explicitly selected public source metadata" {
		t.Fatal("metadata-only source scope was not explicit and bounded")
	}
	for _, field := range []string{"selectedSource", "selectedSource.id", "selectedSource.title", "selectedSource.kind"} {
		found := false
		for _, allowed := range trial.Transfer.Scope.Fields {
			found = found || field == allowed
		}
		if !found {
			t.Fatalf("selected source projection field %q is not authorized", field)
		}
	}
}

func TestApexTrialSelectedViewDataNeedsExplicitApprovalAndStaysBounded(t *testing.T) {
	config := testApexTrialFile()
	config.SelectedViewOnly = true
	config.IncludeSelectedViewData = true
	config.IncludeSyntheticViewData = true
	config.MaxTotalSubmissions = 200
	config.MaxConsentSubmissions = 5
	trial := (&apexTrialStartup{config: config}).trial(
		profile.Identity{Operator: profile.LocalOperator}, "generation", "123")
	if !trial.Transfer.Scope.SelectedViewOnly || !trial.Transfer.Scope.SelectedViewData || !trial.Transfer.Scope.SelectedViewSyntheticData ||
		len(trial.Transfer.Scope.Sources) != 0 || trial.Transfer.Scope.MaxItems != 25 ||
		trial.Transfer.MaxReleases != 5 || trial.Transfer.MaxTotalReleases != 200 ||
		trial.Transfer.Consent.Purpose != "public and synthetic data from the selected view" {
		t.Fatal("selected-view data authorization was not bounded and explicit")
	}
}

func TestApexTrialCurrentConfigRejectsMutationAndExpiry(t *testing.T) {
	config := testApexTrialFile()
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if err := validateApexTrialCurrent(raw, digest, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := validateApexTrialCurrent(append(append([]byte(nil), raw...), ' '), digest, time.Now()); err == nil {
		t.Fatal("changed configuration accepted")
	}
	if err := validateApexTrialCurrent(raw, digest, config.ApprovedAt.Add(time.Duration(config.TTLSeconds)*time.Second)); err == nil {
		t.Fatal("expired configuration accepted")
	}
}

func TestApexTrialApprovalChangesScope(t *testing.T) {
	first := &apexTrialStartup{config: testApexTrialFile(), digest: sha256.Sum256([]byte("first approval"))}
	second := &apexTrialStartup{config: testApexTrialFile(), digest: sha256.Sum256([]byte("second approval"))}
	id := profile.Identity{Operator: profile.LocalOperator}
	if first.trial(id, "generation", "123").Transfer.Scope.ID ==
		second.trial(id, "generation", "123").Transfer.Scope.ID {
		t.Fatal("changed approval reused transfer scope")
	}
}

type testApexTrialLifecycle struct {
	called, cleaned bool
}

func (l *testApexTrialLifecycle) RunWithSupervisor(ctx context.Context, action func(context.Context, *net.UnixConn) error) error {
	l.called = true
	defer func() { l.cleaned = true }()
	return action(ctx, nil)
}

func TestApexTrialLifecycleRevalidatesBeforeCapabilityHandoff(t *testing.T) {
	for _, failAt := range []int{0, 1, 2} {
		t.Run(fmt.Sprint(failAt), func(t *testing.T) {
			inner := &testApexTrialLifecycle{}
			checks := 0
			ran := false
			lifecycle := apexTrialLifecycle{lifecycle: inner, validate: func() error {
				checks++
				if checks == failAt {
					return errors.New("configuration revoked")
				}
				return nil
			}}
			err := lifecycle.RunWithSupervisor(t.Context(), func(context.Context, *net.UnixConn) error {
				ran = true
				return nil
			})
			if (err != nil) != (failAt != 0) || ran != (failAt == 0) ||
				inner.called != (failAt != 1) || inner.cleaned != (failAt != 1) {
				t.Fatalf("checks=%d ran=%v called=%v cleaned=%v err=%v", checks, ran, inner.called, inner.cleaned, err)
			}
		})
	}
}

type apexTrialTestSources struct {
	descriptor source.Descriptor
	items      []source.Item
}

func (s apexTrialTestSources) Known(id string) bool { return id == s.descriptor.ID }
func (s apexTrialTestSources) Descriptor(id string) (source.Descriptor, bool) {
	return s.descriptor, s.Known(id)
}
func (s apexTrialTestSources) Item(sourceID, itemID string) (source.Item, bool) {
	if !s.Known(sourceID) {
		return source.Item{}, false
	}
	for _, item := range s.items {
		if item.ID == itemID {
			return item, true
		}
	}
	return source.Item{}, false
}
func (s apexTrialTestSources) Snapshot() ([]source.Descriptor, []source.State, map[string][]source.Item) {
	return []source.Descriptor{s.descriptor}, nil, map[string][]source.Item{s.descriptor.ID: s.items}
}

func TestApexTrialSelectedViewQueryRequiresExplicitConsent(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		t.Run(fmt.Sprint(allowed), func(t *testing.T) {
			id, dir, err := profile.Open(t.TempDir(), profile.Live)
			if err != nil {
				t.Fatal(err)
			}
			storage, err := store.Open(t.Context(), store.Config{Mode: store.Disk, Dir: dir, Vault: vault.NewFixture(), Profile: id})
			if err != nil {
				t.Fatal(err)
			}
			defer storage.Close()
			log, err := audit.Open(storage)
			if err != nil {
				t.Fatal(err)
			}
			items := apexTrialTestSources{descriptor: source.Descriptor{ID: app.ApexSyntheticSourceID, Title: "Synthetic",
				Kind: source.KindStatus, Provider: "synthetic-trial", ConnectionID: app.ApexSyntheticSourceID, Classification: source.Public}}
			views, err := view.NewService(storage, items, []string{"personal"})
			if err != nil {
				t.Fatal(err)
			}
			query := view.Query{Kinds: []string{"status"}, Status: []string{"up"}, Severity: []string{"info"},
				Text: "synthetic", Since: "1h", Limit: 20, Sort: "newest"}
			_, err = views.Create("personal", "operator", &view.Input{ID: "test-view", Title: "Synthetic", Lifetime: "persistent",
				Columns: []view.Column{{ID: "status", Title: "Status", Renderer: "status",
					SourceIDs: []string{app.ApexSyntheticSourceID}, Query: query, Width: "normal"}}})
			if err != nil {
				t.Fatal(err)
			}
			config := testApexTrialFile()
			config.SelectedViewOnly = true
			config.IncludeSelectedViewQuery = allowed
			trial := (&apexTrialStartup{config: config}).trial(id, "synthetic-generation", "123")
			b, err := broker.NewLiveTrial(broker.Config{Audit: log, Persist: storage, Hooks: hooks.NewRegistry(),
				Items: items, LiveViews: views, Org: trial.Policy, LiveTransfer: &trial.Transfer,
				Connections: []broker.Connection{{ID: app.ApexSyntheticSourceID, Provider: "synthetic-trial",
					Mode: broker.ModeReadOnly, ReadOps: []string{"synthetic.read"}}}}, id)
			if err != nil {
				t.Fatal(err)
			}
			adapter, ok := b.CopilotAutoTransfer()
			if !ok {
				t.Fatal("trial transfer not available")
			}
			client, peer := net.Pipe()
			defer peer.Close()
			done := make(chan error, 1)
			go func() {
				done <- adapterprotocol.ServeOne(t.Context(), peer, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
					var payload broker.CopilotAutoRequest
					if err := json.Unmarshal([]byte(req.PayloadJSON), &payload); err != nil {
						return adapterprotocol.Response{}, err
					}
					if payload.SelectedView == nil || len(payload.SelectedView.Columns) != 1 ||
						allowed != reflect.DeepEqual(payload.SelectedView.Columns[0].Query, query) {
						return adapterprotocol.Response{}, errors.New("query projection did not match explicit consent")
					}
					return adapterprotocol.Response{Version: req.Version, RequestID: req.RequestID, ProfileID: req.ProfileID,
						ProcessorID: req.ProcessorID, CredentialGeneration: req.CredentialGeneration,
						Outcome: adapterprotocol.OutcomeCompleted, ResultJSON: `{"message":"Synthetic response"}`}, nil
				})
			}()
			_, err = adapter.ExchangeSelected(t.Context(), "Summarize.", "personal", "test-view", 1, client)
			if err != nil {
				t.Fatalf("selected view request denied: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestApexTrialCompositionProjectsAndBoundsSyntheticRequests(t *testing.T) {
	id, dir, err := profile.Open(t.TempDir(), profile.Live)
	if err != nil {
		t.Fatal(err)
	}
	storage, err := store.Open(t.Context(), store.Config{Mode: store.Disk, Dir: dir, Vault: vault.NewFixture(), Profile: id})
	if err != nil {
		t.Fatal(err)
	}
	defer storage.Close()
	log, err := audit.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	items := apexTrialTestSources{descriptor: source.Descriptor{ID: app.ApexSyntheticSourceID, Title: "Synthetic trial (local, empty)",
		Kind: source.KindStatus, Provider: "synthetic-trial", ConnectionID: app.ApexSyntheticSourceID, Classification: source.Public}}
	views, err := view.NewService(storage, items, []string{"personal"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = views.Create("personal", "operator", &view.Input{ID: app.ApexSyntheticViewID, Title: "Synthetic view", Lifetime: "persistent",
		Columns: []view.Column{{ID: "trial", Title: "Synthetic", Renderer: "status",
			SourceIDs: []string{app.ApexSyntheticSourceID}, Width: "normal"}}})
	if err != nil {
		t.Fatal(err)
	}
	startup := &apexTrialStartup{config: testApexTrialFile()}
	trial := startup.trial(id, "synthetic-generation", "123")
	b, err := broker.NewLiveTrial(broker.Config{Audit: log, Persist: storage, Hooks: hooks.NewRegistry(),
		Items: items, LiveViews: views, Org: trial.Policy, LiveTransfer: &trial.Transfer,
		Connections: []broker.Connection{{ID: app.ApexSyntheticSourceID, Provider: "synthetic-trial",
			Mode: broker.ModeReadOnly, ReadOps: []string{"synthetic.read"}}}}, id)
	if err != nil {
		t.Fatal(err)
	}
	adapter, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("trial transfer not available")
	}
	client, peer := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- adapterprotocol.ServeOne(t.Context(), peer, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			var payload broker.CopilotAutoRequest
			if err := json.Unmarshal([]byte(req.PayloadJSON), &payload); err != nil {
				return adapterprotocol.Response{}, err
			}
			if payload.SelectedView == nil || payload.SelectedView.ID != app.ApexSyntheticViewID ||
				len(payload.Sources) != 1 || payload.Sources[0].ID != app.ApexSyntheticSourceID || len(payload.Items) != 0 {
				return adapterprotocol.Response{}, errors.New("unexpected synthetic projection")
			}
			return adapterprotocol.Response{Version: req.Version, RequestID: req.RequestID, ProfileID: req.ProfileID,
				ProcessorID: req.ProcessorID, CredentialGeneration: req.CredentialGeneration,
				Outcome:    adapterprotocol.OutcomeCompleted,
				ResultJSON: `{"message":"Synthetic suggestion","patch":{"summary":"Rename","ops":[{"op":"setTitle","title":"Synthetic rename"}]}}`}, nil
		})
	}()
	response, err := adapter.ExchangeSelected(t.Context(), "Rename this synthetic view.", "personal", app.ApexSyntheticViewID, 1, client)
	if err != nil || response.Outcome != adapterprotocol.OutcomeCompleted {
		t.Fatalf("selected synthetic exchange: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_ = peer.Close()
	operator, ok := b.LiveViewChanges()
	if !ok {
		t.Fatal("trial view operator unavailable")
	}
	message, hasPatch, err := operator.SelectedMessage(t.Context(), response.RequestID, "personal", app.ApexSyntheticViewID, 1)
	if err != nil || message != "Synthetic suggestion" || !hasPatch {
		t.Fatalf("validated selected response: %q %v %v", message, hasPatch, err)
	}
	proposal, err := operator.Propose(t.Context(), response.RequestID, "personal", app.ApexSyntheticViewID, 1)
	if err != nil {
		t.Fatal(err)
	}
	current, err := views.Get("personal", app.ApexSyntheticViewID)
	if err != nil || current.Title != "Synthetic view" || current.Revision != 1 {
		t.Fatal("proposal changed the view without an operator decision")
	}
	current, err = operator.Decide(t.Context(), broker.ViewPatchDecision{ProposalID: proposal.ID, Digest: proposal.Digest, Approve: true})
	if err != nil || current.Title != "Synthetic rename" || current.Revision != 2 {
		t.Fatalf("approved synthetic proposal was not applied: %v", err)
	}
	current, err = views.Restore("personal", "operator", app.ApexSyntheticViewID, 1, 2)
	if err != nil || current.Title != "Synthetic view" || current.Revision != 3 {
		t.Fatalf("synthetic view undo failed: %v", err)
	}
	history, err := views.History("personal", app.ApexSyntheticViewID)
	if err != nil || len(history) != 3 {
		t.Fatalf("synthetic view history unavailable: %v", err)
	}
	for i := 0; i < 4; i++ {
		if err := adapter.Release(t.Context(), "Synthetic prompt.", func(broker.CopilotAutoRequest) {}); err != nil {
			t.Fatalf("authorized submission %d: %v", i+2, err)
		}
	}
	if err := adapter.Release(t.Context(), "Synthetic prompt.", func(broker.CopilotAutoRequest) {}); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("sixth submission not denied: %v", err)
	}
	if err := log.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestApexTrialProjectsApprovedPublicSelectedViewData(t *testing.T) {
	id, dir, err := profile.Open(t.TempDir(), profile.Live)
	if err != nil {
		t.Fatal(err)
	}
	storage, err := store.Open(t.Context(), store.Config{Mode: store.Disk, Dir: dir, Vault: vault.NewFixture(), Profile: id})
	if err != nil {
		t.Fatal(err)
	}
	defer storage.Close()
	log, err := audit.Open(storage)
	if err != nil {
		t.Fatal(err)
	}

	desc := source.Descriptor{ID: "cirriustech-blog", Title: "CirriusTech Blog", Kind: source.KindFeed,
		Provider: "rss", ConnectionID: "cirriustech-blog", Classification: source.Public}
	now := time.Now().UTC()
	item := source.Item{ID: "post-1", Kind: "post", Title: "Public blog post", Status: "published",
		Severity: "low", Repo: "cirriustech/blog", Number: 1, Ref: "main", UpdatedAt: now,
		Provenance: source.Provenance{Collector: "feed-rss", Method: "http", FetchedAt: now}}
	item.Normalise(desc)
	items := apexTrialTestSources{descriptor: desc, items: []source.Item{item}}

	views, err := view.NewService(storage, items, []string{"personal"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = views.Create("personal", "operator", &view.Input{ID: "selected", Title: "Public blog",
		Lifetime: "persistent", Columns: []view.Column{{ID: "posts", Title: "Posts", Renderer: "feed",
			SourceIDs: []string{desc.ID}, Width: "normal"}}})
	if err != nil {
		t.Fatal(err)
	}

	config := testApexTrialFile()
	config.SelectedViewOnly = true
	config.IncludeSelectedViewData = true
	startup := &apexTrialStartup{config: config}
	trial := startup.trial(id, "public-feed-generation", "123")
	b, err := broker.NewLiveTrial(broker.Config{Audit: log, Persist: storage, Hooks: hooks.NewRegistry(),
		Items: items, LiveViews: views, Org: trial.Policy, LiveTransfer: &trial.Transfer,
		Connections: []broker.Connection{{ID: desc.ConnectionID, Provider: desc.Provider,
			Mode: broker.ModeReadOnly, ReadOps: []string{"http.read"}}}}, id)
	if err != nil {
		t.Fatal(err)
	}
	adapter, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("selected-view data transfer unavailable")
	}

	client, peer := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- adapterprotocol.ServeOne(t.Context(), peer, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			var payload broker.CopilotAutoRequest
			if err := json.Unmarshal([]byte(req.PayloadJSON), &payload); err != nil {
				return adapterprotocol.Response{}, err
			}
			if payload.SelectedView == nil || len(payload.Items) != 1 ||
				payload.Items[0].ItemID != item.ID || payload.Items[0].Title != item.Title ||
				payload.Items[0].Status != item.Status || payload.Items[0].Severity != item.Severity ||
				payload.Items[0].Repo != item.Repo || payload.Items[0].Number != item.Number ||
				payload.Items[0].Ref != item.Ref {
				return adapterprotocol.Response{}, errors.New("approved public item projection was incomplete")
			}
			return adapterprotocol.Response{Version: req.Version, RequestID: req.RequestID, ProfileID: req.ProfileID,
				ProcessorID: req.ProcessorID, CredentialGeneration: req.CredentialGeneration,
				Outcome: adapterprotocol.OutcomeCompleted, ResultJSON: `{"message":"Public post received"}`}, nil
		})
	}()
	response, err := adapter.ExchangeSelected(t.Context(), "Summarize this public blog post.",
		"personal", "selected", 1, client)
	if err != nil || response.Outcome != adapterprotocol.OutcomeCompleted {
		t.Fatalf("approved public selected-view data was denied: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_ = peer.Close()
}
