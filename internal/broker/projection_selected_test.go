package broker_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

type selectedAnySources struct{}

func (selectedAnySources) Known(id string) bool { return id != "" }

type selectedSourceTestItems struct {
	descriptors []source.Descriptor
	items       map[string][]source.Item
	// readPolicy mirrors the scheduler, whose snapshot consults the broker's read policy.
	readPolicy **broker.Broker
}

func (s selectedSourceTestItems) Known(id string) bool {
	_, ok := s.Descriptor(id)
	return ok
}

func (s selectedSourceTestItems) Descriptor(id string) (source.Descriptor, bool) {
	for _, descriptor := range s.descriptors {
		if descriptor.ID == id {
			return descriptor, true
		}
	}
	return source.Descriptor{}, false
}

func (s selectedSourceTestItems) Item(sourceID, itemID string) (source.Item, bool) {
	for _, item := range s.items[sourceID] {
		if item.ID == itemID {
			return item, true
		}
	}
	return source.Item{}, false
}

func (s selectedSourceTestItems) Snapshot() ([]source.Descriptor, []source.State, map[string][]source.Item) {
	if s.readPolicy != nil && *s.readPolicy != nil {
		for _, descriptor := range s.descriptors {
			(*s.readPolicy).ReadAllowed(descriptor)
		}
	}
	return s.descriptors, nil, s.items
}

func TestSelectedPublicSourceMetadataProducesOnlyBoundAddColumn(t *testing.T) {
	t.Run("trial", func(t *testing.T) { testSelectedPublicSourceMetadata(t, false) })
	t.Run("production", func(t *testing.T) { testSelectedPublicSourceMetadata(t, true) })
}

func testSelectedPublicSourceMetadata(t *testing.T, production bool) {
	t.Helper()
	cfg, storage, identity := trialEnvironment(t)
	existing := liveItems()
	public := source.Descriptor{ID: "public-blog", Title: "CirriusTech blog", Kind: source.KindFeed,
		Provider: "rss", ConnectionID: "public-rss", Classification: source.Public}
	post := source.Item{ID: "post-1", Kind: "post", Title: "NEVER DISCLOSE BLOG POST"}
	post.Normalise(public)
	var live *broker.Broker
	items := selectedSourceTestItems{
		descriptors: []source.Descriptor{existing.desc, public},
		items:       map[string][]source.Item{existing.desc.ID: existing.items, public.ID: {post}},
		readPolicy:  &live,
	}
	cfg.Items = items
	cfg.Connections = append(cfg.Connections, broker.Connection{ID: public.ConnectionID, Provider: public.Provider,
		Mode: broker.ModeReadOnly, ReadOps: []string{"feed.read"}})
	cfg.LiveTransfer.Scope.SelectedViewOnly = true
	cfg.LiveTransfer.Scope.Sources = nil
	cfg.LiveTransfer.Scope.SelectedPublicSourceMetadata = true
	cfg.LiveTransfer.Scope.Fields = append(cfg.LiveTransfer.Scope.Fields,
		"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title", "selectedView.revision",
		"selectedView.lifetime", "selectedView.expiresAt", "selectedView.columns", "selectedView.columns.id",
		"selectedView.columns.title", "selectedView.columns.renderer", "selectedView.columns.sourceIds",
		"selectedView.columns.query", "selectedView.columns.width",
		"selectedSource", "selectedSource.id", "selectedSource.title", "selectedSource.kind")
	views, err := view.NewService(storage, items, []string{"live-workspace"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = views.Create("live-workspace", "operator", &view.Input{ID: "selected", Title: "Original", Lifetime: "persistent",
		Columns: []view.Column{{ID: "news", Title: "News", Renderer: "feed", Width: "normal", SourceIDs: []string{existing.desc.ID}}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.LiveViews = views
	var b *broker.Broker
	if production {
		cfg = userRequestedConfig(cfg)
		b = openInference(t, cfg, identity)
	} else {
		b = openTrial(t, cfg, identity)
	}
	live = b
	if got := b.CopilotAutoPublicSources(); len(got) != 1 || got[0].ID != public.ID ||
		got[0].Title != public.Title || got[0].Kind != string(public.Kind) {
		t.Fatalf("unexpected eligible public source list: %+v", got)
	}
	a, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("selected-view metadata transfer unavailable")
	}
	operator, ok := b.LiveViewChanges()
	if !ok {
		t.Fatal("view proposal operator unavailable")
	}
	exchange := func(output string) adapterprotocol.Response {
		t.Helper()
		client, peer := net.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- adapterprotocol.ServeOne(t.Context(), peer, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
				var projection broker.CopilotAutoRequest
				if err := json.Unmarshal([]byte(req.PayloadJSON), &projection); err != nil {
					return adapterprotocol.Response{}, err
				}
				if projection.SelectedSource == nil || *projection.SelectedSource != (broker.SourceInfo{
					ID: public.ID, Title: public.Title, Kind: string(public.Kind),
				}) || len(projection.Items) != 0 || strings.Contains(req.PayloadJSON, "NEVER DISCLOSE BLOG POST") ||
					strings.Contains(req.PayloadJSON, "https://") {
					return adapterprotocol.Response{}, errors.New("source content or unapproved metadata was disclosed")
				}
				response := correlated(req)
				response.ResultJSON = output
				return response, nil
			})
		}()
		response, err := a.ExchangeSelectedSource(t.Context(), "Create a column for the blog.", "live-workspace",
			"selected", 1, public.ID, client)
		if err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		return response
	}
	invalidOutputs := []string{
		`{"message":"wrong source","patch":{"ops":[{"op":"addColumn","column":{"id":"other","title":"Other","renderer":"feed","sourceIds":["other-source"],"query":{},"width":"normal"}}]}}`,
		`{"message":"extra operation","patch":{"ops":[{"op":"addColumn","column":{"id":"new","title":"Blog","renderer":"feed","sourceIds":["public-blog"],"query":{},"width":"normal"}},{"op":"setTitle","title":"Changed"}]}}`,
		`{"message":"wrong operation","patch":{"ops":[{"op":"setTitle","title":"Changed"}]}}`,
	}
	for _, output := range invalidOutputs {
		response := exchange(output)
		if _, err := operator.Propose(t.Context(), response.RequestID, "live-workspace", "selected", 1); !errors.Is(err, broker.ErrTransferDenied) {
			t.Fatalf("unbound source proposal accepted: %v", err)
		}
	}
	for _, sourceID := range []string{"live-issues", "unregistered-source"} {
		unknownClient, unknownPeer := net.Pipe()
		_ = unknownPeer.Close()
		if _, err := a.ExchangeSelectedSource(t.Context(), "Create a column.", "live-workspace",
			"selected", 1, sourceID, unknownClient); !errors.Is(err, broker.ErrSelectedSourceUnauthorized) {
			t.Fatalf("unauthorized source %q reached the model path: %v", sourceID, err)
		}
	}
	validOutput := `{"message":"Propose a blog column","patch":{"summary":"Add public blog","ops":[{"op":"addColumn","column":{"id":"cirrius-blog","title":"CirriusTech blog","renderer":"feed","sourceIds":["public-blog"],"query":{},"width":"normal"}}]}}`
	response := exchange(validOutput)
	proposal, err := operator.Propose(t.Context(), response.RequestID, "live-workspace", "selected", 1)
	if err != nil {
		t.Fatalf("bound add-column proposal rejected: %v", err)
	}
	if proposal.SelectedSourceID != public.ID || len(proposal.Patch.Ops) != 1 ||
		proposal.Patch.Ops[0].Op != "addColumn" || proposal.Patch.Ops[0].Column.SourceIDs[0] != public.ID {
		t.Fatalf("proposal escaped its selected-source binding: %+v", proposal)
	}
	updated, err := operator.Decide(t.Context(), broker.ViewPatchDecision{ProposalID: proposal.ID, Digest: proposal.Digest, Approve: true})
	if err != nil || len(updated.Columns) != 2 || updated.Columns[1].SourceIDs[0] != public.ID {
		t.Fatalf("approved source-bound proposal did not add its exact column: view=%+v err=%v", updated, err)
	}
}

func TestNonselectedExchangeCannotAuthorizeViewProposal(t *testing.T) {
	cfg, storage, _, _, _ := liveViewEnvironment(t, false)
	current, _ := cfg.LiveViews.Get("live-workspace", "selected")
	claims, _ := storage.LoadPolicy("view-claim")
	if current.Revision != 1 || len(claims) != 0 {
		t.Fatal("nonselected model output became view authority")
	}
}

func TestTrialSelectedViewOnlyProjectsMetadataAndAllowsRename(t *testing.T) {
	cfg, storage, id := trialEnvironment(t)
	cfg.LiveTransfer.Scope.SelectedViewOnly = true
	cfg.LiveTransfer.Scope.Sources = nil
	cfg.LiveTransfer.Scope.Fields = append(cfg.LiveTransfer.Scope.Fields,
		"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title", "selectedView.revision",
		"selectedView.lifetime", "selectedView.expiresAt", "selectedView.columns", "selectedView.columns.id",
		"selectedView.columns.title", "selectedView.columns.renderer", "selectedView.columns.sourceIds",
		"selectedView.columns.query", "selectedView.columns.width")
	views, err := view.NewService(storage, selectedAnySources{}, []string{"live-workspace"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = views.Create("live-workspace", "operator", &view.Input{ID: "selected", Title: "Original", Lifetime: "persistent",
		Columns: []view.Column{{ID: "news", Title: "News", Renderer: "feed", Width: "normal", SourceIDs: []string{"live-issues"}}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.LiveViews = views
	b := openTrial(t, cfg, id)
	a, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("selected-view trial unavailable")
	}
	client, peer := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- adapterprotocol.ServeOne(t.Context(), peer, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			var projection broker.CopilotAutoRequest
			if err := json.Unmarshal([]byte(req.PayloadJSON), &projection); err != nil {
				return adapterprotocol.Response{}, err
			}
			if projection.SelectedView == nil || projection.SelectedView.ID != "selected" ||
				len(projection.Sources) != 1 || projection.Sources[0].ID != "live-issues" ||
				len(projection.Items) != 0 || strings.Contains(req.PayloadJSON, "Review this change") {
				return adapterprotocol.Response{}, errors.New("selected view disclosed unexpected data")
			}
			resp := correlated(req)
			resp.ResultJSON = `{"message":"Rename","patch":{"summary":"Rename","ops":[{"op":"setTitle","title":"Updated"}]}}`
			return resp, nil
		})
	}()
	resp, err := a.ExchangeSelected(t.Context(), "Rename the view.", "live-workspace", "selected", 1, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	operator, ok := b.LiveViewChanges()
	if !ok {
		t.Fatal("view operator unavailable")
	}
	proposal, err := operator.Propose(t.Context(), resp.RequestID, "live-workspace", "selected", 1)
	if err != nil {
		t.Fatalf("selected view proposal denied: %v", err)
	}
	updated, err := operator.Decide(t.Context(), broker.ViewPatchDecision{ProposalID: proposal.ID, Digest: proposal.Digest, Approve: true})
	if err != nil || updated.Title != "Updated" {
		t.Fatalf("selected view approval failed: %v", err)
	}
}

func TestTrialSelectedViewOnlyDeniesDisabledSources(t *testing.T) {
	cfg, storage, id := trialEnvironment(t)
	cfg.LiveTransfer.Scope.SelectedViewOnly = true
	cfg.LiveTransfer.Scope.Sources = nil
	cfg.Connections[0].Mode = broker.ModeDisabled
	cfg.LiveTransfer.Scope.Fields = append(cfg.LiveTransfer.Scope.Fields,
		"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title", "selectedView.revision",
		"selectedView.lifetime", "selectedView.expiresAt", "selectedView.columns", "selectedView.columns.id",
		"selectedView.columns.title", "selectedView.columns.renderer", "selectedView.columns.sourceIds",
		"selectedView.columns.query", "selectedView.columns.width")
	views, err := view.NewService(storage, selectedAnySources{}, []string{"live-workspace"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = views.Create("live-workspace", "operator", &view.Input{ID: "selected", Title: "Original", Lifetime: "persistent",
		Columns: []view.Column{{ID: "news", Title: "News", Renderer: "feed", Width: "normal", SourceIDs: []string{"live-issues"}}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.LiveViews = views
	b := openTrial(t, cfg, id)
	a, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("trial unavailable")
	}
	client, peer := net.Pipe()
	defer peer.Close()
	if _, err := a.ExchangeSelected(t.Context(), "Summarize.", "live-workspace", "selected", 1, client); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("disabled source disclosed: %v", err)
	}
}

func TestTrialSelectedViewDataProjectsOnlyPublicQueryMatches(t *testing.T) {
	cfg, storage, id := trialEnvironment(t)
	desc := source.Descriptor{ID: "public-feed", Title: "Public feed", Kind: source.KindFeed,
		Provider: "rss", ConnectionID: "public-feed", Classification: source.Public}
	now := time.Now().UTC()
	items := []source.Item{
		{ID: "visible", Kind: "advisory", Title: "Public release", Status: "open", Severity: "high",
			UpdatedAt: now, Provenance: source.Provenance{Collector: "feed-rss", Method: "http", FetchedAt: now}},
		{ID: "filtered", Kind: "advisory", Title: "Unrelated notice", Status: "open", Severity: "low",
			UpdatedAt: now, Provenance: source.Provenance{Collector: "feed-rss", Method: "http", FetchedAt: now}},
	}
	for i := range items {
		items[i].Normalise(desc)
	}
	lookup := &liveSourceItems{desc: desc, items: items}
	cfg.Items = lookup
	cfg.Connections = []broker.Connection{{ID: desc.ConnectionID, Provider: desc.Provider,
		Mode: broker.ModeReadOnly, ReadOps: []string{"http.read"}}}
	cfg.LiveTransfer.Scope.SelectedViewOnly = true
	cfg.LiveTransfer.Scope.SelectedViewData = true
	cfg.LiveTransfer.Scope.Sources = nil
	cfg.LiveTransfer.Scope.MaxItems = 5
	cfg.LiveTransfer.Scope.Fields = append(cfg.LiveTransfer.Scope.Fields,
		"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title", "selectedView.revision",
		"selectedView.lifetime", "selectedView.expiresAt", "selectedView.columns", "selectedView.columns.id",
		"selectedView.columns.title", "selectedView.columns.renderer", "selectedView.columns.sourceIds",
		"selectedView.columns.query", "selectedView.columns.width")
	views, err := view.NewService(storage, selectedAnySources{}, []string{"live-workspace"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = views.Create("live-workspace", "operator", &view.Input{ID: "selected", Title: "Public board", Lifetime: "persistent",
		Columns: []view.Column{{ID: "news", Title: "News", Renderer: "feed", Width: "normal",
			SourceIDs: []string{desc.ID}, Query: view.Query{Text: "release", Status: []string{"open"}, Limit: 5}}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.LiveViews = views
	b := openTrial(t, cfg, id)
	a, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("selected-view data consent unavailable")
	}
	client, peer := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- adapterprotocol.ServeOne(t.Context(), peer, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			var projection broker.CopilotAutoRequest
			if err := json.Unmarshal([]byte(req.PayloadJSON), &projection); err != nil {
				return adapterprotocol.Response{}, err
			}
			if projection.SelectedView == nil || !reflect.DeepEqual(projection.SelectedView.Columns[0].Query, view.Query{}) ||
				len(projection.Sources) != 1 || len(projection.Items) != 1 || projection.Items[0].ItemID != "visible" ||
				!strings.Contains(req.PayloadJSON, "Public release") || strings.Contains(req.PayloadJSON, "Unrelated notice") ||
				strings.Contains(req.PayloadJSON, `"text":"release"`) {
				return adapterprotocol.Response{}, errors.New("projection exceeded the selected public view")
			}
			return correlated(req), nil
		})
	}()
	if _, err := a.ExchangeSelected(t.Context(), "Summarize this public release.", "live-workspace", "selected", 1, client); err != nil {
		t.Fatalf("authorized selected-view data request denied: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_ = peer.Close()
}

func TestTrialSelectedViewDataDeniesNonpublicSourcesBeforeHandoff(t *testing.T) {
	cfg, storage, id := trialEnvironment(t)
	desc := source.Descriptor{ID: "internal-feed", Title: "Internal feed", Kind: source.KindFeed,
		Provider: "rss", ConnectionID: "internal-feed", Classification: source.Internal}
	item := source.Item{ID: "private", Kind: "advisory", Title: "Internal notice", UpdatedAt: time.Now().UTC(),
		Provenance: source.Provenance{Collector: "feed-rss", Method: "http", FetchedAt: time.Now().UTC()}}
	item.Normalise(desc)
	lookup := &liveSourceItems{desc: desc, items: []source.Item{item}}
	cfg.Items = lookup
	cfg.Connections = []broker.Connection{{ID: desc.ConnectionID, Provider: desc.Provider,
		Mode: broker.ModeReadOnly, ReadOps: []string{"http.read"}}}
	cfg.LiveTransfer.Scope.SelectedViewOnly = true
	cfg.LiveTransfer.Scope.SelectedViewData = true
	cfg.LiveTransfer.Scope.Sources = nil
	cfg.LiveTransfer.Scope.Fields = append(cfg.LiveTransfer.Scope.Fields,
		"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title", "selectedView.revision",
		"selectedView.lifetime", "selectedView.expiresAt", "selectedView.columns", "selectedView.columns.id",
		"selectedView.columns.title", "selectedView.columns.renderer", "selectedView.columns.sourceIds",
		"selectedView.columns.query", "selectedView.columns.width")
	views, err := view.NewService(storage, selectedAnySources{}, []string{"live-workspace"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = views.Create("live-workspace", "operator", &view.Input{ID: "selected", Title: "Mixed board", Lifetime: "persistent",
		Columns: []view.Column{{ID: "news", Title: "News", Renderer: "feed", Width: "normal",
			SourceIDs: []string{desc.ID}}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.LiveViews = views
	b := openTrial(t, cfg, id)
	a, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("trial transfer unavailable")
	}
	client, peer := net.Pipe()
	defer peer.Close()
	if _, err := a.ExchangeSelected(t.Context(), "Summarize this view.", "live-workspace", "selected", 1, client); !errors.Is(err, broker.ErrSelectedSourceUnauthorized) {
		t.Fatalf("nonpublic source was not denied: %v", err)
	}
	for _, record := range liveAudit(t, cfg).List(100) {
		if record.Kind == "model.transfer" {
			t.Fatal("nonpublic selected view reached the model")
		}
	}
}

func TestTrialSelectedViewSyntheticDataRequiresExplicitScope(t *testing.T) {
	for _, allowSynthetic := range []bool{false, true} {
		name := "denied"
		if allowSynthetic {
			name = "allowed"
		}
		t.Run(name, func(t *testing.T) {
			cfg, storage, id := trialEnvironment(t)
			desc := source.Descriptor{ID: "synthetic-feed", Title: "Synthetic feed", Kind: source.KindFeed,
				Provider: "rss", ConnectionID: "synthetic-feed", Classification: source.Public, Simulated: true}
			now := time.Now().UTC()
			item := source.Item{ID: "example", Kind: "advisory", Title: "Synthetic example", Status: "open",
				UpdatedAt: now, Provenance: source.Provenance{Collector: "fixture-feed", Method: "fixture", FetchedAt: now}}
			item.Normalise(desc)
			cfg.Items = &liveSourceItems{desc: desc, items: []source.Item{item}}
			cfg.Connections = []broker.Connection{{ID: desc.ConnectionID, Provider: desc.Provider,
				Mode: broker.ModeReadOnly, ReadOps: []string{"http.read"}}}
			cfg.LiveTransfer.Scope.SelectedViewOnly = true
			cfg.LiveTransfer.Scope.SelectedViewData = true
			cfg.LiveTransfer.Scope.SelectedViewSyntheticData = allowSynthetic
			cfg.LiveTransfer.Scope.Sources = nil
			cfg.LiveTransfer.Scope.Fields = append(cfg.LiveTransfer.Scope.Fields,
				"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title", "selectedView.revision",
				"selectedView.lifetime", "selectedView.expiresAt", "selectedView.columns", "selectedView.columns.id",
				"selectedView.columns.title", "selectedView.columns.renderer", "selectedView.columns.sourceIds",
				"selectedView.columns.query", "selectedView.columns.width")
			views, err := view.NewService(storage, selectedAnySources{}, []string{"live-workspace"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := views.Create("live-workspace", "operator", &view.Input{ID: "selected", Title: "Synthetic board",
				Lifetime: "persistent", Columns: []view.Column{{ID: "examples", Title: "Examples", Renderer: "feed",
					Width: "normal", SourceIDs: []string{desc.ID}}}}); err != nil {
				t.Fatal(err)
			}
			cfg.LiveViews = views
			b := openTrial(t, cfg, id)
			a, ok := b.CopilotAutoTransfer()
			if !ok {
				t.Fatal("selected-view data consent unavailable")
			}
			client, peer := net.Pipe()
			called := false
			done := make(chan error, 1)
			go func() {
				done <- adapterprotocol.ServeOne(t.Context(), peer, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
					called = true
					var projection broker.CopilotAutoRequest
					if err := json.Unmarshal([]byte(req.PayloadJSON), &projection); err != nil {
						return adapterprotocol.Response{}, err
					}
					if len(projection.Items) != 1 || projection.Items[0].ItemID != "example" ||
						!strings.Contains(req.PayloadJSON, "Synthetic example") {
						return adapterprotocol.Response{}, errors.New("projection omitted authorized synthetic data")
					}
					return correlated(req), nil
				})
			}()
			_, err = a.ExchangeSelected(t.Context(), "Summarize this example.", "live-workspace", "selected", 1, client)
			if allowSynthetic {
				if err != nil {
					t.Fatalf("explicitly authorized synthetic data denied: %v", err)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if !called {
					t.Fatal("authorized synthetic data was not handed off")
				}
			} else {
				if !errors.Is(err, broker.ErrSelectedSourceUnauthorized) {
					t.Fatalf("synthetic data without explicit consent was not denied: %v", err)
				}
				_ = client.Close()
				<-done
				if called {
					t.Fatal("synthetic data reached the model without explicit consent")
				}
			}
			_ = peer.Close()
		})
	}
}

func TestSelectedProjectionDeniesOutOfScopeColumnsAndFields(t *testing.T) {
	for _, denial := range []string{"columns", "fields", "workspace", "base", "hook-replaced"} {
		t.Run(denial, func(t *testing.T) {
			cfg := adapterConfig()
			if denial != "fields" {
				cfg.LiveTransfer.Scope.Fields = append(cfg.LiveTransfer.Scope.Fields,
					"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title", "selectedView.revision",
					"selectedView.lifetime", "selectedView.expiresAt", "selectedView.columns", "selectedView.columns.id",
					"selectedView.columns.title", "selectedView.columns.renderer", "selectedView.columns.sourceIds",
					"selectedView.columns.query", "selectedView.columns.width")
			}
			if denial == "hook-replaced" {
				h := hooks.Hook{ID: "model-check", Required: true, Approved: true, Operations: []string{broker.ModelRequestOp}}
				cfg.Hooks.Add(h, func(context.Context, hooks.Request) (string, string) {
					cfg.Hooks.Add(h, func(context.Context, hooks.Request) (string, string) { return hooks.Pass, "" })
					return hooks.Pass, ""
				})
			}
			s, err := store.Open(t.Context(), store.Config{Mode: store.Memory, Vault: vault.NewFixture(),
				Profile: profile.Identity{Installation: profile.InstallationID(cfg.LiveTransfer.Installation),
					Profile: profile.ProfileID(cfg.LiveTransfer.ProfileID), Mode: profile.Live, Operator: profile.LocalOperator}})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			cfg.Persist = s
			cfg.LiveViews, err = view.NewService(s, selectedAnySources{}, []string{"live-workspace"})
			if err != nil {
				t.Fatal(err)
			}
			ids := []string{"live-issues"}
			if denial == "columns" {
				ids = append(ids, "out-of-scope")
			}
			_, err = cfg.LiveViews.Create("live-workspace", "operator", &view.Input{ID: "selected", Title: "Private title", Lifetime: "persistent",
				Columns: []view.Column{{ID: "news", Title: "Secret column", Renderer: "feed", Width: "normal", SourceIDs: ids}}})
			if err != nil {
				t.Fatal(err)
			}
			b := newLiveBroker(t, cfg)
			a, ok := b.CopilotAutoTransfer()
			if !ok {
				t.Fatal("missing transfer")
			}
			client, peer := net.Pipe()
			defer peer.Close()
			workspace, base := "live-workspace", int64(1)
			if denial == "workspace" {
				workspace = "other"
			}
			if denial == "base" {
				base = 2
			}
			if _, err := a.ExchangeSelected(t.Context(), "Synthetic selection.", workspace, "selected", base, client); !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatalf("unscoped/stale selection disclosed: %v", err)
			}
			if _, ok := b.CopilotAutoTransfer(); !ok {
				t.Fatal("denial consumed disclosure consent")
			}
			for _, r := range liveAudit(t, cfg).List(100) {
				if r.Kind == "model.transfer" {
					t.Fatal("denied selected context was committed for disclosure")
				}
			}
		})
	}
}
