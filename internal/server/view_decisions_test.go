package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

type decisionSources struct{ descriptor source.Descriptor }

func (s decisionSources) Known(id string) bool { return id == s.descriptor.ID }
func (s decisionSources) Descriptor(id string) (source.Descriptor, bool) {
	return s.descriptor, s.Known(id)
}
func (s decisionSources) Item(string, string) (source.Item, bool) { return source.Item{}, false }
func (s decisionSources) Snapshot() ([]source.Descriptor, []source.State, map[string][]source.Item) {
	return []source.Descriptor{s.descriptor}, nil, nil
}

// Only this test constructs a synthetic adapter; application defaults stay disabled.
func newViewDecisionSetup(t *testing.T) (*harness, broker.Config) {
	t.Helper()
	h := newLiveHarness(t)
	a := h.app
	// A fresh test store avoids replacing the default live profile's persisted
	// deny policy. Trusted test wiring starts with its own explicit policy.
	original := a.Store
	var err error
	a.Store, err = store.Open(t.Context(), store.Config{Mode: store.Memory, Vault: a.StorageVault, Profile: a.Profile})
	if err != nil {
		t.Fatal(err)
	}
	_ = original.Close()
	a.Audit, err = audit.Open(a.Store)
	if err != nil {
		t.Fatal(err)
	}
	items := decisionSources{source.Descriptor{ID: "live-issues", Title: "Selected issues", Kind: source.KindForge,
		Provider: "github", ConnectionID: "github-read", Classification: source.Internal}}
	a.Views, err = view.NewService(a.Store, items, []string{"personal"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Views.Create("personal", "operator", &view.Input{ID: "selected", Title: "Original", Lifetime: "persistent",
		Columns: []view.Column{{ID: "news", Title: "News", Renderer: "feed", Width: "normal", SourceIDs: []string{"live-issues"}}}}); err != nil {
		t.Fatal(err)
	}
	a.Hooks.Add(hooks.Hook{ID: "view-check", Required: true, Approved: true, Operations: []string{broker.ViewPatchOp}},
		func(context.Context, hooks.Request) (string, string) { return hooks.Pass, "" })
	cfg := broker.Config{
		Persist: a.Store, Audit: a.Audit, Hooks: a.Hooks, Hub: a.Hub, Items: items, LiveViews: a.Views,
		Connections: []broker.Connection{{ID: "github-read", Provider: "github", Mode: broker.ModeReadOnly,
			ReadOps: []string{"forge.prs"}, Targets: []string{"repo:synthetic/selected"}}},
		Org: broker.OrgPolicy{Version: 1, Processors: map[string]source.Classification{"copilot-test": source.Internal},
			RequireHooks: map[string][]string{broker.ViewPatchOp: {"view-check"}}},
		LiveTransfer: &broker.LiveTransferConfig{
			Installation: string(a.Profile.Installation), ProfileID: string(a.Profile.Profile), ControlClient: "trusted-control",
			CredentialGeneration: "synthetic-generation", Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto,
			Processor: broker.LiveProcessorIdentity{Registration: "copilot-test", Provider: broker.CopilotProvider,
				Host: "synthetic-host", Client: "synthetic-client", Principal: "synthetic-account", Account: "synthetic-account",
				Workspace: "personal", TrustProfile: "opaque-native-v1", HandlingPolicy: "no-retention", Evidence: "operator-asserted"},
			Scope: broker.TransferScope{ID: "synthetic-scope", Operation: broker.ModelRequestOp, Workspaces: []string{"personal"},
				Sources: []string{"live-issues"}, Ceiling: source.Internal, TTL: time.Hour, MaxItems: 100, MaxFields: 2048,
				Fields: []string{"protocolVersion", "provider", "modelPolicy", "parameters", "parameters.maxOutputBytes",
					"prompt", "responseFormat", "workspaceId", "sources", "sources.id", "sources.title", "sources.kind", "items", "count",
					"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title", "selectedView.revision",
					"selectedView.lifetime", "selectedView.expiresAt", "selectedView.columns", "selectedView.columns.id",
					"selectedView.columns.title", "selectedView.columns.renderer", "selectedView.columns.sourceIds",
					"selectedView.columns.query", "selectedView.columns.width"}},
			Consent: broker.LiveTransferConsent{ID: "synthetic-consent", ApprovedBy: string(a.Profile.Operator),
				Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto, Purpose: "synthetic route contract",
				ApprovedAt: time.Now().UTC(), AllowUnknownDownstream: true, AcceptOpaqueNativeTraffic: true},
			MaxOutputBytes: 4096, MaxReleases: 1,
		},
	}
	return h, cfg
}

func newViewDecisionHarness(t *testing.T) (*harness, broker.ViewPatchProposal) {
	t.Helper()
	h, cfg := newViewDecisionSetup(t)
	a := h.app
	var err error
	a.Broker, err = broker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	transfer, ok := a.Broker.CopilotAutoTransfer()
	if !ok {
		t.Fatal("missing synthetic transfer")
	}
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	done := make(chan error, 1)
	go func() {
		done <- adapterprotocol.ServeOne(t.Context(), peer, func(_ context.Context, r adapterprotocol.Request) (adapterprotocol.Response, error) {
			return adapterprotocol.Response{Version: r.Version, RequestID: r.RequestID, ProfileID: r.ProfileID,
				ProcessorID: r.ProcessorID, CredentialGeneration: r.CredentialGeneration, Outcome: adapterprotocol.OutcomeCompleted,
				ResultJSON: `{"message":"Synthetic proposal","patch":{"summary":"Rename selected","ops":[{"op":"setTitle","title":"Approved title"}]}}`}, nil
		})
	}()
	response, err := transfer.ExchangeSelected(t.Context(), "Suggest a title.", "personal", "selected", 1, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	operator, ok := a.Broker.LiveViewChanges()
	if !ok {
		t.Fatal("missing operator")
	}
	proposal, err := operator.Propose(t.Context(), response.RequestID, "personal", "selected", 1)
	if err != nil {
		t.Fatal(err)
	}
	return h, proposal
}

func TestViewDecisionDefaultsUnavailable(t *testing.T) {
	for _, fixture := range []bool{false, true} {
		t.Run(map[bool]string{true: "fixture", false: "live"}[fixture], func(t *testing.T) {
			h := newLiveHarness(t)
			if fixture {
				h = newHarness(t)
			}
			h.pair()
			var state app.LiveViewDecisionState
			decodeBody(t, h.do("GET", "/v1/admin/view-proposals", nil, nil), &state)
			if state.Available || len(state.Proposals) != 0 || state.Reason == "" {
				t.Fatal("unconfigured profile offered live authority")
			}
			resp := h.do("POST", "/v1/admin/view-proposals/forged/decide",
				map[string]any{"digest": strings.Repeat("a", 64), "approve": true}, nil)
			defer resp.Body.Close()
			if resp.StatusCode != 503 {
				t.Fatalf("unavailable decision: %d", resp.StatusCode)
			}
		})
	}
}

func TestViewDecisionAuthenticationAndClosedInput(t *testing.T) {
	h, p := newViewDecisionHarness(t)
	path := "/v1/admin/view-proposals/" + p.ID + "/decide"
	body := map[string]any{"digest": p.Digest, "approve": true}
	for _, method := range []string{"GET", "POST"} {
		endpoint := path
		if method == "GET" {
			endpoint = "/v1/admin/view-proposals"
		}
		r := h.do(method, endpoint, body, nil)
		r.Body.Close()
		if r.StatusCode != 401 {
			t.Fatalf("unpaired %s: %d", method, r.StatusCode)
		}
	}
	h.pair()
	for _, tc := range []struct {
		name string
		body any
		mod  func(*http.Request)
		code int
	}{
		{"csrf", body, func(r *http.Request) { r.Header.Del("X-CAD-CSRF") }, 403},
		{"origin", body, func(r *http.Request) { r.Header.Set("Origin", "https://evil.invalid") }, 403},
		{"content-type", body, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415},
		{"missing-choice", map[string]any{"digest": p.Digest}, nil, 422},
		{"patch-bytes", map[string]any{"digest": p.Digest, "approve": true, "patch": p.Patch}, nil, 422},
		{"saved-consent", map[string]any{"digest": p.Digest, "approve": true, "choice": "session"}, nil, 422},
		{"wrong-digest", map[string]any{"digest": strings.Repeat("a", 64), "approve": true}, nil, 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := h.do("POST", path, tc.body, tc.mod)
			r.Body.Close()
			if r.StatusCode != tc.code {
				t.Fatalf("status %d, want %d", r.StatusCode, tc.code)
			}
		})
	}
	current, _ := h.app.Views.Get("personal", "selected")
	if current.Revision != 1 {
		t.Fatal("invalid input mutated the view")
	}
}

func TestViewDecisionOneShotAndDurableAudit(t *testing.T) {
	for _, approve := range []bool{true, false} {
		t.Run(map[bool]string{true: "approve", false: "reject"}[approve], func(t *testing.T) {
			h, p := newViewDecisionHarness(t)
			h.pair()
			var state app.LiveViewDecisionState
			decodeBody(t, h.do("GET", "/v1/admin/view-proposals", nil, nil), &state)
			if !state.Available || len(state.Proposals) != 1 || state.Proposals[0].Digest != p.Digest {
				t.Fatal("broker-owned proposal not listed")
			}
			path := "/v1/admin/view-proposals/" + p.ID + "/decide"
			body := map[string]any{"digest": p.Digest, "approve": approve}
			var result map[string]any
			decodeBody(t, h.do("POST", path, body, nil), &result)
			want := "rejected"
			if approve {
				want = "applied"
			}
			if result["outcome"] != want || result["retryable"] != false || (!approve && result["view"] != nil) {
				t.Fatalf("decision shape %v", result)
			}
			replay := h.do("POST", path, body, nil)
			replay.Body.Close()
			if replay.StatusCode != 409 {
				t.Fatal("decision replay succeeded")
			}
			decodeBody(t, h.do("GET", "/v1/admin/view-proposals", nil, nil), &state)
			if len(state.Proposals) != 0 {
				t.Fatal("consumed proposal still pending")
			}
			kind, outcome := "view.patch.rejected", "not-applied"
			if approve {
				kind, outcome = "view.patch.outcome", "applied"
			}
			records, err := h.app.Store.LoadAudit()
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, raw := range records {
				var r audit.Record
				if err := json.Unmarshal(raw, &r); err != nil {
					t.Fatal(err)
				}
				if r.Kind == kind && r.ActionID == p.ID && r.Outcome == outcome {
					found = true
				}
			}
			if !found {
				t.Fatal("decision has no durable correlated audit")
			}
		})
	}
}

func TestViewDecisionConflictAndFailedAuditNeverReturnSuccess(t *testing.T) {
	for _, failure := range []string{"revision", "audit", "revoked", "binding", "hook-changed"} {
		t.Run(failure, func(t *testing.T) {
			h, p := newViewDecisionHarness(t)
			h.pair()
			switch failure {
			case "revision":
				title := "Concurrent"
				_, err := h.app.Views.Patch("operator", &view.PatchRequest{WorkspaceID: "personal", ViewID: "selected", BaseRevision: 1,
					Ops: []view.Op{{Op: "setTitle", Title: &title}}})
				if err != nil {
					t.Fatal(err)
				}
			case "audit":
				_ = h.app.Store.Close()
			case "revoked":
				if err := h.app.Broker.RevokeProcessor(p.GrantID); err != nil {
					t.Fatal(err)
				}
			case "binding":
				h.app.Views, _ = view.NewService(h.app.Store, decisionSources{}, []string{"personal"})
			case "hook-changed":
				h.app.Hooks.Add(hooks.Hook{ID: "view-check", Required: true, Approved: false, Operations: []string{broker.ViewPatchOp}},
					func(context.Context, hooks.Request) (string, string) { return hooks.Pass, "" })
			}
			r := h.do("POST", "/v1/admin/view-proposals/"+p.ID+"/decide",
				map[string]any{"digest": p.Digest, "approve": true}, nil)
			defer r.Body.Close()
			var result map[string]any
			if err := json.NewDecoder(r.Body).Decode(&result); err != nil {
				t.Fatal(err)
			}
			if r.StatusCode < 400 || result["view"] != nil || result["outcome"] == "applied" || result["retryable"] != false {
				t.Fatalf("failure returned success: %d %v", r.StatusCode, result)
			}
		})
	}
}
