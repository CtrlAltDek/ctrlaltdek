package broker_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/collect"
	"github.com/ctrlaltdek/ctrlaltdek/internal/fixture"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

const denied = `{"error":"denied"}`

func scopeFor(op string) broker.TransferScope {
	return broker.TransferScope{
		ID: strings.ReplaceAll(op, ".", "-"), Operation: op, Workspaces: []string{"personal"},
		Sources: []string{"advisories", "forge-prs"}, Ceiling: source.Internal, TTL: time.Hour,
		MaxItems: 100, MaxFields: 2048,
		Fields: []string{"structured", "text", "count", "cursor", "error",
			"structured.sources", "structured.sources.id", "structured.sources.title", "structured.sources.kind",
			"structured.items", "structured.items.sourceId", "structured.items.itemId", "structured.items.title",
			"structured.items.kind", "structured.items.status", "structured.items.severity", "structured.items.repo",
			"structured.items.number", "structured.items.ref", "structured.views", "structured.views.id",
			"structured.views.title", "structured.views.revision", "structured.actionId", "structured.acknowledged", "structured.status"},
	}
}

func grantTransfer(t *testing.T, e *env, scope broker.TransferScope) broker.TransferSink {
	t.Helper()
	if err := e.b.GrantFixtureTransfer(scope); err != nil {
		t.Fatal(err)
	}
	return e.b.TransferTo(scope.ID, nil)
}

func checkRelease(t *testing.T, log *audit.Log, payload []byte) audit.Record {
	t.Helper()
	r := log.List(1)[0]
	if r.Kind != "model.transfer" || r.Outcome != "released" || r.Registration == "" || r.ProcessorDigest == "" ||
		r.GrantDigest == "" || r.GrantID == "" || r.TransferState == "" || r.EffectiveDigest == "" || r.PolicyVersion == 0 ||
		r.PayloadLength != len(payload) || r.PayloadDigest != fmt.Sprintf("%x", sha256.Sum256(payload)) || r.DistinctFields == 0 {
		t.Fatalf("missing or incorrect transfer evidence: %+v", r)
	}
	return r
}

func TestCompleteRequestReleasedAfterCommit(t *testing.T) {
	e := setup(t)
	e.refresh()
	s := useSQLite(t, e, store.Config{Mode: store.Memory, Vault: vault.NewFixture()})
	defer s.Close()
	scope := fixture.Org().FixtureRequest.Scope
	sink := grantTransfer(t, e, scope)
	const prompt = "private fixture input"
	var records []audit.Record
	for _, maxOutput := range []int{4096, 4096, 8192} {
		_, _, err := sink.ReleaseRequest(t.Context(), "personal", "", prompt, maxOutput, func(req broker.ModelRequest) {
			if req.Prompt != prompt || req.Model != "fake-v1" || req.Parameters.MaxOutputBytes != maxOutput ||
				req.Count == 0 || req.Count != len(req.Items) || len(req.Sources) == 0 {
				t.Fatal("incomplete model request")
			}
			log, err := audit.Open(s)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(req)
			r := checkRelease(t, log, raw)
			if r.Classification != "internal" || r.DistinctItems != req.Count || r.Registration != e.cfg.Identity.Processor.ID {
				t.Fatalf("wrong registration, classification or count: %+v", r)
			}
			records = append(records, r)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(records) != 3 || records[0].TransferState != records[1].TransferState ||
		records[1].EffectiveDigest == records[2].EffectiveDigest || records[2].DistinctFields != records[1].DistinctFields+1 {
		t.Fatal("parameter change or repeated disclosure accounted incorrectly")
	}
	data, err := s.LoadPolicy("processor-grant")
	if err != nil || len(data) != 1 {
		t.Fatal("missing ledger")
	}
	history, _ := json.Marshal(e.log.List(10))
	if bytes.Contains(history, []byte(prompt)) || bytes.Contains(data[0], []byte(prompt)) {
		t.Fatal("raw prompt in audit or ledger")
	}
}

func TestRequestProjectionIsNotItemFiltering(t *testing.T) {
	for _, missing := range []string{"prompt", "workspaceId", "selected", "model", "parameters.maxOutputBytes",
		"sources.id", "sources.title", "items.title", "count", "columns", "secret", "oversized", "ceiling"} {
		t.Run(missing, func(t *testing.T) {
			e := setup(t)
			e.refresh()
			scope := fixture.Org().FixtureRequest.Scope
			prompt := "fixture"
			switch missing {
			case "secret":
				prompt = "ghp_" + strings.Repeat("Z", 32)
			case "oversized":
				prompt = strings.Repeat("p", 1001)
			case "ceiling":
				scope.Ceiling = source.Public
				scope.Sources = []string{"advisories"}
			default:
				scope.Fields = slices.DeleteFunc(scope.Fields, func(f string) bool { return f == missing })
			}
			sink := grantTransfer(t, e, scope)
			_, _, err := sink.ReleaseRequest(t.Context(), "personal", "", prompt, 4096, func(broker.ModelRequest) {
				t.Fatal("partial or unapproved request released")
			})
			if !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

func TestReadOnlyProfileCannotAcquireFixtureTransfer(t *testing.T) {
	e := setup(t)
	cfg := broker.Config{Audit: e.log, Persist: e.pol, Org: broker.OrgPolicy{Version: 1}}
	b, err := broker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.GrantFixtureTransfer(e.cfg.Org.FixtureRequest.Scope); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("read-only profile admitted processor: %v", err)
	}
	grantTransfer(t, e, scopeFor(broker.SourcesOp))
	if _, err := broker.New(cfg); !errors.Is(err, broker.ErrReadOnly) {
		t.Fatalf("read-only profile accepted a persisted fixture grant: %v", err)
	}
}

func TestProcessorConsentDoesNotFollowRegistration(t *testing.T) {
	for name, change := range map[string]func(*env){
		"registration":   func(e *env) { e.cfg.Identity.Processor.ID = "new-registration" },
		"client":         func(e *env) { e.cfg.Identity.Processor.Client = "another-client" },
		"trust":          func(e *env) { e.cfg.Identity.Processor.TrustProfile = "new-profile" },
		"account":        func(e *env) { e.cfg.Identity.Processor.Account = "another-account" },
		"operator":       func(e *env) { e.cfg.Identity.Principal = "other" },
		"policy-version": func(e *env) { e.cfg.Org.Version++ },
		"policy-deny":    func(e *env) { e.cfg.Org.DenyOperations = []string{broker.SourcesOp} },
		"unregistered":   func(e *env) { delete(e.cfg.Org.Processors, "agent:fake") },
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.refresh()
			scope := scopeFor(broker.SourcesOp)
			sink := grantTransfer(t, e, scope)
			raw := sink.Response(t.Context(), "personal", scope.Operation, []byte("{}"))
			checkRelease(t, e.log, raw)
			change(e)
			e.reload(t)
			if got := e.b.TransferTo(scope.ID, nil).Response(t.Context(), "personal", scope.Operation, []byte("{}")); string(got) != denied {
				t.Fatalf("old consent reused after identity/policy change: %s", got)
			}
			if err := e.b.GrantFixtureTransfer(scope); err == nil {
				t.Fatal("old grant was replaced")
			}
		})
	}
}

func TestResponseEnvelopeAndFixedDenial(t *testing.T) {
	e := setup(t)
	e.refresh()
	s := useSQLite(t, e, store.Config{Mode: store.Memory, Vault: vault.NewFixture()})
	defer s.Close()
	views, err := view.NewService(s, e.sched, []string{"personal"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = views.Create("personal", "operator", &view.Input{ID: "release-watch", Title: "Release watch", Lifetime: "persistent",
		Columns: []view.Column{{ID: "advisories", Title: "Updates", Renderer: "feed", Width: "normal", SourceIDs: []string{"advisories"}}}})
	if err != nil {
		t.Fatal(err)
	}
	draft := e.draft(t, "personal")
	action := `{"actionId":"` + draft.ID + `"}`
	for _, tc := range []struct{ op, query, contains string }{
		{broker.SourcesOp, `{}`, `"advisories"`},
		{broker.ItemsOp, `{"sources":["advisories"]}`, `"items"`},
		{broker.ViewsOp, `{}`, `"release-watch"`},
		{broker.ViewOp, `{"viewId":"release-watch"}`, `"revision":1`},
		{broker.StatusOp, action, `"status":"pending"`},
		{broker.AckOp, action, `"acknowledged":true`},
		{broker.ValidationOp, `{}`, `"error":"invalid_request"`},
		{broker.ErrorOp, `{}`, `"error":"unavailable"`},
	} {
		t.Run(tc.op, func(t *testing.T) {
			scope := scopeFor(tc.op)
			sink := e.b.TransferTo(scope.ID, views)
			if got := sink.Response(t.Context(), "personal", tc.op, []byte(tc.query)); string(got) != denied {
				t.Fatalf("ungranted: %s", got)
			}
			grantTransfer(t, e, scope)
			raw := sink.Response(t.Context(), "personal", tc.op, []byte(tc.query))
			if !strings.Contains(string(raw), tc.contains) || !bytes.Contains(raw, []byte(`"text"`)) {
				t.Fatalf("authorized response: %s", raw)
			}
			checkRelease(t, e.log, raw)
			for _, bad := range []string{`{"detail":"private-error"}`, `{"id":"private-error"}`, `{"x":`, strings.Repeat("x", 4097)} {
				if raw := sink.Response(t.Context(), "personal", tc.op, []byte(bad)); string(raw) != denied {
					t.Fatalf("validation leaked: %s", raw)
				}
			}
			if err := e.b.RevokeProcessor(scope.ID); err != nil {
				t.Fatal(err)
			}
			if raw := sink.Response(t.Context(), "personal", tc.op, []byte(tc.query)); string(raw) != denied {
				t.Fatalf("revoked grant: %s", raw)
			}
		})
	}
	if len(e.b.Actions()) != 1 || len(e.w.Effects()) != 0 {
		t.Fatal("response path modified proposal state")
	}
}

func TestUnregisteredProcessorGetsFixedDenialOnEveryPath(t *testing.T) {
	e := setup(t)
	e.refresh()
	a := e.draft(t, "personal")
	cases := map[string]string{
		broker.SourcesOp: `{}`, broker.ItemsOp: `{"sources":["advisories"],"search":"no-match"}`,
		broker.ViewsOp: `{}`, broker.ViewOp: `{"viewId":"release-watch"}`,
		broker.StatusOp: `{"actionId":"` + a.ID + `"}`, broker.AckOp: `{"actionId":"` + a.ID + `"}`,
		broker.ValidationOp: `{}`, broker.ErrorOp: `{}`,
	}
	for op := range cases {
		grantTransfer(t, e, scopeFor(op))
	}
	delete(e.cfg.Org.Processors, "agent:fake")
	e.reload(t)
	for op, query := range cases {
		sink := e.b.TransferTo(scopeFor(op).ID, nil)
		if got := sink.Response(t.Context(), "personal", op, []byte(query)); string(got) != denied {
			t.Errorf("%s leaked: %s", op, got)
		}
	}
	if _, err := e.b.AgentProposals().ProposePublish(t.Context(), "personal", &broker.PublishIntent{
		Common: broker.Common{ConnectionID: "discord-fixture"}, ChannelID: "fx-releases", Text: "x",
	}); err == nil || len(e.b.Actions()) != 1 || len(e.w.Effects()) != 0 {
		t.Fatal("unregistered caller created a proposal")
	}
	for _, r := range e.log.List(100) {
		if r.Kind == "model.transfer" {
			t.Fatal("unregistered processor recorded a release")
		}
	}
}

func TestExpiryAndRevocationSurviveFixtureBootstrap(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(fmt.Sprint(revoke), func(t *testing.T) {
			e := setup(t)
			e.refresh()
			f := e.cfg.Org.FixtureRequest
			e.cfg.Identity.ControlClient = f.ControlClient
			e.cfg.Identity.Processor = f.Processor
			e.reload(t)
			sink := e.b.AgentProposals().FixtureRequests(nil, e.sched, e.log)
			if _, _, err := sink.ReleaseRequest(t.Context(), "personal", "", "first", 2048, func(broker.ModelRequest) {}); err != nil {
				t.Fatal(err)
			}
			if revoke {
				if err := e.b.RevokeProcessor(f.Scope.ID); err != nil {
					t.Fatal(err)
				}
			}
			e.reload(t)
			if !revoke {
				e.b.SetClock(func() time.Time { return time.Now().Add(25 * time.Hour) })
			}
			sink = e.b.AgentProposals().FixtureRequests(nil, e.sched, e.log)
			_, _, err := sink.ReleaseRequest(t.Context(), "personal", "", "second", 2048, func(broker.ModelRequest) {
				t.Fatal("bootstrap renewed an invalid grant")
			})
			if !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatalf("expected a fixed denial, got %v", err)
			}
		})
	}
}

func TestOversizedResponseAndLedgerRollback(t *testing.T) {
	e := setup(t)
	e.refresh()
	scope := scopeFor(broker.ItemsOp)
	sink := grantTransfer(t, e, scope)
	prior := e.pol.recs["processor-grant"][scope.ID]
	d, _ := e.sched.Descriptor("advisories")
	snap := collect.Snapshot{}
	for i := range 25 {
		it := source.Item{ID: fmt.Sprintf("big-%d", i), Title: "item", Repo: "r", Kind: "advisory", Provenance: source.Provenance{Method: "fixture", Collector: "fixture"}}
		it.Normalise(d)
		it.Title = strings.Repeat("界", 1900)
		it.UpdatedAt = time.Unix(2000000000, 0)
		it.Provenance.ContentDigest = it.Digest()
		snap.Items = append(snap.Items, it)
	}
	e.sched.Seed(d.ID, snap)
	if raw := sink.Response(t.Context(), "personal", scope.Operation, []byte(`{"sources":["advisories"]}`)); string(raw) != denied {
		t.Fatal("oversized response released")
	}
	raw := sink.Response(t.Context(), "personal", scope.Operation, []byte(`{"sources":["forge-prs"]}`))
	checkRelease(t, e.log, raw)
	e.pol.recs["processor-grant"][scope.ID] = prior
	if _, err := broker.New(e.cfg); err == nil {
		t.Fatal("replayed counter was accepted against newer release evidence")
	}
}

func TestDerivedCountsInheritEveryContributor(t *testing.T) {
	e := setup(t)
	e.refresh()
	scope := scopeFor(broker.ItemsOp)
	scope.Ceiling = source.Public
	sink := grantTransfer(t, e, scope)
	noMatch := `{"sources":["advisories"],"search":"absent-fixture-value"}`
	got := sink.Response(t.Context(), "personal", scope.Operation, []byte(noMatch))
	if !bytes.Contains(got, []byte(`"count":0`)) {
		t.Fatalf("authorized zero result: %s", got)
	}
	checkRelease(t, e.log, got)
	for _, query := range []string{
		`{"sources":["advisories","forge-prs"],"search":"absent-fixture-value"}`,
		`{"sources":["forge-prs"],"cursor":1000}`,
		`{"sources":["threat-model"]}`, `{"sources":["missing"]}`,
		`{"sources":["advisories"],"search":"a","Search":"b"}`,
		`{"sources":["advisories"],"classification":"public"}`,
	} {
		if raw := sink.Response(t.Context(), "personal", scope.Operation, []byte(query)); string(raw) != denied {
			t.Fatalf("disclosed derived data: %s", raw)
		}
	}
	scope.ID = "no-title"
	scope.Fields = slices.DeleteFunc(scope.Fields, func(f string) bool { return f == "structured.items.title" })
	sink = grantTransfer(t, e, scope)
	if raw := sink.Response(t.Context(), "personal", scope.Operation, []byte(noMatch)); string(raw) != denied {
		t.Fatalf("queried ungranted title: %s", raw)
	}
}

func TestRevocationDuringTransferCheck(t *testing.T) {
	e := setup(t)
	e.refresh()
	scope := scopeFor(broker.SourcesOp)
	sink := grantTransfer(t, e, scope)
	e.hk.Add(hooks.Hook{ID: "revoke", Operations: []string{"model.transfer"}, Required: true, Approved: true, Simulated: true},
		func(_ context.Context, _ hooks.Request) (string, string) {
			if err := e.b.RevokeProcessor(scope.ID); err != nil {
				t.Error(err)
			}
			return hooks.Pass, ""
		})
	if raw := sink.Response(t.Context(), "personal", scope.Operation, []byte("{}")); string(raw) != denied {
		t.Fatalf("released after revocation: %s", raw)
	}
	e.reload(t)
	for _, r := range e.log.List(20) {
		if r.Kind == "model.transfer" {
			t.Fatal("recorded a release")
		}
	}
	if err := e.b.GrantFixtureTransfer(scope); err == nil {
		t.Fatal("revocation was not durable")
	}
}

func seedPage(e *env) {
	e.refresh()
	desc, _ := e.sched.Descriptor("advisories")
	var snap collect.Snapshot
	for i := range 32 {
		key := fmt.Sprintf("fixture-entry-%02d", i)
		it := source.Item{ID: key, Title: key, Kind: "advisory", UpdatedAt: time.Unix(2000000000-int64(i), 0),
			Provenance: source.Provenance{Collector: "fixture", Method: "fixture"}}
		it.Normalise(desc)
		snap.Items = append(snap.Items, it)
	}
	e.sched.Seed(desc.ID, snap)
}

func TestCumulativeBudgetConcurrentAndRestart(t *testing.T) {
	e := setup(t)
	seedPage(e)
	cfg := store.Config{Mode: store.Disk, Dir: filepath.Join(t.TempDir(), "rt"), Vault: vault.NewFixture()}
	s := useSQLite(t, e, cfg)
	scope := scopeFor(broker.ItemsOp)
	scope.MaxItems = 3
	sink := grantTransfer(t, e, scope)
	query := func(i int) []byte {
		return []byte(fmt.Sprintf(`{"sources":["advisories"],"search":"fixture-entry-%02d"}`, i))
	}
	var wg sync.WaitGroup
	results := make([]bool, 16)
	for i := range results {
		wg.Go(func() {
			raw := sink.Response(t.Context(), "personal", scope.Operation, query(i))
			results[i] = string(raw) != denied
			if results[i] && !bytes.Contains(raw, []byte(`"count":1`)) {
				t.Errorf("unexpected response: %s", raw)
			}
		})
	}
	wg.Wait()
	released := 0
	for _, got := range results {
		if got {
			released++
		}
	}
	if released != 3 {
		t.Fatalf("three-item budget released %d", released)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = useSQLite(t, e, cfg)
	defer s.Close()
	sink = e.b.TransferTo(scope.ID, nil)
	for i, seen := range results {
		raw := sink.Response(t.Context(), "personal", scope.Operation, query(i))
		if (string(raw) != denied) != seen {
			t.Fatalf("restart reset budget or charged repeat %d", i)
		}
		if seen && checkRelease(t, e.log, raw).DistinctItems != 3 {
			t.Fatal("wrong cumulative count")
		}
	}
}

func TestCursorProjectionAndFieldBudget(t *testing.T) {
	e := setup(t)
	seedPage(e)
	scope := scopeFor(broker.ItemsOp)
	query := []byte(`{"sources":["advisories"],"search":"fixture-entry"}`)
	sink := grantTransfer(t, e, scope)
	raw := sink.Response(t.Context(), "personal", scope.Operation, query)
	if !bytes.Contains(raw, []byte(`"cursor":25`)) || !bytes.Contains(raw, []byte(`"count":32`)) {
		t.Fatalf("expected bounded first page, got %s", raw)
	}
	record := checkRelease(t, e.log, raw)
	if record.DistinctItems != 32 {
		t.Fatal("total failed to account for off-page contributors")
	}
	scope.MaxFields = record.DistinctFields
	scope.ID = "field-limited"
	sink = grantTransfer(t, e, scope)
	if got := sink.Response(t.Context(), "personal", scope.Operation, query); !bytes.Equal(raw, got) {
		t.Fatal("exact budget denied")
	}
	if got := sink.Response(t.Context(), "personal", scope.Operation, []byte(`{"sources":["advisories"],"search":"fixture-entry","cursor":25}`)); string(got) != denied {
		t.Fatal("next page bypassed cumulative field limit")
	}
	scope.ID = "no-cursor"
	scope.Fields = slices.DeleteFunc(scope.Fields, func(f string) bool { return f == "cursor" })
	if got := grantTransfer(t, e, scope).Response(t.Context(), "personal", scope.Operation, query); string(got) != denied {
		t.Fatal("ungrounded cursor escaped")
	}
}

func TestReleaseFailureWithholdsResponse(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprint(committed), func(t *testing.T) {
			e := setup(t)
			e.refresh()
			s := useSQLite(t, e, store.Config{Mode: store.Memory, Vault: vault.NewFixture()})
			defer s.Close()
			scope := scopeFor(broker.SourcesOp)
			grantTransfer(t, e, scope)
			e.cfg.Persist = &interruptedStore{s, "model.transfer", committed}
			e.reload(t)
			sink := e.b.TransferTo(scope.ID, nil)
			if raw := sink.Response(t.Context(), "personal", scope.Operation, []byte("{}")); string(raw) != denied || e.log.Verify() == nil {
				t.Fatal("unconfirmed write permitted disclosure")
			}
			e.cfg.Persist = s
			e.reload(t)
			last := e.log.List(1)[0]
			if (last.DistinctFields > 0) != committed || (last.Outcome == "released") != committed {
				t.Fatalf("ledger and audit diverged: %+v", last)
			}
		})
	}
}

type liveSourceItems struct {
	desc  source.Descriptor
	items []source.Item
}

func (l *liveSourceItems) Item(sourceID, itemID string) (source.Item, bool) {
	if sourceID != l.desc.ID {
		return source.Item{}, false
	}
	for _, it := range l.items {
		if it.ID == itemID {
			return it, true
		}
	}
	return source.Item{}, false
}

func (l *liveSourceItems) Descriptor(id string) (source.Descriptor, bool) {
	return l.desc, id == l.desc.ID
}

func (l *liveSourceItems) Snapshot() ([]source.Descriptor, []source.State, map[string][]source.Item) {
	return []source.Descriptor{l.desc}, nil, map[string][]source.Item{l.desc.ID: slices.Clone(l.items)}
}

func liveTransferConfig(items *liveSourceItems) broker.Config {
	operator := string(profile.LocalOperator)
	scope := broker.TransferScope{
		ID: "copilot-auto-consent", Operation: broker.ModelRequestOp,
		Workspaces: []string{"live-workspace"}, Sources: []string{items.desc.ID},
		Ceiling: source.Internal, TTL: time.Hour, MaxItems: 100, MaxFields: 2048,
		Fields: []string{
			"protocolVersion", "provider", "modelPolicy", "parameters", "parameters.maxOutputBytes",
			"prompt", "responseFormat", "workspaceId", "sources", "sources.id", "sources.title", "sources.kind",
			"items", "items.sourceId", "items.itemId", "items.kind", "items.title", "items.status",
			"items.severity", "items.repo", "items.number", "items.ref", "count",
		},
	}
	cfg := broker.Config{
		Connections: []broker.Connection{{ID: "github-read", Provider: "github", Mode: broker.ModeReadOnly,
			ReadOps: []string{"forge.prs"}, Targets: []string{"repo:fixture/live"}, Simulated: false}},
		Org:   broker.OrgPolicy{Version: 1, Processors: map[string]source.Classification{"copilot-adapter-a": source.Internal}},
		Hooks: hooks.NewRegistry(), Items: items, Persist: &memPolicy{}, Simulated: false,
	}
	cfg.Audit, _ = audit.Open(cfg.Persist)
	cfg.LiveTransfer = &broker.LiveTransferConfig{
		Installation: "live-installation", ControlClient: "trusted-control",
		Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto,
		Processor: broker.LiveProcessorIdentity{
			Registration: "copilot-adapter-a", Provider: broker.CopilotProvider, Host: "trusted-adapter-host",
			Client: "copilot-sdk", Principal: "operator-account", Account: "copilot-account",
			Workspace: "live-workspace", TrustProfile: "opaque-native-v1", HandlingPolicy: "no-retention",
			Evidence: "operator-asserted",
		},
		Scope: scope,
		Consent: broker.LiveTransferConsent{
			ID: "consent-live-1", ApprovedBy: operator, Provider: broker.CopilotProvider,
			ModelPolicy: broker.ModelPolicyAuto, Purpose: "synthetic broker contract test",
			ApprovedAt: time.Now().UTC(), AllowUnknownDownstream: true, AcceptOpaqueNativeTraffic: true,
		},
		MaxOutputBytes: 4096, MaxReleases: 1,
	}
	return cfg
}

func newLiveBroker(t *testing.T, cfg broker.Config) *broker.Broker {
	t.Helper()
	log, err := audit.Open(cfg.Persist)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit = log
	b, err := broker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func liveAudit(t *testing.T, cfg broker.Config) *audit.Log {
	t.Helper()
	log, err := audit.Open(cfg.Persist)
	if err != nil {
		t.Fatal(err)
	}
	return log
}

func liveItems() *liveSourceItems {
	desc := source.Descriptor{ID: "live-issues", Title: "Live issues", Kind: source.KindForge,
		Provider: "github", ConnectionID: "github-read", Classification: source.Internal, Simulated: false}
	it := source.Item{ID: "issue-1", Kind: "pr", Title: "Review this change", Repo: "fixture/live",
		Provenance: source.Provenance{Method: "http", Collector: "github-read"}}
	it.Normalise(desc)
	return &liveSourceItems{desc: desc, items: []source.Item{it}}
}

func TestCopilotAutoAcceptsDigitLedInstallation(t *testing.T) {
	cfg := liveTransferConfig(liveItems())
	cfg.LiveTransfer.Installation = "0123456789abcdef01234567"
	b := newLiveBroker(t, cfg)
	if _, ok := b.CopilotAutoTransfer(); !ok {
		t.Fatal("valid installation ID rejected")
	}
}

func TestCopilotAutoProjectionIsBrokerBoundAndDurablyAudited(t *testing.T) {
	items := liveItems()
	cfg := liveTransferConfig(items)
	var hookDestination string
	cfg.Hooks = hooks.NewRegistry()
	cfg.Hooks.Add(hooks.Hook{ID: "copilot-guard", Operations: []string{"model.transfer"}, Required: true, Approved: true},
		func(_ context.Context, req hooks.Request) (string, string) {
			hookDestination = req.Destination
			return hooks.Pass, ""
		})
	b := newLiveBroker(t, cfg)
	adapter, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("explicit trusted consent did not create the broker adapter handoff")
	}
	if got := b.TransferTo("copilot-auto-consent", nil).Response(t.Context(), "live-workspace", broker.ModelRequestOp, []byte("{}")); string(got) != denied {
		t.Fatal("generic fixture transfer path exposed live consent")
	}
	if got := b.AgentProposals().FixtureRequests(nil, items, liveAudit(t, cfg)).Response(t.Context(), "live-workspace", broker.ModelRequestOp, []byte("{}")); string(got) != denied {
		t.Fatal("fixture runner obtained live transfer authority")
	}
	called := false
	const prompt = "Summarize the approved live issue."
	if err := adapter.Release(t.Context(), prompt, func(req broker.CopilotAutoRequest) {
		called = true
		if req.ProtocolVersion != 1 || req.Provider != broker.CopilotProvider ||
			req.ModelPolicy != broker.ModelPolicyAuto || req.Parameters.MaxOutputBytes != 4096 ||
			req.WorkspaceID != "live-workspace" || req.Prompt != prompt || req.Count != 1 ||
			len(req.Sources) != 1 || req.Sources[0].ID != items.desc.ID ||
			len(req.Items) != 1 || req.Items[0].ItemID != "issue-1" {
			t.Fatalf("unexpected broker projection: %+v", req)
		}
		raw, _ := json.Marshal(req)
		r := liveAudit(t, cfg).List(1)[0]
		if r.Kind != "model.transfer" || r.Simulated || r.Destination != broker.CopilotProvider ||
			r.Decision != broker.ModelPolicyAuto || r.Outcome != "released" ||
			r.Registration != "copilot-adapter-a" || r.GrantID != "copilot-auto-consent" ||
			r.GrantDigest == "" || r.TransferState == "" || r.EffectiveDigest == "" ||
			r.PayloadLength != len(raw) || r.PayloadDigest != fmt.Sprintf("%x", sha256.Sum256(raw)) ||
			r.Classification != string(source.Internal) ||
			!slices.Contains(r.Reasons, "unknown downstream explicitly accepted") ||
			!slices.Contains(r.Reasons, "opaque provider traffic explicitly accepted") {
			t.Fatalf("incomplete live transfer audit: %+v", r)
		}
		ledger, err := cfg.Persist.LoadPolicy("processor-grant")
		history, _ := json.Marshal(liveAudit(t, cfg).List(10))
		if err != nil || len(ledger) != 1 || bytes.Contains(history, []byte(prompt)) ||
			bytes.Contains(ledger[0], []byte(prompt)) {
			t.Fatal("live payload was not durably audited without storing plaintext")
		}
	}); err != nil {
		t.Fatal(err)
	}
	if !called || hookDestination != broker.CopilotProvider || liveAudit(t, cfg).Verify() != nil {
		t.Fatal("projection was not handed off after a valid audit commit")
	}
	if _, ok := b.CopilotAutoTransfer(); ok {
		t.Fatal("single-release consent was not consumed")
	}

	reopened := newLiveBroker(t, cfg)
	if _, ok := reopened.CopilotAutoTransfer(); ok {
		t.Fatal("broker reinitialization reset the durable release limit")
	}
	fixtureCfg := setup(t).cfg
	fixtureCfg.Persist = cfg.Persist
	fixtureCfg.Audit = liveAudit(t, cfg)
	if _, err := broker.New(fixtureCfg); !errors.Is(err, broker.ErrReadOnly) {
		t.Fatalf("fixture profile loaded live transfer state: %v", err)
	}
}

func TestCopilotAutoFailsClosedWithoutConsentOrOnPolicyDenial(t *testing.T) {
	items := liveItems()
	cfg := liveTransferConfig(items)
	cfg.LiveTransfer = nil
	cfg.Org.Processors = nil
	b := newLiveBroker(t, cfg)
	if _, ok := b.CopilotAutoTransfer(); ok {
		t.Fatal("read-only profile acquired live transfer authority without trusted consent")
	}
	if err := b.GrantFixtureTransfer(liveTransferConfig(items).LiveTransfer.Scope); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("live read-only profile acquired fixture authority: %v", err)
	}

	cfg = liveTransferConfig(items)
	cfg.Org.DenyOperations = []string{"model.transfer"}
	b = newLiveBroker(t, cfg)
	if _, ok := b.CopilotAutoTransfer(); ok {
		t.Fatal("current organization deny was overridden by saved consent")
	}
	if len(liveAudit(t, cfg).List(10)) != 0 {
		t.Fatal("denied policy created a transfer grant")
	}
}

func TestLiveTrialDisabledWithoutMutatingExistingGrants(t *testing.T) {
	cfg := liveTransferConfig(liveItems())
	_ = newLiveBroker(t, cfg)
	before, err := cfg.Persist.LoadPolicy("processor-grant")
	if err != nil || len(before) != 1 {
		t.Fatal("expected existing processor grant")
	}
	auditBefore := len(liveAudit(t, cfg).List(100))
	const attempts = 8
	results := make(chan error, attempts)
	for i := 0; i < attempts; i++ {
		go func(i int) {
			local := cfg
			trial := *cfg.LiveTransfer
			trial.Scope = cfg.LiveTransfer.Scope
			trial.Scope.ID = fmt.Sprintf("replacement-%d", i)
			trial.LiveTrial = true
			local.LiveTransfer = &trial
			_, err := broker.New(local)
			results <- err
		}(i)
	}
	for i := 0; i < attempts; i++ {
		if err := <-results; !errors.Is(err, broker.ErrReadOnly) {
			t.Fatalf("disabled trial accepted: %v", err)
		}
	}
	after, err := cfg.Persist.LoadPolicy("processor-grant")
	if err != nil || len(after) != 1 || !bytes.Equal(before[0], after[0]) ||
		len(liveAudit(t, cfg).List(100)) != auditBefore {
		t.Fatal("rejected trial changed existing grant or audit state")
	}
}

func TestCopilotAutoRequiresUnknownProcessorConsentAndCompleteProjection(t *testing.T) {
	for name, change := range map[string]func(*broker.Config){
		"unknown downstream": func(c *broker.Config) { c.LiveTransfer.Consent.AllowUnknownDownstream = false },
		"opaque traffic":     func(c *broker.Config) { c.LiveTransfer.Consent.AcceptOpaqueNativeTraffic = false },
		"provider mismatch":  func(c *broker.Config) { c.LiveTransfer.Consent.Provider = "other-provider" },
		"policy mismatch":    func(c *broker.Config) { c.LiveTransfer.ModelPolicy = "fixed-model" },
		"unknown identity":   func(c *broker.Config) { c.LiveTransfer.Processor.Evidence = "unknown" },
		"trial entrypoint":   func(c *broker.Config) { c.LiveTransfer.LiveTrial = true },
		"product limit":      func(c *broker.Config) { c.LiveTransfer.LiveTrial = false; c.LiveTransfer.MaxReleases = 10001 },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := liveTransferConfig(liveItems())
			change(&cfg)
			if _, err := broker.New(cfg); !errors.Is(err, broker.ErrReadOnly) {
				t.Fatalf("invalid trusted authority accepted: %v", err)
			}
		})
	}

	items := liveItems()
	cfg := liveTransferConfig(items)
	cfg.LiveTransfer.Scope.Fields = slices.DeleteFunc(cfg.LiveTransfer.Scope.Fields, func(field string) bool {
		return field == "modelPolicy"
	})
	b := newLiveBroker(t, cfg)
	adapter, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("valid consent was not bound")
	}
	called := false
	err := adapter.Release(t.Context(), "Summarize this.", func(broker.CopilotAutoRequest) { called = true })
	if !errors.Is(err, broker.ErrTransferDenied) || called {
		t.Fatalf("incomplete projection escaped scope: called=%v err=%v", called, err)
	}
	for _, r := range liveAudit(t, cfg).List(10) {
		if r.Kind == "model.transfer" {
			t.Fatal("denied projection acquired a release audit record")
		}
	}
}

func TestCopilotAutoRevocationAndIdentityChangesInvalidateConsent(t *testing.T) {
	for _, change := range []string{"revoke", "registration", "account", "policy", "remove-config"} {
		t.Run(change, func(t *testing.T) {
			items := liveItems()
			cfg := liveTransferConfig(items)
			original := cfg
			originalLive := *cfg.LiveTransfer
			original.LiveTransfer = &originalLive
			b := newLiveBroker(t, cfg)
			if _, ok := b.CopilotAutoTransfer(); !ok {
				t.Fatal("missing initial adapter handoff")
			}
			if change == "revoke" {
				if err := b.RevokeProcessor(cfg.LiveTransfer.Scope.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				switch change {
				case "registration":
					cfg.LiveTransfer.Processor.Registration = "copilot-adapter-b"
					cfg.Org.Processors = map[string]source.Classification{"copilot-adapter-b": source.Internal}
				case "account":
					cfg.LiveTransfer.Processor.Account = "different-account"
				case "policy":
					cfg.Org.Version++
				case "remove-config":
					cfg.LiveTransfer = nil
					cfg.Org.Processors = nil
				}
			}
			reopened := newLiveBroker(t, cfg)
			if _, ok := reopened.CopilotAutoTransfer(); ok {
				t.Fatal("revoked or changed identity/policy reused persisted consent")
			}
			if change == "revoke" {
				found := false
				for _, r := range liveAudit(t, cfg).List(10) {
					if r.Kind == "processor.revoked" && r.GrantID == "copilot-auto-consent" && !r.Simulated {
						found = true
					}
				}
				if !found {
					t.Fatal("revocation was not durably audited")
				}
			} else {
				found := false
				for _, r := range liveAudit(t, cfg).List(10) {
					if r.Kind == "processor.invalidated" && r.GrantID == "copilot-auto-consent" && !r.Simulated {
						found = true
					}
				}
				if !found {
					t.Fatal("identity or policy invalidation was not durably audited")
				}
				reverted := newLiveBroker(t, original)
				if _, ok := reverted.CopilotAutoTransfer(); ok {
					t.Fatal("restoring prior configuration revived invalidated consent")
				}
			}
		})
	}
}

func TestCopilotAutoConsentReductionInvalidatesBeforeFailingStartup(t *testing.T) {
	items := liveItems()
	cfg := liveTransferConfig(items)
	originalLive := *cfg.LiveTransfer
	b := newLiveBroker(t, cfg)
	if _, ok := b.CopilotAutoTransfer(); !ok {
		t.Fatal("missing initial adapter handoff")
	}
	cfg.LiveTransfer.Consent.AllowUnknownDownstream = false
	cfg.Audit = liveAudit(t, cfg)
	if _, err := broker.New(cfg); !errors.Is(err, broker.ErrReadOnly) {
		t.Fatalf("reduced consent unexpectedly initialized a live profile: %v", err)
	}
	cfg.LiveTransfer = &originalLive
	reopened := newLiveBroker(t, cfg)
	if _, ok := reopened.CopilotAutoTransfer(); ok {
		t.Fatal("restoring consent revived the grant after an invalid configuration")
	}
	found := false
	for _, r := range liveAudit(t, cfg).List(10) {
		if r.Kind == "processor.invalidated" && r.GrantID == "copilot-auto-consent" {
			found = true
		}
	}
	if !found {
		t.Fatal("reduced consent did not durably invalidate the prior grant")
	}
}

func TestCopilotAutoRequiresNamedOrgCeiling(t *testing.T) {
	for _, ceiling := range []source.Classification{"", source.Public, "unknown"} {
		t.Run(string(ceiling), func(t *testing.T) {
			cfg := liveTransferConfig(liveItems())
			cfg.Org.Processors = map[string]source.Classification{"other-registration": source.Restricted}
			if ceiling != "" {
				cfg.Org.Processors[cfg.LiveTransfer.Processor.Registration] = ceiling
			}
			if _, err := broker.New(cfg); !errors.Is(err, broker.ErrReadOnly) {
				t.Fatalf("absent or insufficient named processor ceiling accepted: %v", err)
			}
		})
	}
}

func TestCopilotAutoMinimalAndRestrictedPayloads(t *testing.T) {
	for _, minimal := range []bool{true, false} {
		t.Run(fmt.Sprint(minimal), func(t *testing.T) {
			items := liveItems()
			cfg := liveTransferConfig(items)
			cfg.LiveTransfer.MaxReleases = 100
			cfg.LiveTransfer.LiveTrial = false
			if minimal {
				cfg.LiveTransfer.Scope.Sources = nil
			} else {
				cfg.LiveTransfer.Scope.Ceiling = source.Restricted
				cfg.Org.Processors[cfg.LiveTransfer.Processor.Registration] = source.Restricted
				items.desc.Classification = source.Restricted
				items.items[0].Normalise(items.desc)
			}
			b := newLiveBroker(t, cfg)
			a, ok := b.CopilotAutoTransfer()
			if !ok {
				t.Fatal("missing authorized handoff")
			}
			if err := a.Release(t.Context(), "Synthetic request.", func(req broker.CopilotAutoRequest) {
				if minimal && (len(req.Sources) != 0 || len(req.Items) != 0 || req.Count != 0) {
					t.Fatal("zero-source consent disclosed source records")
				}
			}); err != nil {
				t.Fatal(err)
			}
			if !minimal && liveAudit(t, cfg).List(1)[0].Classification != string(source.Restricted) {
				t.Fatal("restricted disclosure not classified in audit")
			}
		})
	}
}

func TestCopilotAutoRemovingOnlyTransferConfigInvalidatesSQLiteConsent(t *testing.T) {
	s, err := store.Open(t.Context(), store.Config{Mode: store.Memory, Vault: vault.NewFixture(),
		Profile: profile.Identity{Installation: "live-installation", Profile: "live-profile",
			Mode: profile.Live, Operator: profile.LocalOperator}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := liveTransferConfig(liveItems())
	cfg.Persist = s
	original := cfg.LiveTransfer
	if _, ok := newLiveBroker(t, cfg).CopilotAutoTransfer(); !ok {
		t.Fatal("missing initial authorized handoff")
	}
	cfg.LiveTransfer = nil
	cfg.Audit = liveAudit(t, cfg)
	if _, err := broker.New(cfg); !errors.Is(err, broker.ErrReadOnly) {
		t.Fatalf("processor-only read-only configuration was not rejected: %v", err)
	}
	records := liveAudit(t, cfg).List(10)
	found := false
	for _, r := range records {
		if r.Kind == "processor.invalidated" && r.GrantID == original.Scope.ID && !r.Simulated {
			found = true
		}
	}
	if !found {
		t.Fatal("rejected startup did not durably audit removed-config invalidation")
	}
	raws, err := s.LoadPolicy("processor-grant")
	var state struct{ Revoked bool }
	if err != nil || len(raws) != 1 || json.Unmarshal(raws[0], &state) != nil || !state.Revoked {
		t.Fatal("rejected startup left its SQLite grant active")
	}
	cfg.LiveTransfer = original
	if _, ok := newLiveBroker(t, cfg).CopilotAutoTransfer(); ok {
		t.Fatal("restoring only LiveTransfer revived invalidated consent")
	}
}

func TestCopilotAutoSQLiteSupersessionRollbackAndReleaseLedger(t *testing.T) {
	storage := store.Config{Mode: store.Memory, Vault: vault.NewFixture(),
		Profile: profile.Identity{Installation: "live-installation", Profile: "live-profile",
			Mode: profile.Live, Operator: profile.LocalOperator}}
	s, err := store.Open(t.Context(), storage)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	open := func(cfg *broker.Config) *store.Store {
		t.Helper()
		cfg.Persist = s
		cfg.Audit = liveAudit(t, *cfg)
		return s
	}
	cfg := liveTransferConfig(liveItems())
	original := *cfg.LiveTransfer
	open(&cfg)
	newLiveBroker(t, cfg)
	cfg.LiveTransfer.Scope.ID = "replacement-scope"
	cfg.LiveTransfer.Consent.ID = "replacement-consent"
	s = open(&cfg)
	b := newLiveBroker(t, cfg)
	a, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("fresh replacement consent rejected")
	}
	if err := a.Release(t.Context(), "Synthetic replacement request.", func(broker.CopilotAutoRequest) {}); err != nil {
		t.Fatal(err)
	}
	s = open(&cfg)
	if _, ok := newLiveBroker(t, cfg).CopilotAutoTransfer(); ok {
		t.Fatal("broker/audit reinitialization against in-memory SQLite reset release debit")
	}
	cfg.LiveTransfer = &original
	if _, ok := newLiveBroker(t, cfg).CopilotAutoTransfer(); ok {
		t.Fatal("new consent and scope IDs allowed rollback revival")
	}
	states, err := s.LoadPolicy("processor-grant")
	if err != nil || len(states) != 2 {
		t.Fatalf("expected both durable grants: %v, count %d", err, len(states))
	}
	for _, raw := range states {
		var state struct{ Revoked bool }
		if json.Unmarshal(raw, &state) != nil || !state.Revoked {
			t.Fatal("superseded grant remained active in SQLite")
		}
	}
	s = open(&cfg)
	if _, ok := newLiveBroker(t, cfg).CopilotAutoTransfer(); ok {
		t.Fatal("broker reinitialization against in-memory SQLite revived invalidated original grant")
	}
}
func TestCopilotAutoHonorsLiveClassificationAndRequiredHooks(t *testing.T) {
	for _, mode := range []string{"classification", "hook"} {
		t.Run(mode, func(t *testing.T) {
			items := liveItems()
			cfg := liveTransferConfig(items)
			if mode == "classification" {
				items.desc.Classification = source.Restricted
				items.items[0].Normalise(items.desc)
				cfg.LiveTransfer.Scope.Ceiling = source.Internal
				if _, err := broker.New(cfg); !errors.Is(err, broker.ErrReadOnly) {
					t.Fatalf("restricted source exceeded the configured ceiling: %v", err)
				}
				return
			} else {
				cfg.Org.RequireHooks = map[string][]string{"model.transfer": {"live-transfer-check"}}
			}
			b := newLiveBroker(t, cfg)
			adapter, ok := b.CopilotAutoTransfer()
			if !ok {
				t.Fatal("missing trusted adapter handoff")
			}
			called := false
			err := adapter.Release(t.Context(), "Summarize approved data.", func(broker.CopilotAutoRequest) { called = true })
			if !errors.Is(err, broker.ErrTransferDenied) || called {
				t.Fatalf("denied transfer escaped: called=%v err=%v", called, err)
			}
			for _, r := range liveAudit(t, cfg).List(10) {
				if r.Kind == "model.transfer" {
					t.Fatal("denied transfer created release evidence")
				}
			}
		})
	}
}

func TestCopilotAutoWithholdsProjectionWhenAuditCommitFails(t *testing.T) {
	items := liveItems()
	cfg := liveTransferConfig(items)
	b := newLiveBroker(t, cfg)
	adapter, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("missing adapter handoff")
	}
	policy := cfg.Persist.(*memPolicy)
	policy.fail = func(r audit.Record) error {
		if r.Kind == "model.transfer" {
			return errUnavailable
		}
		return nil
	}
	called := false
	err := adapter.Release(t.Context(), "Synthetic prompt.", func(broker.CopilotAutoRequest) { called = true })
	if !errors.Is(err, broker.ErrTransferDenied) || called {
		t.Fatalf("uncommitted transfer escaped: called=%v err=%v", called, err)
	}
	for _, r := range liveAudit(t, cfg).List(10) {
		if r.Kind == "model.transfer" {
			t.Fatal("failed commit produced transfer evidence")
		}
	}
}
