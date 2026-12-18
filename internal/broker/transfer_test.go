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
