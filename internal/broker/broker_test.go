package broker_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/collect"
	"github.com/ctrlaltdek/ctrlaltdek/internal/events"
	"github.com/ctrlaltdek/ctrlaltdek/internal/fixture"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

type memPolicy struct {
	audit.MemoryPersister
	mu   sync.Mutex
	recs map[string]map[string]json.RawMessage
	fail func(audit.Record) error
}

func (m *memPolicy) CommitPolicy(r audit.Record, changes []audit.Change) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		if err := m.fail(r); err != nil {
			return err
		}
	}
	for _, c := range changes {
		var version [sha256.Size]byte
		if raw := m.recs[c.Kind][c.ID]; raw != nil {
			version = sha256.Sum256(raw)
		}
		if version != c.Before {
			return errors.New("stale fixture write")
		}
	}
	if _, err := m.AppendAudit(r); err != nil {
		return err
	}
	for _, c := range changes {
		if c.After != nil {
			m.set(c.Kind, c.ID, c.After)
		}
	}
	return nil
}

func (m *memPolicy) PutPolicy(kind, id string, v any) error {
	b, _ := json.Marshal(v)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.set(kind, id, b)
	return nil
}

func (m *memPolicy) set(kind, id string, b json.RawMessage) {
	if m.recs == nil {
		m.recs = map[string]map[string]json.RawMessage{}
	}
	if m.recs[kind] == nil {
		m.recs[kind] = map[string]json.RawMessage{}
	}
	m.recs[kind][id] = b
}

func (m *memPolicy) LoadPolicy(kind string) ([]json.RawMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []json.RawMessage
	for _, v := range m.recs[kind] {
		out = append(out, v)
	}
	return out, nil
}

type env struct {
	cfg   broker.Config
	b     *broker.Broker
	w     *fixture.World
	v     *vault.Fixture
	hk    *hooks.Registry
	log   *audit.Log
	pol   *memPolicy
	sched *collect.Scheduler
}

func setup(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	hub := events.NewHub(1024, 1024)
	w := fixture.NewWorld(42)
	v := vault.NewFixture()
	if err := fixture.SeedCredentials(ctx, v.Set); err != nil {
		t.Fatal(err)
	}
	hk := fixture.Hooks(w)
	hk.Timeout = 100 * time.Millisecond
	pol := &memPolicy{}
	e := &env{w: w, v: v, hk: hk, pol: pol}
	e.sched = collect.NewScheduler(hub, func(source.Descriptor) (bool, string) { return true, "" }, nil)
	e.cfg = broker.Config{Connections: fixture.Connections(), Org: fixture.Org(), Handlers: []broker.Handler{fixture.ApproveHandler{W: w}, fixture.PublishHandler{W: w}},
		Identity: broker.FixtureIdentity{Installation: "fixture-install", Principal: "operator", ControlClient: "browser", Workspaces: []string{"personal", "release-team"},
			Processor: broker.FixtureProcessor{ID: "registration-a", Provider: "fixture", Host: "host-a", Client: "client-a",
				Principal: "agent-a", Account: "account-a", Workspace: "workspace-a", Evidence: "simulated",
				TrustProfile: "trust-a", HandlingPolicy: "policy-a"}},
		Hooks: hk, Vault: v, Items: e.sched, Persist: pol, Hub: hub, Simulated: true}
	e.reload(t)
	return e
}

func (e *env) reload(t *testing.T) {
	t.Helper()
	log, err := audit.Open(e.cfg.Persist)
	if err != nil {
		t.Fatal(err)
	}
	e.log, e.cfg.Audit = log, log
	b, err := broker.New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.b = b
}

func (e *env) refresh() {
	for _, r := range fixture.Sources(e.w, 0, time.Second) {
		if !e.sched.Known(r.Desc.ID) {
			e.sched.Register(r.Desc, r.Collect)
		}
		e.sched.RefreshNow(context.Background(), r.Desc.ID)
	}
}

func (e *env) approve(t *testing.T, repo string, n int) *broker.Action {
	t.Helper()
	p, _ := e.w.PR(repo, n)
	a, err := e.b.ProposeApprove(context.Background(), &broker.ApproveIntent{Common: broker.Common{ConnectionID: "gh-fixture"}, Repo: repo, Number: n, HeadSHA: p.Head})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (e *env) publish(t *testing.T, channel, text string, refs ...broker.DataRef) *broker.Action {
	t.Helper()
	a, err := e.b.ProposePublish(context.Background(), &broker.PublishIntent{Common: broker.Common{ConnectionID: "discord-fixture", DataRefs: refs}, ChannelID: channel, Text: text})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (e *env) decide(t *testing.T, a *broker.Action, choice string, uses int, ttl string) (*broker.Action, error) {
	t.Helper()
	return e.b.Decide(context.Background(), a.ID, broker.DecideRequest{Choice: choice, MaxUses: uses, TTL: ttl, EffectiveDigest: a.Effective.Digest})
}

func check(t *testing.T, a *broker.Action, want string) {
	t.Helper()
	if a.State != want {
		t.Fatalf("state %s, want %s; reasons=%v checks=%+v", a.State, want, a.Reasons, a.Checks)
	}
}

func TestApproveOnceBindsHeadAndCannotReplay(t *testing.T) {
	e := setup(t)
	a := e.approve(t, "fixture-org/evaxis", 7)
	check(t, a, broker.StatePending)
	if !a.Effective.Simulated || a.Effective.TargetRevision == "" {
		t.Fatalf("effective %+v", a.Effective)
	}
	done, err := e.decide(t, a, "once", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	check(t, done, broker.StateSucceeded)
	if !done.Outcome.Simulated || !strings.HasPrefix(done.Outcome.ProviderRequestID, "sim-req-") {
		t.Fatalf("outcome %+v", done.Outcome)
	}
	if _, err := e.decide(t, a, "once", 0, ""); !errors.Is(err, broker.ErrNotPending) {
		t.Fatalf("replayed decision: %v", err)
	}
	if n := len(e.w.Effects()); n != 1 {
		t.Fatalf("effects %d", n)
	}
	if err := e.log.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestChangedHeadRejected(t *testing.T) {
	e := setup(t)
	a := e.approve(t, "fixture-org/evaxis", 7)
	if _, err := e.w.PushToPR("fixture-org/evaxis", 7); err != nil {
		t.Fatal(err)
	}
	got, err := e.decide(t, a, "once", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	check(t, got, broker.StateStale)

	// A proposal carrying an outdated head is stale on arrival.
	old := a.Effective.TargetRevision
	b, err := e.b.ProposeApprove(context.Background(), &broker.ApproveIntent{Common: broker.Common{ConnectionID: "gh-fixture"}, Repo: "fixture-org/evaxis", Number: 7, HeadSHA: old})
	if err != nil {
		t.Fatal(err)
	}
	check(t, b, broker.StateStale)
	if len(e.w.Effects()) != 0 {
		t.Fatal("stale approval reached provider")
	}
}

func TestRequiredHooksFailClosed(t *testing.T) {
	e := setup(t)
	// carl#42 has a failing check: review-policy denies.
	got, _ := e.decide(t, e.approve(t, "fixture-org/carl", 42), "once", 0, "")
	check(t, got, broker.StateBlocked)
	for _, mode := range []string{hooks.Deny, hooks.Timeout, hooks.Unavailable} {
		e.hk.SetMode("secret-scan", mode)
		got, _ := e.decide(t, e.publish(t, "fx-releases", "Release notes"), "once", 0, "")
		check(t, got, broker.StateBlocked)
		found := false
		for _, c := range got.Checks {
			if c.Name == "hook:secret-scan" && c.Status == "fail" && strings.Contains(c.Detail, mode) {
				found = true
			}
		}
		if !found {
			t.Fatalf("mode %s: checks %+v", mode, got.Checks)
		}
	}
	if len(e.w.Effects()) != 0 {
		t.Fatal("blocked action reached provider")
	}
}

func TestSecretPayloadBlocked(t *testing.T) {
	e := setup(t)
	got, _ := e.decide(t, e.publish(t, "fx-releases", "deploy token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"), "once", 0, "")
	check(t, got, broker.StateBlocked)
	for _, r := range e.log.List(50) {
		if strings.Contains(strings.Join(r.Reasons, " "), "ghp_") {
			t.Fatal("secret leaked into audit")
		}
	}
}

func TestMissingVaultFailsClosedThenRecheck(t *testing.T) {
	e := setup(t)
	a := e.publish(t, "fx-releases", "Release 1.0 is out")
	e.v.SetState(vault.StateMissing)
	got, _ := e.decide(t, a, "once", 0, "")
	check(t, got, broker.StateBlocked)
	g := e.b.Grants()[0]
	if g.Uses != 0 {
		t.Fatal("grant consumed by a blocked execution")
	}
	if _, err := e.b.Retry(context.Background(), a.ID); err != nil {
		t.Fatal(err)
	}
	a2, _ := e.b.Action(a.ID)
	check(t, a2, broker.StateBlocked)
	e.v.SetState(vault.StateAvailable)
	a3, err := e.b.Retry(context.Background(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	check(t, a3, broker.StateSucceeded)
	if _, err := e.b.Retry(context.Background(), a.ID); !errors.Is(err, broker.ErrNotRetryable) {
		t.Fatalf("retry after success: %v", err)
	}
}

func TestDestinationModes(t *testing.T) {
	e := setup(t)
	ok := func(id string) bool {
		for _, c := range fixture.Connections() {
			if c.ID == id {
				d := fixture.Sources(e.w, 0, time.Second)[0].Desc
				d.ConnectionID = id
				allowed, _ := e.b.ReadAllowed(d)
				return allowed
			}
		}
		return false
	}
	if !ok("gh-fixture") || !ok("mastodon-fixture") || ok("discord-fixture") || ok("x-fixture") {
		t.Fatal("read capability mismatch for read-write/read-only/write-only/disabled")
	}
	if _, err := e.b.ProposePublish(context.Background(), &broker.PublishIntent{Common: broker.Common{ConnectionID: "mastodon-fixture"}, ChannelID: "fx-releases", Text: "x"}); err == nil {
		t.Fatal("read-only mastodon connection accepted a discord publish")
	}
	e.b.SetConnectionMode("discord-fixture", broker.ModeReadOnly)
	check(t, e.publish(t, "fx-releases", "x"), broker.StateDenied)
	e.b.SetConnectionMode("discord-fixture", broker.ModeDisabled)
	check(t, e.publish(t, "fx-releases", "x"), broker.StateDenied)
}

func TestAudienceLimitAndRetarget(t *testing.T) {
	e := setup(t)
	check(t, e.publish(t, "fx-announcements", "hello"), broker.StateDenied)
	a := e.publish(t, "fx-releases", "hello")
	e.w.SetAudience("fx-releases", 4000, "guild members")
	got, _ := e.decide(t, a, "once", 0, "")
	check(t, got, broker.StateStale)
}

func TestExactGrantReuseLimitAndScope(t *testing.T) {
	e := setup(t)
	first, err := e.decide(t, e.publish(t, "fx-releases", "Nightly is green"), "exact", 2, "24h")
	if err != nil {
		t.Fatal(err)
	}
	check(t, first, broker.StateSucceeded)
	check(t, e.publish(t, "fx-releases", "Nightly is green"), broker.StateSucceeded) // auto, use 2/2
	check(t, e.publish(t, "fx-releases", "Nightly is green"), broker.StatePending)   // limit reached
	check(t, e.publish(t, "fx-releases", "Different text"), broker.StatePending)     // exact payload only
}

func TestScopedGrantRevocation(t *testing.T) {
	e := setup(t)
	first, _ := e.decide(t, e.publish(t, "fx-releases", "one"), "scoped", 5, "8h")
	check(t, first, broker.StateSucceeded)
	auto := e.publish(t, "fx-releases", "two")
	check(t, auto, broker.StateSucceeded)
	if !auto.Decision.Auto {
		t.Fatal("expected auto decision")
	}
	if _, err := e.b.Revoke(first.Decision.GrantID); err != nil {
		t.Fatal(err)
	}
	check(t, e.publish(t, "fx-releases", "three"), broker.StatePending)
	// A policy change prevails over a valid saved grant.
	e2 := setup(t)
	e2.decide(t, e2.publish(t, "fx-releases", "one"), "scoped", 5, "8h")
	e2.b.SetConnectionMode("discord-fixture", broker.ModeDisabled)
	check(t, e2.publish(t, "fx-releases", "two"), broker.StateDenied)
}

// Broker-level port of the inbound spike's saved-grant mutation test.
func TestProposalNeverExecutesEvenWithMatchingSavedGrant(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	in := &broker.PublishIntent{Common: broker.Common{ConnectionID: "discord-fixture"}, ChannelID: "fx-releases", Text: "seed"}
	seed, err := e.b.ProposePublish(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	first, err := e.decide(t, seed, "scoped", 5, "8h")
	if err != nil {
		t.Fatal(err)
	}
	check(t, first, broker.StateSucceeded)
	in.Text = "operator control"
	control, err := e.b.ProposePublish(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	check(t, control, broker.StateSucceeded)
	in.Text = "agent draft"
	receipt, err := e.b.AgentProposals().ProposePublish(ctx, "personal", in)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := e.b.Action(receipt.ID)
	if err != nil {
		t.Fatal(err)
	}
	if proposal.State != broker.StatePending || proposal.Decision != nil || len(e.w.Effects()) != 2 || e.b.Grants()[0].Uses != 2 {
		t.Fatalf("agent proposal: state=%s effects=%d uses=%d; want pending, 2, 2", proposal.State, len(e.w.Effects()), e.b.Grants()[0].Uses)
	}
	done, err := e.decide(t, proposal, "once", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	check(t, done, broker.StateSucceeded)
	if len(e.w.Effects()) != 3 || done.Decision.Auto {
		t.Fatal("expected one independently authorised effect")
	}
}

func TestScopeBoundsEnforced(t *testing.T) {
	e := setup(t)
	a := e.publish(t, "fx-releases", "x")
	if _, err := e.decide(t, a, "scoped", 999, "24h"); err == nil {
		t.Fatal("accepted excessive use count")
	}
	if _, err := e.decide(t, a, "scoped", 2, "30d"); err == nil {
		t.Fatal("accepted excessive ttl")
	}
	approve := e.approve(t, "fixture-org/evaxis", 7)
	if _, err := e.decide(t, approve, "scoped", 1, "1h"); !errors.Is(err, broker.ErrChoice) {
		t.Fatalf("approval accepted a scoped grant: %v", err)
	}
	bad := *a
	bad.Effective.Digest = "0000"
	if _, err := e.decide(t, &bad, "once", 0, ""); !errors.Is(err, broker.ErrDigestChanged) {
		t.Fatalf("digest mismatch: %v", err)
	}
}

func TestProvenanceRules(t *testing.T) {
	e := setup(t)
	e.refresh()
	unknown := e.publish(t, "fx-releases", "x", broker.DataRef{SourceID: "advisories", ItemID: "does-not-exist"})
	if strings.Join(unknown.AllowedChoices, ",") != "once,deny" {
		t.Fatalf("unknown provenance choices %v", unknown.AllowedChoices)
	}
	restricted := e.publish(t, "fx-releases", "x", broker.DataRef{SourceID: "threat-model", ItemID: "tm-1"})
	check(t, restricted, broker.StateDenied)
	mixed := e.publish(t, "fx-releases", "x", broker.DataRef{SourceID: "advisories", ItemID: "unknown"}, broker.DataRef{SourceID: "threat-model", ItemID: "tm-1"})
	check(t, mixed, broker.StateDenied)
	public := e.publish(t, "fx-releases", "x", broker.DataRef{SourceID: "advisories", ItemID: "SIM-2026-0101"})
	if !public.Effective.ProvenanceKnown || public.Effective.MaxClassification != "public" || len(public.AllowedChoices) != 4 {
		t.Fatalf("public %+v %v", public.Effective, public.AllowedChoices)
	}
	if !e.b.TransferAllowed("agent:fake", "internal") || e.b.TransferAllowed("agent:fake", "restricted") || e.b.TransferAllowed("agent:unknown", "public") {
		t.Fatal("transfer policy mismatch")
	}
}

func TestAmbiguousOutcomeNotRetried(t *testing.T) {
	e := setup(t)
	e.w.SetNextOutcome("ambiguous")
	got, _ := e.decide(t, e.publish(t, "fx-releases", "x"), "once", 0, "")
	check(t, got, broker.StateUnknown)
	if _, err := e.b.Retry(context.Background(), got.ID); !errors.Is(err, broker.ErrNotRetryable) {
		t.Fatal("ambiguous outcome was retryable")
	}
}

func TestConcurrentDecisionsExecuteOnce(t *testing.T) {
	e := setup(t)
	a := e.publish(t, "fx-releases", "race")
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, err := e.decide(t, a, "once", 0, ""); err == nil && got.State == broker.StateSucceeded {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || len(e.w.Effects()) != 1 {
		t.Fatalf("wins=%d effects=%d", wins.Load(), len(e.w.Effects()))
	}
}

func TestConcurrentSavedGrantConsumption(t *testing.T) {
	e := setup(t)
	s := useSQLite(t, e, store.Config{Mode: store.Memory, Vault: vault.NewFixture()})
	defer s.Close()
	e.decide(t, e.publish(t, "fx-releases", "same"), "exact", 3, "1h")
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.b.ProposePublish(context.Background(), &broker.PublishIntent{Common: broker.Common{ConnectionID: "discord-fixture"}, ChannelID: "fx-releases", Text: "same"})
		}()
	}
	wg.Wait()
	e.reload(t)
	claims, err := s.LoadPolicy("dispatch-claim")
	if err != nil || len(claims) != 3 {
		t.Fatalf("claims=%d, err=%v", len(claims), err)
	}
	if n := len(e.w.Effects()); n != 3 {
		t.Fatalf("exact grant with 3 uses produced %d effects", n)
	}
	if g := e.b.Grants()[0]; g.Uses != 3 {
		t.Fatalf("uses %d", g.Uses)
	}
}

func TestRestartMarksExecutingUnknown(t *testing.T) {
	e := setup(t)
	a := e.publish(t, "fx-releases", "x")
	var raw map[string]any
	b, _ := json.Marshal(a)
	json.Unmarshal(b, &raw)
	raw["state"] = broker.StateExecuting
	e.pol.PutPolicy("action", a.ID, raw)
	e.reload(t)
	got, _ := e.b.Action(a.ID)
	check(t, got, broker.StateUnknown)
}

func TestInvalidProposals(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := (broker.ProposalSink{}).ProposePublish(ctx, "personal", &broker.PublishIntent{Common: broker.Common{ConnectionID: "discord-fixture"}, ChannelID: "fx-releases", Text: "x"}); err == nil {
		t.Fatal("accepted unbound proposal sink")
	}
	if _, err := e.b.ProposePublish(ctx, &broker.PublishIntent{Common: broker.Common{ConnectionID: "discord-fixture"}, ChannelID: "https://evil.example/webhook", Text: "x"}); err == nil {
		t.Fatal("accepted URL as channel")
	}
	if _, err := e.b.ProposeApprove(ctx, &broker.ApproveIntent{Common: broker.Common{ConnectionID: "gh-fixture"}, Repo: "fixture-org/evaxis", Number: 7, HeadSHA: "abc"}); err == nil {
		t.Fatal("accepted short head SHA")
	}
	if _, err := e.b.ProposePublish(ctx, &broker.PublishIntent{Common: broker.Common{ConnectionID: "discord-fixture"}, ChannelID: "fx-unregistered", Text: "x"}); err == nil {
		t.Fatal("accepted unknown channel")
	}
}
