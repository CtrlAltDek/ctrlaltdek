package broker_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

func (e *env) draft(t *testing.T, ws string) *broker.Action {
	t.Helper()
	r, err := e.b.AgentProposals().ProposePublish(t.Context(), ws, &broker.PublishIntent{
		Common: broker.Common{ConnectionID: "discord-fixture"}, ChannelID: "fx-releases", Text: "same",
	})
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.b.Action(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAgentCannotSaveOrInheritConsent(t *testing.T) {
	e := setup(t)
	if _, err := e.decide(t, e.publish(t, "fx-releases", "same"), "exact", 3, "1h"); err != nil {
		t.Fatal(err)
	}
	e.reload(t)
	draft := e.draft(t, "personal")
	check(t, draft, broker.StatePending)
	if !slices.Equal(draft.AllowedChoices, []string{"once", "deny"}) || draft.Decision != nil || draft.Attempts != 0 {
		t.Fatalf("unexpected agent authority: %+v", draft)
	}
	if other := e.draft(t, "release-team"); draft.Effective.Digest == other.Effective.Digest {
		t.Fatal("workspace context not bound")
	}
	// Even a stored UI choice cannot expand authority.
	draft.AllowedChoices = append(draft.AllowedChoices, "exact", "scoped")
	e.pol.PutPolicy("action", draft.ID, draft)
	e.reload(t)
	for _, kind := range []string{"exact", "scoped"} {
		if _, err := e.decide(t, draft, kind, 3, "1h"); !errors.Is(err, broker.ErrChoice) {
			t.Fatalf("accepted %s: %v", kind, err)
		}
	}
	denied, err := e.decide(t, draft, "deny", 0, "")
	if err != nil || denied.State != broker.StateDenied || len(e.b.Grants()) != 1 || len(e.w.Effects()) != 1 {
		t.Fatalf("denial changed grants or effects: %v", err)
	}
	check(t, e.publish(t, "fx-releases", "same"), broker.StateSucceeded)
}

func TestConnectionModeCannotExceedRegisteredOperations(t *testing.T) {
	e := setup(t)
	cfg := e.cfg
	cfg.Connections = []broker.Connection{{
		ID: "http-read", Provider: "http", Title: "HTTP read", Mode: broker.ModeReadOnly,
		ReadOps: []string{"http.get"}, Simulated: true,
	}}
	badCfg := cfg
	badCfg.Connections = slices.Clone(cfg.Connections)
	badCfg.Connections[0].Mode = broker.ModeReadWrite
	if _, err := broker.New(badCfg); err == nil {
		t.Fatal("initial mode exceeded registered operations")
	}
	b, err := broker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{broker.ModeWriteOnly, broker.ModeReadWrite} {
		if _, err := b.SetConnectionMode("http-read", mode); err == nil {
			t.Fatalf("read-only connector accepted %q", mode)
		}
	}
	current := b.Connections()
	if len(current) != 1 || current[0].Mode != broker.ModeReadOnly {
		t.Fatal("refused mode change modified the connection")
	}
	if _, err := b.SetConnectionMode("http-read", broker.ModeDisabled); err != nil {
		t.Fatalf("could not disable connection: %v", err)
	}
	e.pol.PutPolicy("connection-mode", "http-read", map[string]string{"ID": "http-read", "Mode": broker.ModeWriteOnly})
	if _, err := broker.New(cfg); err == nil {
		t.Fatal("persisted mode exceeded registered operations")
	}
}

func TestReviewProposalCannotUseOperatorExactGrant(t *testing.T) {
	e := setup(t)
	a := e.approve(t, "fixture-org/evaxis", 7)
	if _, err := e.decide(t, a, "exact", 3, "1h"); err != nil {
		t.Fatal(err)
	}
	r, err := e.b.AgentProposals().ProposeApprove(t.Context(), "personal", &broker.ApproveIntent{
		Common: broker.Common{ConnectionID: "gh-fixture"}, Repo: "fixture-org/evaxis", Number: 7, HeadSHA: a.Effective.TargetRevision,
	})
	if err != nil || r.State != broker.StatePending || len(e.w.Effects()) != 1 {
		t.Fatalf("review crossed origins: %+v %v", r, err)
	}
}

func TestInvalidFixtureIdentityRefused(t *testing.T) {
	e := setup(t)
	if _, err := e.b.AgentProposals().ProposePublish(t.Context(), "operator", &broker.PublishIntent{
		Common: broker.Common{ConnectionID: "discord-fixture"}, ChannelID: "fx-releases", Text: "same",
	}); err == nil || len(e.b.Actions()) != 0 {
		t.Fatal("caller-selected label accepted as workspace")
	}
	for _, change := range []func(*broker.Config){
		func(c *broker.Config) { c.Simulated = false },
		func(c *broker.Config) { c.Identity.Principal = "" },
		func(c *broker.Config) { c.Identity.Processor.ID = "" },
		func(c *broker.Config) { c.Identity.Processor.Evidence = "asserted" },
		func(c *broker.Config) { c.Identity.Processor.Account = "unknown" },
		func(c *broker.Config) { c.Connections = append(c.Connections, c.Connections[0]) },
	} {
		cfg := e.cfg
		change(&cfg)
		if _, err := broker.New(cfg); err == nil {
			t.Fatalf("accepted ambiguous or non-fixture authority: %+v", cfg.Identity)
		}
	}
}

func TestReadOnlyBindingRejectsOperationalAuthority(t *testing.T) {
	e := setup(t)
	conn := broker.Connection{ID: "source", Mode: broker.ModeReadOnly, ReadOps: []string{"http.get"}}
	cfg := broker.Config{Audit: e.log, Persist: e.pol, Hub: e.cfg.Hub, Org: broker.OrgPolicy{Version: 1},
		Connections: []broker.Connection{conn}}
	for name, change := range map[string]func(*broker.Config){
		"identity":   func(c *broker.Config) { c.Identity = e.cfg.Identity },
		"handler":    func(c *broker.Config) { c.Handlers = e.cfg.Handlers },
		"processor":  func(c *broker.Config) { c.Org.Processors = e.cfg.Org.Processors },
		"bootstrap":  func(c *broker.Config) { c.Org.FixtureRequest = e.cfg.Org.FixtureRequest },
		"simulated":  func(c *broker.Config) { c.Connections[0].Simulated = true },
		"credential": func(c *broker.Config) { c.Connections[0].CredentialRef = "synthetic" },
		"write":      func(c *broker.Config) { c.Connections[0].WriteOps = []string{"publish"} },
		"mode":       func(c *broker.Config) { c.Connections[0].Mode = broker.ModeReadWrite },
	} {
		bad := cfg
		bad.Connections = []broker.Connection{conn}
		change(&bad)
		if _, err := broker.New(bad); !errors.Is(err, broker.ErrReadOnly) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	b, err := broker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	p := &broker.PublishIntent{Common: broker.Common{ConnectionID: conn.ID}, ChannelID: "channel", Text: "hello"}
	a := &broker.ApproveIntent{Common: p.Common, Repo: "fixture-org/repo", Number: 1, HeadSHA: "0123456789abcdef0123456789abcdef01234567"}
	requireReadOnly := func(err error) {
		t.Helper()
		if !errors.Is(err, broker.ErrReadOnly) {
			t.Fatalf("expected read-only refusal, got %v", err)
		}
	}
	_, err = b.ProposeApprove(ctx, a)
	requireReadOnly(err)
	_, err = b.ProposePublish(ctx, p)
	requireReadOnly(err)
	_, err = b.AgentProposals().ProposeApprove(ctx, "personal", a)
	requireReadOnly(err)
	_, err = b.AgentProposals().ProposePublish(ctx, "personal", p)
	requireReadOnly(err)
	_, err = b.Decide(ctx, "action", broker.DecideRequest{Choice: broker.GrantOnce})
	requireReadOnly(err)
	_, err = b.Retry(ctx, "action")
	requireReadOnly(err)
	_, err = b.Cancel("action")
	requireReadOnly(err)
	_, err = b.Revoke("grant")
	requireReadOnly(err)
	for _, mode := range []string{broker.ModeReadWrite, broker.ModeWriteOnly} {
		if _, err := b.SetConnectionMode(conn.ID, mode); err == nil {
			t.Fatal("read-only connection promoted")
		}
	}
	if len(b.Actions())+len(b.Grants())+len(e.log.List(1))+len(e.w.Effects()) != 0 {
		t.Fatal("refused operation created authority or effects")
	}
	e.pol.PutPolicy("connection-mode", conn.ID, map[string]string{"ID": conn.ID, "Mode": broker.ModeReadWrite})
	if _, err := broker.New(cfg); err == nil {
		t.Fatal("persisted write mode loaded into a read-only broker")
	}
}

func TestAgentRecheckRequiresSameRegistrationAndDecision(t *testing.T) {
	for name, change := range map[string]func(*env, *broker.Action){
		"unchanged":    func(*env, *broker.Action) {},
		"registration": func(e *env, _ *broker.Action) { e.cfg.Identity.Processor.ID = "registration-b" },
		"host":         func(e *env, _ *broker.Action) { e.cfg.Identity.Processor.Host = "other" },
		"client":       func(e *env, _ *broker.Action) { e.cfg.Identity.Processor.Client = "other" },
		"principal":    func(e *env, _ *broker.Action) { e.cfg.Identity.Processor.Principal = "other" },
		"account":      func(e *env, _ *broker.Action) { e.cfg.Identity.Processor.Account = "other" },
		"workspace":    func(e *env, _ *broker.Action) { e.cfg.Identity.Processor.Workspace = "other" },
		"trust":        func(e *env, _ *broker.Action) { e.cfg.Identity.Processor.TrustProfile = "other" },
		"handling":     func(e *env, _ *broker.Action) { e.cfg.Identity.Processor.HandlingPolicy = "other" },
		"removed":      func(e *env, _ *broker.Action) { delete(e.cfg.Org.Processors, "agent:fake") },
		"auto":         func(_ *env, a *broker.Action) { a.Decision.Auto = true },
		"decision":     func(_ *env, a *broker.Action) { a.Decision.EffectiveDigest = "" },
		"replayed":     func(_ *env, a *broker.Action) { a.Decision.ActionID = "other" },
		"legacy":       func(_ *env, a *broker.Action) { a.Effective.Binding = broker.Binding{} },
		"spoofed":      func(_ *env, a *broker.Action) { a.Effective.Proposer = "operator" },
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.v.SetState(vault.StateMissing)
			a, err := e.decide(t, e.draft(t, "personal"), "once", 0, "")
			if err != nil {
				t.Fatal(err)
			}
			check(t, a, broker.StateBlocked)
			e.v.SetState(vault.StateAvailable)
			change(e, a)
			e.pol.PutPolicy("action", a.ID, a)
			e.reload(t)
			got, err := e.b.Retry(t.Context(), a.ID)
			if name == "unchanged" {
				if err != nil || got.State != broker.StateSucceeded || len(e.w.Effects()) != 1 {
					t.Fatalf("valid decision not retained: %v", err)
				}
			} else if (err != nil && !errors.Is(err, broker.ErrNotRetryable)) || len(e.w.Effects()) != 0 || e.b.Grants()[0].Uses != 0 {
				t.Fatalf("changed evidence released a blocked action: %+v %v", got, err)
			}
		})
	}
}

func TestScopedConsentRequiresCurrentContext(t *testing.T) {
	for name, change := range map[string]func(*env, *broker.Grant){
		"unchanged": func(*env, *broker.Grant) {},
		"operator":  func(e *env, _ *broker.Grant) { e.cfg.Identity.Principal = "other" },
		"control":   func(e *env, _ *broker.Grant) { e.cfg.Identity.ControlClient = "other" },
		"profile":   func(e *env, _ *broker.Grant) { e.cfg.Identity.Installation = "other" },
		"tenant":    func(e *env, _ *broker.Grant) { e.cfg.Connections[1].Tenant = "other" },
		"handle":    func(e *env, _ *broker.Grant) { e.cfg.Connections[1].CredentialRef = "other" },
		"policy":    func(e *env, _ *broker.Grant) { e.cfg.Org.Version++ },
		"audience":  func(e *env, _ *broker.Grant) { e.w.SetAudience("fx-releases", 1248, "other") },
		"legacy":    func(_ *env, g *broker.Grant) { g.Binding = broker.Binding{} },
		"widened":   func(_ *env, g *broker.Grant) { g.MaxUses++ },
		"revoked":   func(_ *env, g *broker.Grant) { g.Revoked = true },
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			if _, err := e.decide(t, e.publish(t, "fx-releases", "first"), "scoped", 3, "1h"); err != nil {
				t.Fatal(err)
			}
			g := e.b.Grants()[0]
			change(e, &g)
			e.pol.PutPolicy("grant", g.ID, g)
			e.reload(t)
			a := e.publish(t, "fx-releases", "second")
			if name == "unchanged" {
				check(t, a, broker.StateSucceeded)
			} else {
				check(t, a, broker.StatePending)
				if len(e.w.Effects()) != 1 || e.b.Grants()[0].Uses != 1 {
					t.Fatal("invalid grant was consumed")
				}
			}
		})
	}
}

func TestConsentBindsProvenanceAndHooks(t *testing.T) {
	e := setup(t)
	e.refresh()
	ref := broker.DataRef{SourceID: "advisories", ItemID: "SIM-2026-0101"}
	a := e.publish(t, "fx-releases", "first", ref)
	for name, mutate := range map[string]func(*broker.Effective){
		"facts":          func(x *broker.Effective) { x.Facts[0][1] += " changed" },
		"reference":      func(x *broker.Effective) { x.Data[0].ItemID += "2" },
		"content":        func(x *broker.Effective) { x.Data[0].Observation = "changed" },
		"classification": func(x *broker.Effective) { x.Data[0].Classification = source.Restricted },
		"collector":      func(x *broker.Effective) { x.Data[0].Collector = "other" },
		"known":          func(x *broker.Effective) { x.Data[0].Known = false },
		"hook":           func(x *broker.Effective) { x.RequiredHooks[0] = "other" },
	} {
		cp := e.b.Actions()[0].Effective
		mutate(&cp)
		if cp.ComputeDigest() == a.Effective.Digest {
			t.Errorf("%s was not bound", name)
		}
	}
	first, err := e.decide(t, a, "scoped", 4, "1h")
	if err != nil {
		t.Fatal(err)
	}
	check(t, first, broker.StateSucceeded)
	check(t, e.publish(t, "fx-releases", "no refs"), broker.StatePending)
	e.refresh()
	check(t, e.publish(t, "fx-releases", "same refs", ref), broker.StateSucceeded)
	pending := e.publish(t, "fx-releases", "pending")
	e.hk.Add(hooks.Hook{ID: "new", Required: true, Operations: []string{pending.Effective.Operation}}, nil)
	stale, err := e.decide(t, pending, "once", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	check(t, stale, broker.StateStale)
	check(t, e.publish(t, "fx-releases", "changed hooks", ref), broker.StatePending)
}

type changedItems struct{ broker.ItemLookup }

func (c changedItems) Item(sourceID, id string) (source.Item, bool) {
	it, ok := c.ItemLookup.Item(sourceID, id)
	it.Title = "revised observation"
	it.Provenance.ContentDigest = it.Digest()
	return it, ok
}

func TestChangedObservationInvalidatesReviewAndExactConsent(t *testing.T) {
	e := setup(t)
	e.refresh()
	ref := broker.DataRef{SourceID: "advisories", ItemID: "SIM-2026-0101"}
	pending := e.publish(t, "fx-releases", "pending", ref)
	if _, err := e.decide(t, e.publish(t, "fx-releases", "same", ref), "exact", 4, "1h"); err != nil {
		t.Fatal(err)
	}
	e.cfg.Items = changedItems{e.sched}
	e.reload(t)
	stale, err := e.decide(t, pending, "once", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	check(t, stale, broker.StateStale)
	check(t, e.publish(t, "fx-releases", "same", ref), broker.StatePending)
	if len(e.w.Effects()) != 1 || e.b.Grants()[0].Uses != 1 {
		t.Fatal("changed source consumed consent")
	}
}

func TestUnambiguousRequestDigest(t *testing.T) {
	a := broker.Effective{Account: "a\x00b", Tenant: "c"}
	b := broker.Effective{Account: "a", Tenant: "b\x00c"}
	if a.ComputeDigest() == b.ComputeDigest() {
		t.Fatal("field boundary collision")
	}
}

type gatedVault struct {
	vault.Vault
	beforeGet func()
}

func (v gatedVault) Get(ctx context.Context, key string) ([]byte, error) {
	v.beforeGet()
	return v.Vault.Get(ctx, key)
}

func TestRechecksAfterBlockingChecks(t *testing.T) {
	for _, change := range []string{"revoke", "disable", "retarget", "hook", "expire"} {
		t.Run(change, func(t *testing.T) {
			e := setup(t)
			e.cfg.Vault = gatedVault{e.v, func() {
				switch change {
				case "revoke":
					e.b.Revoke(e.b.Grants()[0].ID)
				case "disable":
					e.b.SetConnectionMode("discord-fixture", broker.ModeDisabled)
				case "retarget":
					e.w.SetAudience("fx-releases", 1248, "changed")
				case "hook":
					e.hk.SetMode("secret-scan", hooks.Deny)
				case "expire":
					e.b.SetClock(func() time.Time { return time.Now().Add(time.Hour) })
				}
			}}
			e.reload(t)
			a, err := e.decide(t, e.draft(t, "personal"), "once", 0, "")
			if err != nil || (a.State != broker.StateBlocked && a.State != broker.StateStale) || len(e.w.Effects()) != 0 || e.b.Grants()[0].Uses != 0 {
				t.Fatalf("change during checks was not enforced: %+v %v", a, err)
			}
		})
	}
}

var errUnavailable = errors.New("simulated evidence unavailable")

func TestUnavailableConsentEvidenceStopsDispatch(t *testing.T) {
	for _, failure := range []string{"granted", "dispatch.intent"} {
		t.Run(failure, func(t *testing.T) {
			e := setup(t)
			a := e.draft(t, "personal")
			e.pol.fail = func(r audit.Record) error {
				if r.Kind == failure {
					return errUnavailable
				}
				return nil
			}
			e.reload(t)
			if _, err := e.decide(t, a, "once", 0, ""); !errors.Is(err, errUnavailable) || len(e.w.Effects()) != 0 {
				t.Fatalf("missing evidence did not stop dispatch: %v", err)
			}
		})
	}
}
