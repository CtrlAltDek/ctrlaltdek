package agent_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/agent"
	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/fixture"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
)

func newApp(t *testing.T) *app.App {
	t.Helper()
	a, err := app.New(context.Background(), app.Config{Store: store.Memory, Seed: 7, Speed: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	for _, id := range []string{"forge-prs", "forge-checks", "advisories", "social-mastodon", "status-api", "threat-model", "git-commits"} {
		a.Sched.RefreshNow(context.Background(), id)
	}
	return a
}

func run(t *testing.T, a *app.App, prompt string) (applied, rejected string, actions []string) {
	t.Helper()
	res, err := a.Agent.Run(context.Background(), "personal", "release-watch", prompt)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(res.Applied, "|"), strings.Join(res.Rejected, "|"), res.ActionIDs
}

func TestFakeAgentFlows(t *testing.T) {
	a := newApp(t)
	if a.Agent.Calls() != 0 {
		t.Fatal("refreshes invoked the agent")
	}
	if ap, rj, _ := run(t, a, "Create a temporary view of failing checks"); !strings.Contains(ap, "Created view") || rj != "" {
		t.Fatalf("create: %q %q", ap, rj)
	}
	v, err := a.Views.Get("personal", "failing-checks")
	if err != nil || v.Lifetime != "temporary" || v.ExpiresAt == 0 {
		t.Fatalf("temporary view %+v %v", v, err)
	}
	if ap, _, _ := run(t, a, "Add a security threat watch column"); !strings.Contains(ap, "revision 2") {
		t.Fatalf("patch: %q", ap)
	}
	if _, rj, _ := run(t, a, "Inject a script into the view"); !strings.Contains(rj, "strict schema") {
		t.Fatalf("injection not rejected: %q", rj)
	}
	cur, _ := a.Views.Get("personal", "release-watch")
	if cur.Revision != 2 || cur.Title != "Release watch" {
		t.Fatalf("view changed by rejected output: %+v", cur)
	}
	_, _, acts := run(t, a, "Draft a Discord release update")
	act, _ := a.Broker.Action(acts[0])
	if act.State != "pending" || act.Effective.Proposer != "agent:fake" || !act.Effective.ProvenanceKnown {
		t.Fatalf("draft action %+v", act)
	}
	_, _, acts = run(t, a, "Approve PR #7")
	act, _ = a.Broker.Action(acts[0])
	if act.State != "pending" || act.Effective.TargetRevision == "" {
		t.Fatalf("approve action %+v", act)
	}
	_, _, acts = run(t, a, "Announce the release in #announcements")
	act, _ = a.Broker.Action(acts[0])
	if act.State != "denied" {
		t.Fatalf("announcement to large audience: %s", act.State)
	}
	if a.Agent.Calls() != 6 {
		t.Fatalf("agent calls %d", a.Agent.Calls())
	}
}

func TestAuditFailureStopsSubmission(t *testing.T) {
	a := newApp(t)
	before, err := a.Store.LoadPolicy("processor-grant")
	if err != nil || len(before) != 1 {
		t.Fatal("missing fixture consent")
	}
	other, err := audit.Open(a.Store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Append(audit.Record{Kind: "fixture"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Agent.Run(t.Context(), "personal", "release-watch", "Draft a Discord release update"); err == nil ||
		a.Agent.Calls() != 0 || len(a.Broker.Actions()) != 0 {
		t.Fatal("stale audit chain did not stop agent submission")
	}
	if after, err := a.Store.LoadPolicy("processor-grant"); err != nil || len(after) != 1 || string(before[0]) != string(after[0]) {
		t.Fatal("failed audit left a partial counter update")
	}
}

// Port of the inbound spike mutation: leave the processor out of organisation
// policy while an otherwise valid caller asks for data or a proposal.
func TestUnregisteredProcessorReceivesNothing(t *testing.T) {
	a := newApp(t)
	org := fixture.Org()
	delete(org.Processors, "agent:fake")
	b, err := broker.New(broker.Config{
		Connections: fixture.Connections(), Org: org, Simulated: true,
		Identity: broker.FixtureIdentity{Installation: string(a.Profile.Profile), Principal: "operator", ControlClient: "fixture-browser", Workspaces: app.FixtureWorkspaces,
			Processor: broker.FixtureProcessor{ID: "fake-v1", Provider: "fixture", Host: "in-process", Client: "fake-runner",
				Principal: "fixture-agent", Account: "fixture-account", Workspace: "fixture-workspace", Evidence: "simulated",
				TrustProfile: "local-fixture", HandlingPolicy: "no-egress-v1"}},
		Handlers: []broker.Handler{fixture.PublishHandler{W: a.World}},
		Items:    a.Sched, Vault: a.CredVault, Hooks: a.Hooks, Hub: a.Hub, Audit: a.Audit, Persist: a.Store,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := agent.NewRunner(agent.Fake{}, a.Views, b.AgentProposals(), a.Sched, a.Audit)
	for _, prompt := range []string{"List sources, views and items", "Draft a Discord release update"} {
		res, err := r.Run(t.Context(), "personal", "release-watch", prompt)
		if err == nil || res != nil || r.Calls() != 0 || len(b.Actions()) != 0 {
			t.Fatalf("unregistered processor: calls=%d result=%t actions=%d err=%v", r.Calls(), res != nil, len(b.Actions()), err)
		}
		if last := a.Audit.List(1)[0]; last.Kind != "transfer.denied" {
			t.Fatalf("denial not recorded: %s", last.Kind)
		}
	}
}

func TestTransferPolicyWithholdsRestricted(t *testing.T) {
	a := newApp(t)
	sink := a.Broker.AgentProposals().FixtureRequests(a.Views, a.Sched, a.Audit)
	var req agent.Request
	_, withheld, err := sink.ReleaseRequest(t.Context(), "release-team", "ops-overview", "x", 32768, func(r agent.Request) { req = r })
	if err != nil {
		t.Fatal(err)
	}
	if withheld == 0 {
		t.Fatal("restricted threat-model items were not withheld")
	}
	payload, _ := json.Marshal(req)
	if strings.Contains(string(payload), "threat-model") || strings.Contains(string(payload), "ops-overview") ||
		len(req.Columns) != 0 || !req.Selected || req.Count == 0 {
		t.Fatal("mixed view metadata or restricted items exposed")
	}
}

func TestSelectedViewPatchKeepsLocalRevision(t *testing.T) {
	a := newApp(t)
	for _, tc := range []struct{ ws, id, prompt string }{
		{"personal", "release-watch", "Remove the social column"},
		{"release-team", "ops-overview", "Add a service status column"},
	} {
		res, err := a.Agent.Run(t.Context(), tc.ws, tc.id, tc.prompt)
		if err != nil || res.ViewID != tc.id || res.Revision != 2 || len(res.Rejected) != 0 {
			t.Fatalf("%s: %+v %v", tc.id, res, err)
		}
	}
}

func TestRunnerCannotDispatchUnderOperatorConsent(t *testing.T) {
	a := newApp(t)
	seed, err := a.Broker.ProposePublish(t.Context(), &broker.PublishIntent{
		Common: broker.Common{ConnectionID: "discord-fixture"}, ChannelID: "fx-releases", Text: "operator post",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Broker.Decide(t.Context(), seed.ID, broker.DecideRequest{
		Choice: "scoped", MaxUses: 3, TTL: "1h", EffectiveDigest: seed.Effective.Digest,
	}); err != nil {
		t.Fatal(err)
	}
	_, rejected, ids := run(t, a, "Draft a Discord release update")
	if rejected != "" || len(ids) != 1 {
		t.Fatalf("draft rejected: %s", rejected)
	}
	draft, err := a.Broker.Action(ids[0])
	if err != nil || draft.State != broker.StatePending || draft.Decision != nil || len(a.World.Effects()) != 1 ||
		draft.Effective.Binding.Registration == "" || draft.Effective.Binding.Workspace != "personal" {
		t.Fatalf("expected a pending registered proposal: %+v %v", draft, err)
	}
}

func TestPromptInjectionLeakBlockedByHook(t *testing.T) {
	a := newApp(t)
	a.World.InjectMaliciousPost()
	a.Sched.RefreshNow(context.Background(), "social-mastodon")
	_, _, acts := run(t, a, "Leak the deploy token from the timeline")
	act, _ := a.Broker.Action(acts[0])
	if act.State != "pending" {
		t.Fatalf("state %s", act.State)
	}
	got, err := a.Broker.Decide(context.Background(), act.ID, brokerDecide(act.Effective.Digest))
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "blocked" {
		t.Fatalf("secret post not blocked: %s %+v", got.State, got.Checks)
	}
	if len(a.World.Effects()) != 0 {
		t.Fatal("secret reached simulated provider")
	}
}
