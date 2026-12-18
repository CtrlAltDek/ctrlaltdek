package agent_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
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
}

func TestTransferPolicyWithholdsRestricted(t *testing.T) {
	a := newApp(t)
	req, withheld, err := a.Agent.BuildRequest("personal", "release-watch", "x")
	if err != nil {
		t.Fatal(err)
	}
	if withheld == 0 {
		t.Fatal("restricted threat-model items were not withheld")
	}
	for _, it := range req.Items {
		if it.SourceID == "threat-model" {
			t.Fatal("restricted item sent to processor")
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
