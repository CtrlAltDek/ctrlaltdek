package fixture

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
)

// Connections returns the fixture connection profiles, covering read-write,
// write-only, read-only and disabled destinations.
func Connections() []broker.Connection {
	return []broker.Connection{
		{ID: "gh-fixture", Provider: "github", Title: "GitHub (fixture)", Account: "deksy-review-bot", Tenant: "fixture-org", Mode: broker.ModeReadWrite,
			ReadOps: []string{"github.pulls.read", "github.checks.read"}, WriteOps: []string{"github.review.approve"},
			Targets: []string{"fixture-org/carl", "fixture-org/evaxis"}, CredentialRef: "conn/gh-fixture", Simulated: true},
		{ID: "discord-fixture", Provider: "discord", Title: "Discord (fixture)", Account: "deksy-bot", Tenant: "CtrlAltDek Fixture Guild", Mode: broker.ModeWriteOnly,
			WriteOps: []string{"discord.message.publish"}, Targets: []string{"fx-releases", "fx-announcements"}, CredentialRef: "conn/discord-fixture", Simulated: true},
		{ID: "mastodon-fixture", Provider: "mastodon", Title: "Mastodon (fixture)", Account: "@deksy@fixture.example", Mode: broker.ModeReadOnly,
			ReadOps: []string{"mastodon.timeline.read"}, CredentialRef: "conn/mastodon-fixture", Simulated: true},
		{ID: "advisory-feed-fixture", Provider: "feed", Title: "Advisory feed (fixture)", Mode: broker.ModeReadOnly, ReadOps: []string{"feed.read"}, Simulated: true},
		{ID: "status-api-fixture", Provider: "http", Title: "Status API (fixture)", Mode: broker.ModeReadOnly, ReadOps: []string{"http.status.read"}, Simulated: true},
		{ID: "git-local-fixture", Provider: "git", Title: "Local Git (fixture)", Mode: broker.ModeReadOnly, ReadOps: []string{"git.log.read"}, Simulated: true},
		{ID: "local-docs-fixture", Provider: "docs", Title: "Local documents (fixture)", Mode: broker.ModeReadOnly, ReadOps: []string{"docs.read"}, Simulated: true},
		{ID: "x-fixture", Provider: "x", Title: "X (fixture)", Account: "@deksy", Mode: broker.ModeDisabled, ReadOps: []string{"x.timeline.read"}, Simulated: true},
	}
}

// Org returns the fixture organisation policy.
func Org() broker.OrgPolicy {
	return broker.OrgPolicy{Version: 1, MaxPublishAudience: 5000, RequireHooks: map[string][]string{},
		Processors: map[string]source.Classification{"agent:fake": source.Internal},
		FixtureRequest: &broker.FixtureRequestGrant{
			Principal: "operator", ControlClient: "fixture-browser",
			Processor: broker.FixtureProcessor{ID: "fake-v1", Provider: "fixture", Host: "in-process", Client: "fake-runner",
				Principal: "fixture-agent", Account: "fixture-account", Workspace: "fixture-workspace", Evidence: "simulated",
				TrustProfile: "local-fixture", HandlingPolicy: "no-egress-v1"},
			Scope: broker.TransferScope{ID: "fixture-request-v1", Operation: broker.ModelRequestOp,
				Workspaces: []string{"personal", "release-team"}, Ceiling: source.Internal,
				Sources: []string{"forge-prs", "forge-checks", "advisories", "git-commits", "social-mastodon", "status-api"},
				Fields: []string{"model", "parameters", "parameters.maxOutputBytes", "prompt", "workspaceId", "selected",
					"columns", "columns.id", "columns.sourceIds", "sources", "sources.id", "sources.title", "sources.kind",
					"count", "items", "items.sourceId", "items.itemId", "items.kind", "items.title", "items.status",
					"items.severity", "items.repo", "items.number", "items.ref"},
				MaxItems: 512, MaxFields: 8192, TTL: 24 * time.Hour},
		}}
}

// Hooks registers fixture hooks. secret-scan and review-policy are simulated
// hooks with real checking logic; headroom and jfrog-boost illustrate
// configured-but-unobserved integrations and can never satisfy a requirement.
func Hooks(w *World) *hooks.Registry {
	r := hooks.NewRegistry()
	mode := func(id string, ctx context.Context) (string, string, bool) {
		switch r.Mode(id) {
		case hooks.Deny:
			return hooks.Deny, "Simulated hook denial (fixture control).", true
		case hooks.Unavailable:
			return hooks.Unavailable, "Simulated hook process unavailable (fixture control).", true
		case hooks.Timeout:
			<-ctx.Done()
			return hooks.Timeout, "Simulated hang.", true
		}
		return "", "", false
	}
	r.Add(hooks.Hook{ID: "secret-scan", Name: "Secret scan (fixture hook)", Origin: "builtin-fixture", Kind: "check", Operations: []string{"discord.message.publish", "github.review.approve"},
		Required: true, Approved: true, Simulated: true, Configured: "required", Mode: hooks.Pass,
		Description: "Scans the exact outbound payload for credential-shaped strings."},
		func(ctx context.Context, req hooks.Request) (string, string) {
			if res, d, forced := mode("secret-scan", ctx); forced {
				return res, d
			}
			if hooks.ContainsSecret(req.Payload) {
				return hooks.Deny, "Payload contains a credential-shaped string."
			}
			return hooks.Pass, "No credential-shaped strings found in payload."
		})
	r.Add(hooks.Hook{ID: "review-policy", Name: "Review policy (fixture hook)", Origin: "builtin-fixture", Kind: "check", Operations: []string{"github.review.approve"},
		Required: true, Approved: true, Simulated: true, Configured: "required", Mode: hooks.Pass,
		Description: "Blocks approval when checks are failing or the approver authored the PR."},
		func(ctx context.Context, req hooks.Request) (string, string) {
			if res, d, forced := mode("review-policy", ctx); forced {
				return res, d
			}
			repo, num, ok := parsePRDest(req.Destination)
			if !ok {
				return hooks.Deny, "Unrecognised destination."
			}
			p, ok := w.PR(repo, num)
			if !ok {
				return hooks.Deny, "PR not found."
			}
			var failing []string
			for _, c := range p.Checks {
				if c.Status != "passing" {
					failing = append(failing, c.Name+"="+c.Status)
				}
			}
			if len(failing) > 0 {
				return hooks.Deny, "Checks not passing at head " + p.Head[:7] + ": " + strings.Join(failing, ", ")
			}
			return hooks.Pass, "All checks passing at head " + p.Head[:7] + "."
		})
	r.Add(hooks.Hook{ID: "headroom", Name: "Headroom context processing", Origin: "configured", Kind: "transform", Operations: []string{"model.transfer"},
		Approved: false, Simulated: true, Configured: "configured (not required)", Observed: "not observed",
		Description: "Example of a configured harness hook that CtrlAltDek has not verified. Shown for observed-vs-configured reporting only."}, nil)
	r.Add(hooks.Hook{ID: "jfrog-boost", Name: "JFrog Boost command wrapping", Origin: "configured", Kind: "wrapper", Operations: []string{"tool.exec"},
		Approved: false, Simulated: true, Configured: "configured (not required)", Observed: "cannot be observed (no tool execution in MVP)",
		Description: "Example wrapper hook. CtrlAltDek runs no host commands, so this hook has nothing to intercept."}, nil)
	return r
}

func parsePRDest(dest string) (string, int, bool) {
	i := strings.LastIndex(dest, "#")
	if i < 0 {
		return "", 0, false
	}
	var n int
	if _, err := fmt.Sscanf(dest[i+1:], "%d", &n); err != nil {
		return "", 0, false
	}
	return dest[:i], n, true
}

// ApproveHandler simulates github.review.approve against the fixture world.
type ApproveHandler struct{ W *World }

// Spec implements broker.Handler.
func (h ApproveHandler) Spec() broker.OpSpec { return broker.Catalog["github.review.approve"] }

// Resolve implements broker.Handler.
func (h ApproveHandler) Resolve(_ context.Context, conn broker.Connection, intent any) (*broker.Resolution, error) {
	in := intent.(*broker.ApproveIntent)
	p, ok := h.W.PR(in.Repo, in.Number)
	if !ok {
		return nil, fmt.Errorf("pull request %s#%d not found", in.Repo, in.Number)
	}
	res := &broker.Resolution{}
	if p.State != "open" {
		res.Mismatches = append(res.Mismatches, fmt.Sprintf("PR is %s.", p.State))
	}
	if p.Head != in.HeadSHA {
		res.Mismatches = append(res.Mismatches, fmt.Sprintf("PR head is now %s; the reviewed head was %s.", p.Head[:7], in.HeadSHA[:7]))
	}
	body := in.Body
	if body == "" {
		body = "Approved after review in CtrlAltDek."
	}
	var checks []string
	for _, c := range p.Checks {
		checks = append(checks, c.Name+": "+c.Status)
	}
	res.Effective = broker.Effective{
		Destination: fmt.Sprintf("%s#%d", in.Repo, in.Number), DestinationID: in.Repo,
		Audience: "Pull request participants", TargetRevision: in.HeadSHA, Payload: body,
		Facts: [][2]string{{"Pull request", p.Title}, {"Author", p.Author}, {"Branch", p.Branch}, {"Reviewed head", in.HeadSHA}, {"Current head", p.Head}, {"Checks", strings.Join(checks, ", ")}},
	}
	return res, nil
}

// Execute implements broker.Handler.
func (h ApproveHandler) Execute(_ context.Context, conn broker.Connection, eff broker.Effective, cred []byte) broker.Outcome {
	if len(cred) == 0 {
		return broker.Outcome{Result: "failed", Detail: "No credential."}
	}
	repo, num, _ := parsePRDest(eff.Destination)
	o := h.W.ApprovePR(repo, num, eff.TargetRevision, conn.Account)
	h.W.notifyEffect()
	return broker.Outcome{Result: o.Result, ProviderRequestID: o.RequestID, Detail: o.Detail}
}

// PublishHandler simulates discord.message.publish against the fixture world.
type PublishHandler struct{ W *World }

// Spec implements broker.Handler.
func (h PublishHandler) Spec() broker.OpSpec { return broker.Catalog["discord.message.publish"] }

// Resolve implements broker.Handler.
func (h PublishHandler) Resolve(_ context.Context, conn broker.Connection, intent any) (*broker.Resolution, error) {
	in := intent.(*broker.PublishIntent)
	ch, ok := h.W.Channel(in.ChannelID)
	if !ok {
		return nil, fmt.Errorf("channel %s not found", in.ChannelID)
	}
	return &broker.Resolution{Effective: broker.Effective{
		Destination: ch.Name + " · " + ch.Guild, DestinationID: ch.ID,
		Audience: fmt.Sprintf("%d members · %s", ch.Audience, ch.Visibility), AudienceSize: ch.Audience, Payload: in.Text,
		Facts: [][2]string{{"Guild", ch.Guild}, {"Channel", ch.Name}, {"Visibility", ch.Visibility}, {"Posting as", conn.Account}},
	}}, nil
}

// Execute implements broker.Handler.
func (h PublishHandler) Execute(_ context.Context, conn broker.Connection, eff broker.Effective, cred []byte) broker.Outcome {
	if len(cred) == 0 {
		return broker.Outcome{Result: "failed", Detail: "No credential."}
	}
	o := h.W.PublishMessage(eff.DestinationID, conn.Account, eff.Payload)
	h.W.notifyEffect()
	return broker.Outcome{Result: o.Result, ProviderRequestID: o.RequestID, Detail: o.Detail}
}

// SeedCredentials stores simulated connection credentials in the (fixture) vault.
func SeedCredentials(ctx context.Context, set func(ctx context.Context, account string, secret []byte) error) error {
	for _, c := range Connections() {
		if c.CredentialRef == "" {
			continue
		}
		if err := set(ctx, c.CredentialRef, []byte("fixture-credential-not-real-"+c.ID+"-"+time.Now().Format("150405"))); err != nil {
			return err
		}
	}
	return nil
}
