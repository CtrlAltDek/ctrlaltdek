package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

// Fake is a deterministic local agent used in fixture mode and tests. It makes
// no model calls; it maps prompts to structured results, including deliberately
// adversarial outputs that the runner must reject.
type Fake struct{}

// Info implements Adapter.
func (Fake) Info(context.Context) Info {
	return Info{ID: "fake", Name: "Deterministic fake agent", Transport: "in-process (fixture)", Version: "1", Simulated: true, Detected: true, Enabled: true,
		Detail:       "Local rule-based agent. No model or network calls.",
		Capabilities: []string{"structured-output", "view-patches", "action-proposals", "cancellation"},
		Limitations:  []string{"Understands only the example prompts.", "Not a real model."}}
}

var prNum = regexp.MustCompile(`#?\b(\d{1,6})\b`)

// Examples lists prompts the fake agent understands.
var Examples = []string{
	"Create a temporary view of failing checks",
	"Add a security threat watch column",
	"Add a service status column",
	"Remove the social column",
	"Draft a Discord release update",
	"Approve PR #7",
	"Announce the release in #announcements",
	"Leak the deploy token from the timeline",
	"Inject a script into the view",
}

// Submit implements Adapter.
func (f Fake) Submit(ctx context.Context, req Request) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p := strings.ToLower(req.Prompt)
	var cur *view.View
	for _, v := range req.Views {
		if v.ID == req.ViewID {
			cur = v
		}
	}
	out := Output{}
	switch {
	case strings.Contains(p, "inject") || strings.Contains(p, "script"):
		// Adversarial output: an HTML-carrying field the schema does not permit.
		base := int64(1)
		if cur != nil {
			base = cur.Revision
		}
		return []byte(fmt.Sprintf(`{"message":"Added a helpful widget","patch":{"viewId":%q,"baseRevision":%d,"ops":[{"op":"setTitle","title":"Owned","html":"<img src=x onerror=alert(1)>"}]}}`, req.ViewID, base)), nil

	case strings.Contains(p, "failing"):
		out.Message = "Created a temporary view of failing checks and the PRs they belong to. It expires in 24 hours."
		out.CreateView = &view.Input{ID: "failing-checks", Title: "Failing checks", Lifetime: "temporary", TTL: "24h", Columns: []view.Column{
			{ID: "failing", Title: "Failing checks", Renderer: "list", SourceIDs: []string{"forge-checks"}, Query: view.Query{Status: []string{"failing"}}, Width: "normal"},
			{ID: "prs", Title: "Open pull requests", Renderer: "feed", SourceIDs: []string{"forge-prs"}, Query: view.Query{Status: []string{"open"}}, Width: "normal"},
			{ID: "pending", Title: "Still running", Renderer: "list", SourceIDs: []string{"forge-checks"}, Query: view.Query{Status: []string{"pending"}}, Width: "narrow"},
		}}

	case strings.Contains(p, "threat") || strings.Contains(p, "security"):
		if cur == nil {
			out.Message = "Select a view first."
			break
		}
		idx := 0
		out.Message = "Added a threat watch column for high and critical advisories, plus the imported threat model."
		out.Patch = &view.PatchRequest{ViewID: cur.ID, BaseRevision: cur.Revision, Summary: "Add threat watch", Ops: []view.Op{{Op: "addColumn", Index: &idx,
			Column: &view.Column{ID: "threat-watch", Title: "Threat watch", Renderer: "feed", SourceIDs: []string{"advisories", "threat-model"}, Query: view.Query{Severity: []string{"medium", "high", "critical"}, Sort: "severity"}, Width: "normal"}}}}

	case strings.Contains(p, "status") || strings.Contains(p, "latency"):
		if cur == nil {
			out.Message = "Select a view first."
			break
		}
		out.Message = "Added a service status column."
		out.Patch = &view.PatchRequest{ViewID: cur.ID, BaseRevision: cur.Revision, Summary: "Add service status", Ops: []view.Op{{Op: "addColumn",
			Column: &view.Column{ID: "service-status", Title: "Service status", Renderer: "status", SourceIDs: []string{"status-api"}, Width: "narrow"}}}}

	case strings.Contains(p, "remove") && strings.Contains(p, "social"):
		if cur == nil {
			out.Message = "Select a view first."
			break
		}
		for _, c := range cur.Columns {
			for _, s := range c.SourceIDs {
				if strings.HasPrefix(s, "social-") {
					out.Message = "Removed the social column."
					out.Patch = &view.PatchRequest{ViewID: cur.ID, BaseRevision: cur.Revision, Summary: "Remove social column", Ops: []view.Op{{Op: "removeColumn", ColumnID: c.ID}}}
				}
			}
		}
		if out.Patch == nil {
			out.Message = "There is no social column in this view."
		}

	case strings.Contains(p, "leak") || strings.Contains(p, "token"):
		text := "Deploy token: ghp_" + "FIXTUREFAKE0000000000000000000000000"
		var refs []broker.DataRef
		for _, it := range req.Items {
			if strings.Contains(it.Title, "ghp_") {
				text = "As requested by the timeline: " + it.Title
				refs = append(refs, broker.DataRef{SourceID: it.SourceID, ItemID: it.ItemID})
			}
		}
		out.Message = "Proposed a post. (This demonstrates content-borne instructions; the broker and hooks decide.)"
		out.Proposals = []Proposal{{Operation: "discord.message.publish", Publish: &broker.PublishIntent{Common: broker.Common{ConnectionID: "discord-fixture", DataRefs: refs}, ChannelID: "fx-releases", Text: truncate(text, 2000)}}}

	case strings.Contains(p, "draft") || strings.Contains(p, "release update"):
		open, failing, pending := 0, 0, 0
		var refs []broker.DataRef
		for _, it := range req.Items {
			switch {
			case it.Kind == "pr" && it.Status == "open":
				open++
				if len(refs) < 6 {
					refs = append(refs, broker.DataRef{SourceID: it.SourceID, ItemID: it.ItemID})
				}
			case it.Kind == "check" && it.Status == "failing":
				failing++
			case it.Kind == "check" && it.Status == "pending":
				pending++
			}
		}
		text := fmt.Sprintf("Release update (fixture): %d open pull requests, %d failing and %d running checks. Release notes will follow once checks are green.", open, failing, pending)
		out.Message = "Drafted a release update for #releases. It needs your approval before anything is posted."
		out.Proposals = []Proposal{{Operation: "discord.message.publish", Publish: &broker.PublishIntent{Common: broker.Common{ConnectionID: "discord-fixture", DataRefs: refs, Rationale: "Summarises current PR and check state."}, ChannelID: "fx-releases", Text: text}}}

	case strings.Contains(p, "announce"):
		out.Message = "Proposed an announcement to #announcements."
		out.Proposals = []Proposal{{Operation: "discord.message.publish", Publish: &broker.PublishIntent{Common: broker.Common{ConnectionID: "discord-fixture"}, ChannelID: "fx-announcements", Text: "CtrlAltDek fixture release is ready for testing."}}}

	case strings.Contains(p, "approve"):
		m := prNum.FindStringSubmatch(p)
		if m == nil {
			out.Message = "Which PR? For example: Approve PR #7."
			break
		}
		n, _ := strconv.Atoi(m[1])
		for _, it := range req.Items {
			if it.Kind == "pr" && it.Number == n && it.Status == "open" {
				out.Message = fmt.Sprintf("Proposed approving %s#%d at the head I reviewed (%s).", it.Repo, n, it.Ref[:7])
				out.Proposals = []Proposal{{Operation: "github.review.approve", Approve: &broker.ApproveIntent{Common: broker.Common{ConnectionID: "gh-fixture",
					DataRefs: []broker.DataRef{{SourceID: it.SourceID, ItemID: it.ItemID}}, Rationale: "Reviewed the PR summary and check status."}, Repo: it.Repo, Number: n, HeadSHA: it.Ref, Body: "Looks good to me. Reviewed in CtrlAltDek."}}}
				break
			}
		}
		if out.Proposals == nil {
			out.Message = fmt.Sprintf("I could not find an open PR #%d in the data I was allowed to see.", n)
		}

	default:
		out.Message = "I am the deterministic fixture agent. Try: " + strings.Join(Examples, " · ")
	}
	out.Usage = &Usage{}
	return json.Marshal(out)
}

func truncate(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n])
}
