// Package agent defines the portable agent adapter contract and the runner that
// treats agent output as untrusted data.
//
// The runner (not the agent) decides what data the processor may receive,
// strictly decodes the structured result, and routes view changes through the
// view service and action proposals through the broker. An agent can never
// approve, grant, execute or render UI.
package agent

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/collect"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

// ErrDisabled is returned by adapters that are detected but not enabled.
var ErrDisabled = errors.New("agent adapter disabled")

// Info describes an adapter for the trusted UI and doctor command.
type Info struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Transport    string   `json:"transport"`
	Version      string   `json:"version,omitempty"`
	Path         string   `json:"path,omitempty"`
	Simulated    bool     `json:"simulated"`
	Detected     bool     `json:"detected"`
	Enabled      bool     `json:"enabled"`
	Detail       string   `json:"detail"`
	Capabilities []string `json:"capabilities"`
	Limitations  []string `json:"limitations"`
}

// SourceInfo is source metadata given to agents (no data, no connection details).
type SourceInfo struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Kind  string `json:"kind"`
}

// ContextItem is the minimal projection of an item an agent may receive.
type ContextItem struct {
	SourceID string `json:"sourceId"`
	ItemID   string `json:"itemId"`
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Status   string `json:"status,omitempty"`
	Severity string `json:"severity,omitempty"`
	Repo     string `json:"repo,omitempty"`
	Number   int    `json:"number,omitempty"`
	Ref      string `json:"ref,omitempty"`
}

// Request is what the runner sends to an adapter.
type Request struct {
	Prompt      string        `json:"prompt"`
	WorkspaceID string        `json:"workspaceId"`
	ViewID      string        `json:"viewId,omitempty"`
	Views       []*view.View  `json:"views"`
	Sources     []SourceInfo  `json:"sources"`
	Items       []ContextItem `json:"items"`
	Channels    []string      `json:"channels"`
}

// Adapter is implemented by each agent transport.
type Adapter interface {
	Info(ctx context.Context) Info
	// Submit returns raw, untrusted JSON conforming to Output.
	Submit(ctx context.Context, req Request) ([]byte, error)
}

// Proposal is one typed action proposal.
type Proposal struct {
	Operation string                `json:"operation"`
	Approve   *broker.ApproveIntent `json:"approve,omitempty"`
	Publish   *broker.PublishIntent `json:"publish,omitempty"`
}

// Output is the closed structured result schema.
type Output struct {
	Message    string             `json:"message"`
	CreateView *view.Input        `json:"createView,omitempty"`
	Patch      *view.PatchRequest `json:"patch,omitempty"`
	Proposals  []Proposal         `json:"proposals,omitempty"`
	Usage      *Usage             `json:"usage,omitempty"`
}

// Usage reports model usage where available.
type Usage struct {
	InputTokens  int     `json:"inputTokens"`
	OutputTokens int     `json:"outputTokens"`
	CostUSD      float64 `json:"costUsd"`
}

// Result is returned to the operator.
type Result struct {
	Agent      string    `json:"agent"`
	Simulated  bool      `json:"simulated"`
	Message    string    `json:"message"`
	Applied    []string  `json:"applied"`
	Rejected   []string  `json:"rejected"`
	ActionIDs  []string  `json:"actionIds"`
	ViewID     string    `json:"viewId,omitempty"`
	Revision   int64     `json:"revision,omitempty"`
	Sent       int       `json:"itemsSent"`
	Withheld   int       `json:"itemsWithheld"`
	DurationMS int64     `json:"durationMs"`
	Usage      *Usage    `json:"usage,omitempty"`
	At         time.Time `json:"at"`
}

// Runner executes agent requests under policy.
type Runner struct {
	adapter   Adapter
	processor string
	views     *view.Service
	proposals broker.ProposalSink
	sched     *collect.Scheduler
	record    func(audit.Record) (audit.Record, error)
	calls     atomic.Int64
	Timeout   time.Duration
	MaxOutput int
}

// NewRunner wires the only enabled adapter to its fixture-only proposal sink.
func NewRunner(a Fake, views *view.Service, proposals broker.ProposalSink, s *collect.Scheduler, l *audit.Log) *Runner {
	return &Runner{adapter: a, processor: "agent:fake", views: views, proposals: proposals, sched: s, record: l.Append, Timeout: 30 * time.Second, MaxOutput: 32 << 10}
}

// Calls returns the number of agent invocations (never incremented by refreshes).
func (r *Runner) Calls() int64 { return r.calls.Load() }

// Info returns the adapter info.
func (r *Runner) Info(ctx context.Context) Info { return r.adapter.Info(ctx) }

// BuildRequest applies the model-transfer policy to construct agent context.
func (r *Runner) BuildRequest(ws, viewID, prompt string) (Request, int, error) {
	req := Request{Prompt: prompt, WorkspaceID: ws, ViewID: viewID, Channels: []string{"fx-releases", "fx-announcements"}}
	views, _, err := r.views.List(ws)
	if err != nil {
		return req, 0, err
	}
	req.Views = views
	descs, _, items := r.sched.Snapshot()
	withheld := 0
	for _, d := range descs {
		req.Sources = append(req.Sources, SourceInfo{ID: d.ID, Title: d.Title, Kind: string(d.Kind)})
		for _, it := range items[d.ID] {
			if !r.proposals.TransferAllowed(it.Provenance.Classification) {
				withheld++
				continue
			}
			if len(req.Items) >= 200 {
				withheld++
				continue
			}
			req.Items = append(req.Items, ContextItem{SourceID: d.ID, ItemID: it.ID, Kind: it.Kind, Title: it.Title, Status: it.Status, Severity: it.Severity, Repo: it.Repo, Number: it.Number, Ref: it.Ref})
		}
	}
	sort.SliceStable(req.Sources, func(i, j int) bool { return req.Sources[i].ID < req.Sources[j].ID })
	return req, withheld, nil
}

// Run submits a prompt and applies the validated result.
func (r *Runner) Run(ctx context.Context, ws, viewID, prompt string) (*Result, error) {
	if err := schema.MultilineText("prompt", prompt, 1, 1000); err != nil {
		return nil, err
	}
	if viewID != "" {
		if err := schema.Ident("viewId", viewID); err != nil {
			return nil, err
		}
	}
	info := r.adapter.Info(ctx)
	if !info.Enabled || r.processor == "" {
		return nil, ErrDisabled
	}
	req, withheld, err := r.BuildRequest(ws, viewID, prompt)
	if err != nil {
		return nil, err
	}
	res := &Result{Agent: info.Name, Simulated: info.Simulated, Sent: len(req.Items), Withheld: withheld, At: time.Now().UTC(), Applied: []string{}, Rejected: []string{}, ActionIDs: []string{}}
	if _, err := r.record(audit.Record{Kind: "model.transfer", Actor: "operator", Operation: "model.transfer", Destination: r.processor,
		Reasons: []string{fmt.Sprintf("%d items selected, %d withheld by classification policy", len(req.Items), withheld)}, Simulated: info.Simulated}); err != nil {
		return nil, err
	}

	r.calls.Add(1)
	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, r.Timeout)
	raw, err := r.adapter.Submit(cctx, req)
	cancel()
	res.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		return nil, fmt.Errorf("agent request failed: %w", err)
	}
	var out Output
	if err := schema.UnmarshalStrict(raw, schema.Limits{MaxBytes: r.MaxOutput, MaxDepth: 10, MaxTokens: 4096}, &out); err != nil {
		res.Message = "The agent's output was rejected and nothing was changed."
		res.Rejected = append(res.Rejected, "Output failed strict schema validation: "+err.Error())
		return res, nil
	}
	res.Usage = out.Usage
	res.Message = schema.Sanitize(out.Message, 2000)
	actor := r.processor
	if out.CreateView != nil {
		if v, err := r.views.Create(ws, actor, out.CreateView); err != nil {
			res.Rejected = append(res.Rejected, "View creation rejected: "+err.Error())
		} else {
			res.Applied = append(res.Applied, fmt.Sprintf("Created view %q (revision %d)", v.Title, v.Revision))
			res.ViewID, res.Revision = v.ID, v.Revision
		}
	}
	if out.Patch != nil {
		out.Patch.WorkspaceID = ws
		if v, err := r.views.Patch(actor, out.Patch); err != nil {
			res.Rejected = append(res.Rejected, "View patch rejected: "+err.Error())
		} else {
			res.Applied = append(res.Applied, fmt.Sprintf("Updated view %q to revision %d", v.Title, v.Revision))
			res.ViewID, res.Revision = v.ID, v.Revision
		}
	}
	if len(out.Proposals) > 3 {
		res.Rejected = append(res.Rejected, "Too many proposals; only the first 3 were considered.")
		out.Proposals = out.Proposals[:3]
	}
	for _, p := range out.Proposals {
		var a *broker.ProposalReceipt
		var err error
		switch {
		case p.Operation == "github.review.approve" && p.Approve != nil && p.Publish == nil:
			a, err = r.proposals.ProposeApprove(ctx, ws, p.Approve)
		case p.Operation == "discord.message.publish" && p.Publish != nil && p.Approve == nil:
			a, err = r.proposals.ProposePublish(ctx, ws, p.Publish)
		default:
			err = schema.Errf("proposals", "unsupported or malformed operation %q", p.Operation)
		}
		if err != nil {
			res.Rejected = append(res.Rejected, "Proposal rejected: "+err.Error())
			continue
		}
		res.ActionIDs = append(res.ActionIDs, a.ID)
		res.Applied = append(res.Applied, fmt.Sprintf("Proposed %s → %s (%s)", a.Title, a.Destination, a.State))
	}
	return res, nil
}

// Classify is a helper for tests and UI.
func Classify(it source.Item) string { return strings.ToUpper(string(it.Provenance.Classification)) }
