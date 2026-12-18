// Package agent defines the portable agent adapter contract and the runner that
// treats agent output as untrusted data.
//
// The broker releases the complete request. The runner strictly decodes
// the structured result and routes view changes through the
// view service and action proposals through the broker. An agent can never
// approve, grant, execute or render UI.
package agent

import (
	"context"
	"errors"
	"fmt"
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

type Request = broker.ModelRequest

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
	transfers broker.TransferSink
	calls     atomic.Int64
	Timeout   time.Duration
	MaxOutput int
}

// NewRunner wires the only enabled adapter to its fixture-only proposal sink.
func NewRunner(a Fake, views *view.Service, proposals broker.ProposalSink, s *collect.Scheduler, l *audit.Log) *Runner {
	return &Runner{adapter: a, processor: "agent:fake", views: views, proposals: proposals,
		transfers: proposals.FixtureRequests(views, s, l), Timeout: 30 * time.Second, MaxOutput: 32 << 10}
}

// Calls returns the number of agent invocations (never incremented by refreshes).
func (r *Runner) Calls() int64 { return r.calls.Load() }

// Info returns the adapter info.
func (r *Runner) Info(ctx context.Context) Info { return r.adapter.Info(ctx) }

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
	res := &Result{Agent: info.Name, Simulated: info.Simulated, At: time.Now().UTC(), Applied: []string{}, Rejected: []string{}, ActionIDs: []string{}}
	var raw []byte
	var submitErr error
	maxOutput := r.MaxOutput
	revision, withheld, err := r.transfers.ReleaseRequest(ctx, ws, viewID, prompt, maxOutput, func(req Request) {
		res.Sent = req.Count
		r.calls.Add(1)
		start := time.Now()
		cctx, cancel := context.WithTimeout(ctx, r.Timeout)
		defer cancel()
		raw, submitErr = r.adapter.Submit(cctx, req)
		res.DurationMS = time.Since(start).Milliseconds()
	})
	if err != nil {
		return nil, err
	}
	res.Withheld = withheld
	if submitErr != nil {
		return nil, fmt.Errorf("agent request failed: %w", submitErr)
	}
	var out Output
	if err := schema.UnmarshalStrict(raw, schema.Limits{MaxBytes: maxOutput, MaxDepth: 10, MaxTokens: 4096}, &out); err != nil {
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
	if out.Patch != nil && (revision == 0 || out.Patch.WorkspaceID != "" || out.Patch.ViewID != "" || out.Patch.BaseRevision != 0) {
		res.Rejected = append(res.Rejected, "View patch rejected: only the selected view can be patched.")
	} else if out.Patch != nil {
		out.Patch.WorkspaceID, out.Patch.ViewID, out.Patch.BaseRevision = ws, viewID, revision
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
