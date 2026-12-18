package broker

import (
	"bytes"
	"context"
	"strings"

	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

const (
	SourcesOp    = "sources.list"
	ItemsOp      = "items.query"
	ViewsOp      = "views.list"
	ViewOp       = "view.get"
	StatusOp     = "action.status"
	AckOp        = "proposal.ack"
	ValidationOp = "validation.error"
	ErrorOp      = "protocol.error"
	denial       = `{"error":"denied"}`
)

func transferOperation(op string) bool {
	switch op {
	case ModelRequestOp, SourcesOp, ItemsOp, ViewsOp, ViewOp, StatusOp, AckOp, ValidationOp, ErrorOp:
		return true
	}
	return false
}

// ResponseEnvelope is the closed, provider-neutral projection. Handlers can
// select trusted records, never supply response text, error details or labels.
type ResponseEnvelope struct {
	Structured *ResponseContent `json:"structured,omitempty"`
	Text       string           `json:"text"`
	Error      string           `json:"error,omitempty"`
	Count      *int             `json:"count,omitempty"`
	Cursor     *int             `json:"cursor,omitempty"`
}

type ResponseContent struct {
	Sources      []SourceInfo  `json:"sources,omitempty"`
	Items        []ContextItem `json:"items,omitempty"`
	Views        []ViewInfo    `json:"views,omitempty"`
	ActionID     string        `json:"actionId,omitempty"`
	Status       string        `json:"status,omitempty"`
	Acknowledged bool          `json:"acknowledged,omitempty"`
}

type ViewInfo struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Revision int64  `json:"revision"`
}

// Response returns only the authorized bytes or the same constant denial.
// No transport, live identity or response grant is installed by the app.
func (s TransferSink) Response(ctx context.Context, ws, op string, selector []byte) []byte {
	d := s.begin(ws, op)
	if d == nil {
		s.deny()
		return []byte(denial)
	}
	envelope, ok := d.response(op, selector)
	if !ok {
		s.deny()
		return []byte(denial)
	}
	var result []byte
	if err := d.release(ctx, envelope, func(raw []byte) { result = raw }); err != nil {
		return []byte(denial)
	}
	return result
}

func (d *disclosure) response(op string, raw []byte) (ResponseEnvelope, bool) {
	var out ResponseEnvelope
	decode := func(v any) bool {
		return len(raw) <= 4096 && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) &&
			schema.UnmarshalStrict(raw, schema.Limits{MaxBytes: 4096, MaxDepth: 3, MaxTokens: 64}, v) == nil
	}
	content := &ResponseContent{}
	out.Structured = content
	switch op {
	case ValidationOp, ErrorOp:
		if !decode(&struct{}{}) {
			return out, false
		}
		if op == ValidationOp {
			return ResponseEnvelope{Error: "invalid_request", Text: "Invalid request."}, true
		}
		return ResponseEnvelope{Error: "unavailable", Text: "Unavailable."}, true
	case SourcesOp:
		if !decode(&struct{}{}) || len(d.terms.Scope.Sources) == 0 {
			return out, false
		}
		for _, id := range d.terms.Scope.Sources {
			desc, ok := d.source(id)
			if !ok {
				return out, false
			}
			content.Sources = append(content.Sources, SourceInfo{desc.ID, desc.Title, string(desc.Kind)})
		}
		out.Text, out.Count = "Sources.", new(len(content.Sources))
	case ItemsOp:
		var q struct {
			Sources []string `json:"sources"`
			Search  string   `json:"search"`
			Cursor  int      `json:"cursor"`
		}
		if !decode(&q) || len(q.Sources) == 0 || len(q.Sources) > 8 || q.Cursor < 0 || schema.Text("search", q.Search, 0, 100) != nil ||
			(q.Search != "" && !contains(d.terms.Scope.Fields, "structured.items.title")) {
			return out, false
		}
		// Counts and cursors from different searches are distinct disclosures
		// even when both happen to be zero.
		d.query = digest("query", q)
		_, _, items := d.sink.b.items.Snapshot()
		total := 0
		for i, id := range q.Sources {
			desc, ok := d.source(id)
			if !ok || contains(q.Sources[:i], id) {
				return out, false
			}
			for _, it := range items[id] {
				if !d.observe(desc, it) {
					return out, false
				}
				item := projectItem(it)
				if !strings.Contains(item.Title, q.Search) {
					continue
				}
				// Even an off-page match contributes to the disclosed total.
				d.items[digest("item", []string{item.SourceID, item.ItemID})] = true
				if total >= q.Cursor && len(content.Items) < 25 {
					content.Items = append(content.Items, item)
				}
				total++
			}
		}
		out.Text, out.Count = "Results.", &total
		if q.Cursor < total-len(content.Items) {
			out.Cursor = new(q.Cursor + len(content.Items))
		}
	case ViewOp, ViewsOp:
		d.include(source.Internal)
		if d.sink.views == nil {
			return out, false
		}
		var views []*view.View
		if op == ViewOp {
			var q struct {
				ID string `json:"viewId"`
			}
			if !decode(&q) || schema.Ident("viewId", q.ID) != nil {
				return out, false
			}
			v, err := d.sink.views.Get(d.workspace, q.ID)
			if err != nil {
				return out, false
			}
			views = []*view.View{v}
		} else {
			if !decode(&struct{}{}) {
				return out, false
			}
			var err error
			views, _, err = d.sink.views.List(d.workspace)
			if err != nil {
				return out, false
			}
		}
		for _, v := range views {
			if !d.viewSources(v) {
				return out, false
			}
			content.Views = append(content.Views, ViewInfo{v.ID, v.Title, v.Revision})
		}
		out.Text, out.Count = "Views.", new(len(content.Views))
	case StatusOp, AckOp:
		var q struct {
			ID string `json:"actionId"`
		}
		if !decode(&q) {
			return out, false
		}
		a, err := d.sink.b.Action(q.ID)
		want := d.terms.Binding
		want.Workspace = d.workspace
		if err != nil || a.Effective.Binding != want || !a.Effective.ProvenanceKnown ||
			a.Effective.Digest != a.Effective.ComputeDigest() || !d.sink.b.current(&a.Effective) {
			return out, false
		}
		d.include(source.Internal)
		d.include(a.Effective.MaxClassification)
		for _, ref := range a.Effective.Data {
			desc, ok := d.source(ref.SourceID)
			if !ok || !ref.Known || desc.ConnectionID != ref.ConnectionID {
				return out, false
			}
			d.include(ref.Classification)
		}
		content.ActionID = a.ID
		if op == AckOp {
			content.Acknowledged, out.Text = true, "Proposal recorded."
		} else {
			content.Status, out.Text = a.State, "Action status."
		}
	default:
		return out, false
	}
	return out, true
}
