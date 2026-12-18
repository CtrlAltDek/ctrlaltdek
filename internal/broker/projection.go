package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"

	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

type disclosure struct {
	sink          TransferSink
	workspace     string
	terms         processorTerms
	class         source.Classification
	sources       map[string]source.Descriptor
	contributors  []string
	query         string
	items, fields map[string]bool
}

// No caller-supplied labels. Every input to an aggregate, including inputs
// that do not match a search, contributes to the envelope's ceiling.
func (d *disclosure) include(c source.Classification) {
	if source.ClassificationRank(c) > source.ClassificationRank(d.class) {
		d.class = c
	}
}

func (d *disclosure) source(id string) (source.Descriptor, bool) {
	if desc, ok := d.sources[id]; ok {
		return desc, true
	}
	desc, ok := d.sink.b.items.Descriptor(id)
	if !ok || desc.ID != id || !desc.Simulated || !contains(d.terms.Scope.Sources, id) {
		return source.Descriptor{}, false
	}
	if readable, _ := d.sink.b.ReadAllowed(desc); !readable {
		return source.Descriptor{}, false
	}
	d.include(desc.Classification)
	d.sources[id] = desc
	return desc, true
}

func (d *disclosure) observe(desc source.Descriptor, it source.Item) bool {
	p := it.Provenance
	if it.SourceID != desc.ID || it.ID == "" || p.SourceID != desc.ID || p.ConnectionID != desc.ConnectionID ||
		p.Method != "fixture" || !p.Simulated || p.Collector == "" || p.Classification != desc.Classification || p.ContentDigest != it.Digest() {
		return false
	}
	d.include(p.Classification)
	d.contributors = append(d.contributors, digest("observation", []any{it.SourceID, it.ID, p.Collector, p.ContentDigest}))
	return true
}

func (d *disclosure) viewSources(v *view.View) bool {
	d.include(source.Internal)
	for _, c := range v.Columns {
		for _, id := range c.SourceIDs {
			if _, ok := d.source(id); !ok {
				return false
			}
		}
	}
	return true
}

// Inspect the actual serialized shape, including empty containers, instead of
// trusting the projection builder to enumerate the fields it disclosed.
func (d *disclosure) inspect(raw []byte) bool {
	var tree map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if len(raw) > maxTransferBytes || dec.Decode(&tree) != nil || len(tree) == 0 {
		return false
	}
	return d.walk(tree, "", digest("selection", []string{d.workspace, d.query}))
}

func (d *disclosure) walk(value any, path, key string) bool {
	switch v := value.(type) {
	case map[string]any:
		if id, ok := v["itemId"].(string); ok {
			key = digest("item", []any{v["sourceId"], id})
			d.items[key] = true
		} else if id, ok := v["id"].(string); ok {
			key = digest("entity", []string{key, path, id})
		}
		for name, child := range v {
			field := name
			if path != "" {
				field = path + "." + name
			}
			if !contains(d.terms.Scope.Fields, field) || !d.walk(child, field, key) {
				return false
			}
		}
		return true
	case []any:
		for _, child := range v {
			if !d.walk(child, path, key) {
				return false
			}
		}
		value = len(v)
	case string:
		if schema.MultilineText("value", v, 0, 2000) != nil || hooks.ContainsSecret(v) {
			return false
		}
	}
	// Repeated reads of an unchanged field do not spend the budget again.
	// Changes to the value of the same field are new disclosures.
	d.fields[digest("field", []any{key, path, value})] = true
	return true
}

type SourceInfo struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Kind  string `json:"kind"`
}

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

func projectItem(it source.Item) ContextItem {
	return ContextItem{SourceID: it.SourceID, ItemID: it.ID, Kind: it.Kind, Title: hooks.Redact(it.Title),
		Status: it.Status, Severity: it.Severity, Repo: it.Repo, Number: it.Number, Ref: it.Ref}
}

type ColumnRef struct {
	ID        string   `json:"id"`
	SourceIDs []string `json:"sourceIds"`
}

// ModelRequest is the complete fixture adapter input, not a view document.
// View identity and the optimistic concurrency token stay with the runner.
type ModelRequest struct {
	Model      string `json:"model"`
	Parameters struct {
		MaxOutputBytes int `json:"maxOutputBytes"`
	} `json:"parameters"`
	Prompt      string        `json:"prompt"`
	WorkspaceID string        `json:"workspaceId"`
	Selected    bool          `json:"selected"`
	Columns     []ColumnRef   `json:"columns"`
	Sources     []SourceInfo  `json:"sources"`
	Items       []ContextItem `json:"items"`
	Count       int           `json:"count"`
}

// ReleaseRequest returns only local bookkeeping to the runner. The adapter
// receives the newly constructed projection exclusively through deliver.
func (s TransferSink) ReleaseRequest(ctx context.Context, ws, viewID, prompt string, maxOutput int, deliver func(ModelRequest)) (revision int64, withheld int, err error) {
	d := s.begin(ws, ModelRequestOp)
	if d == nil || deliver == nil || schema.MultilineText("prompt", prompt, 1, 1000) != nil ||
		hooks.ContainsSecret(prompt) || maxOutput < 1 || maxOutput > 32<<10 {
		return 0, 0, s.deny()
	}
	d.include(source.Internal) // operator input, workspace and selection
	req := ModelRequest{Model: "fake-v1", Prompt: prompt, WorkspaceID: ws, Selected: viewID != ""}
	req.Parameters.MaxOutputBytes = maxOutput
	if req.Selected {
		if s.views == nil || schema.Ident("view", viewID) != nil {
			return 0, 0, s.deny()
		}
		v, err := s.views.Get(ws, viewID)
		if err != nil {
			return 0, 0, s.deny()
		}
		revision = v.Revision
		// Omit the entire column projection for a mixed-scope view, not
		// just individual source IDs. No title, revision or hidden count.
		if d.viewSources(v) {
			for _, c := range v.Columns {
				req.Columns = append(req.Columns, ColumnRef{c.ID, slices.Clone(c.SourceIDs)})
			}
		}
	}
	descs, _, items := s.b.items.Snapshot()
	for _, desc := range descs {
		if !contains(d.terms.Scope.Sources, desc.ID) {
			withheld += len(items[desc.ID])
			continue
		}
		current, ok := d.source(desc.ID)
		if !ok || current.Classification != desc.Classification || current.ConnectionID != desc.ConnectionID {
			return 0, 0, s.deny()
		}
		req.Sources = append(req.Sources, SourceInfo{current.ID, current.Title, string(current.Kind)})
		for _, it := range items[desc.ID] {
			if len(req.Items) >= 200 || !d.observe(current, it) {
				return 0, 0, s.deny()
			}
			req.Items = append(req.Items, projectItem(it))
		}
	}
	req.Count = len(req.Items)
	// Hand off only the serialized projection covered by the release digest,
	// never the original slices or a future non-wire field.
	var decodeErr error
	if err := d.release(ctx, req, func(raw []byte) {
		var approved ModelRequest
		if decodeErr = json.Unmarshal(raw, &approved); decodeErr == nil {
			deliver(approved)
		}
	}); err != nil {
		return 0, 0, err
	}
	if decodeErr != nil {
		return 0, 0, s.deny()
	}
	return revision, withheld, nil
}
