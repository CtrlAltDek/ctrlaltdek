// Package view implements the versioned declarative view contract.
//
// View documents are data only: a closed schema of allowlisted renderers,
// registered source IDs and bounded queries. They cannot carry HTML, scripts,
// URLs, expressions, credentials, action handlers or approval UI. Every change
// (from the operator or an agent) is a typed patch against an expected base
// revision; the server assigns revisions and actors.
package view

import (
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
)

// SchemaVersion is the current view document version.
const SchemaVersion = 1

// Limits on view documents and patches.
const (
	MaxViewsPerWorkspace = 32
	MaxColumns           = 12
	MaxSourcesPerColumn  = 8
	MaxOpsPerPatch       = 32
	MaxHistoryPerView    = 200
)

// Closed sets.
var (
	Renderers = []string{"feed", "list", "table", "status", "summary", "chart"}
	Widths    = []string{"narrow", "normal", "wide"}
	Sorts     = []string{"newest", "oldest", "severity"}
	Sinces    = []string{"1h", "24h", "7d", "30d"}
	TTLs      = map[string]int64{"1h": 3600, "8h": 8 * 3600, "24h": 24 * 3600, "7d": 7 * 24 * 3600}
	Lifetimes = []string{"persistent", "temporary"}
)

// Query is a bounded filter evaluated by the trusted renderer pipeline.
type Query struct {
	Kinds    []string `json:"kinds,omitempty"`
	Status   []string `json:"status,omitempty"`
	Severity []string `json:"severity,omitempty"`
	Text     string   `json:"text,omitempty"`
	Since    string   `json:"since,omitempty"`
	Limit    int      `json:"limit,omitempty"`
	Sort     string   `json:"sort,omitempty"`
}

// Column is one full-height feed column.
type Column struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Renderer  string   `json:"renderer"`
	SourceIDs []string `json:"sourceIds"`
	Query     Query    `json:"query"`
	Width     string   `json:"width"`
}

// View is a stored view document.
type View struct {
	SchemaVersion int      `json:"schemaVersion"`
	ID            string   `json:"id"`
	Title         string   `json:"title"`
	Revision      int64    `json:"revision"`
	Lifetime      string   `json:"lifetime"`
	ExpiresAt     int64    `json:"expiresAt,omitempty"` // unix seconds, server-set
	Columns       []Column `json:"columns"`
}

// Input is the client/agent-supplied shape for creating a view. Server-controlled
// fields (revision, expiresAt, schemaVersion) are deliberately absent so strict
// decoding rejects attempts to set them.
type Input struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Lifetime string   `json:"lifetime"`
	TTL      string   `json:"ttl,omitempty"`
	Columns  []Column `json:"columns"`
}

// SourceResolver answers whether a source ID is registered and readable by views.
type SourceResolver interface {
	Known(id string) bool
}

func (q *Query) validate(path string) error {
	if len(q.Kinds) > len(source.ItemKinds) || len(q.Status) > len(source.ItemStatuses) || len(q.Severity) > len(source.Severities) {
		return schema.Errf(path, "too many filter values")
	}
	for i, k := range q.Kinds {
		if err := schema.OneOf(path+".kinds", k, source.ItemKinds...); err != nil {
			return err
		}
		if indexOf(q.Kinds[:i], k) >= 0 {
			return schema.Errf(path+".kinds", "duplicate value %q", k)
		}
	}
	for i, s := range q.Status {
		if err := schema.OneOf(path+".status", s, source.ItemStatuses...); err != nil {
			return err
		}
		if indexOf(q.Status[:i], s) >= 0 {
			return schema.Errf(path+".status", "duplicate value %q", s)
		}
	}
	for i, s := range q.Severity {
		if err := schema.OneOf(path+".severity", s, source.Severities...); err != nil {
			return err
		}
		if indexOf(q.Severity[:i], s) >= 0 {
			return schema.Errf(path+".severity", "duplicate value %q", s)
		}
	}
	if q.Text != "" {
		if err := schema.Text(path+".text", q.Text, 1, 64); err != nil {
			return err
		}
	}
	if q.Since != "" {
		if err := schema.OneOf(path+".since", q.Since, Sinces...); err != nil {
			return err
		}
	}
	if q.Limit < 0 || q.Limit > 200 {
		return schema.Errf(path+".limit", "must be 0-200")
	}
	if q.Sort != "" {
		if err := schema.OneOf(path+".sort", q.Sort, Sorts...); err != nil {
			return err
		}
	}
	return nil
}

func (c *Column) validate(path string, sources SourceResolver) error {
	if err := schema.Ident(path+".id", c.ID); err != nil {
		return err
	}
	if err := schema.Text(path+".title", c.Title, 1, 48); err != nil {
		return err
	}
	if err := schema.OneOf(path+".renderer", c.Renderer, Renderers...); err != nil {
		return err
	}
	if err := schema.OneOf(path+".width", c.Width, Widths...); err != nil {
		return err
	}
	if len(c.SourceIDs) < 1 || len(c.SourceIDs) > MaxSourcesPerColumn {
		return schema.Errf(path+".sourceIds", "must list 1-%d registered sources", MaxSourcesPerColumn)
	}
	for i, id := range c.SourceIDs {
		if err := schema.Ident(path+".sourceIds", id); err != nil {
			return err
		}
		if indexOf(c.SourceIDs[:i], id) >= 0 {
			return schema.Errf(path+".sourceIds", "duplicate source %q", id)
		}
		if !sources.Known(id) {
			return schema.Errf(path+".sourceIds", "source %q is not registered", id)
		}
	}
	return c.Query.validate(path + ".query")
}

// Validate checks a complete stored view document.
func (v *View) Validate(sources SourceResolver) error {
	if v.SchemaVersion != SchemaVersion {
		return schema.Errf("schemaVersion", "unsupported version %d", v.SchemaVersion)
	}
	if err := schema.Ident("id", v.ID); err != nil {
		return err
	}
	if err := schema.Text("title", v.Title, 1, 64); err != nil {
		return err
	}
	if err := schema.OneOf("lifetime", v.Lifetime, Lifetimes...); err != nil {
		return err
	}
	if v.Lifetime == "temporary" && v.ExpiresAt == 0 {
		return schema.Errf("expiresAt", "temporary views require an expiry")
	}
	if v.Lifetime == "persistent" && v.ExpiresAt != 0 {
		return schema.Errf("expiresAt", "persistent views cannot expire")
	}
	if len(v.Columns) < 1 || len(v.Columns) > MaxColumns {
		return schema.Errf("columns", "must contain 1-%d columns", MaxColumns)
	}
	seen := map[string]bool{}
	for i := range v.Columns {
		c := &v.Columns[i]
		if seen[c.ID] {
			return schema.Errf("columns", "duplicate column id %q", c.ID)
		}
		seen[c.ID] = true
		if err := c.validate("columns["+c.ID+"]", sources); err != nil {
			return err
		}
	}
	return nil
}

// Clone deep-copies a view.
func (v *View) Clone() *View {
	out := *v
	out.Columns = make([]Column, len(v.Columns))
	for i, c := range v.Columns {
		c.SourceIDs = append([]string(nil), c.SourceIDs...)
		c.Query.Kinds = append([]string(nil), c.Query.Kinds...)
		c.Query.Status = append([]string(nil), c.Query.Status...)
		c.Query.Severity = append([]string(nil), c.Query.Severity...)
		out.Columns[i] = c
	}
	return &out
}

func indexOf(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}
