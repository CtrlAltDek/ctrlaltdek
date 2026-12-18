package view

import (
	"fmt"
	"strings"

	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

// Op is one typed patch operation. Only the fields relevant to Op may be set.
type Op struct {
	Op       string         `json:"op"`
	Title    *string        `json:"title,omitempty"`
	Column   *Column        `json:"column,omitempty"`
	ColumnID string         `json:"columnId,omitempty"`
	Index    *int           `json:"index,omitempty"`
	Changes  *ColumnChanges `json:"changes,omitempty"`
	Lifetime string         `json:"lifetime,omitempty"`
	TTL      string         `json:"ttl,omitempty"`
}

// ColumnChanges lists replaceable column fields. Nil means unchanged.
type ColumnChanges struct {
	Title     *string  `json:"title,omitempty"`
	Renderer  *string  `json:"renderer,omitempty"`
	Width     *string  `json:"width,omitempty"`
	SourceIDs []string `json:"sourceIds,omitempty"`
	Query     *Query   `json:"query,omitempty"`
}

// PatchRequest proposes changes to one view at an expected base revision.
type PatchRequest struct {
	WorkspaceID  string `json:"workspaceId"`
	ViewID       string `json:"viewId"`
	BaseRevision int64  `json:"baseRevision"`
	Summary      string `json:"summary,omitempty"`
	Ops          []Op   `json:"ops"`
}

// OpNames is the closed set of patch operations.
var OpNames = []string{"setTitle", "addColumn", "removeColumn", "updateColumn", "moveColumn", "setLifetime"}

func (o *Op) shape(path string) error {
	set := map[string]bool{
		"title":    o.Title != nil,
		"column":   o.Column != nil,
		"columnId": o.ColumnID != "",
		"index":    o.Index != nil,
		"changes":  o.Changes != nil,
		"lifetime": o.Lifetime != "",
		"ttl":      o.TTL != "",
	}
	allowed := map[string][]string{
		"setTitle":     {"title"},
		"addColumn":    {"column", "index"},
		"removeColumn": {"columnId"},
		"updateColumn": {"columnId", "changes"},
		"moveColumn":   {"columnId", "index"},
		"setLifetime":  {"lifetime", "ttl"},
	}
	required := map[string][]string{
		"setTitle":     {"title"},
		"addColumn":    {"column"},
		"removeColumn": {"columnId"},
		"updateColumn": {"columnId", "changes"},
		"moveColumn":   {"columnId", "index"},
		"setLifetime":  {"lifetime"},
	}
	ok, known := allowed[o.Op]
	if !known {
		return schema.Errf(path+".op", "must be one of %s", strings.Join(OpNames, ", "))
	}
	for field, present := range set {
		if present && indexOf(ok, field) < 0 {
			return schema.Errf(path, "field %q not permitted for %s", field, o.Op)
		}
	}
	for _, f := range required[o.Op] {
		if !set[f] {
			return schema.Errf(path, "%s requires %q", o.Op, f)
		}
	}
	return nil
}

// apply mutates v according to the op. Validation of the full result happens afterwards.
func (o *Op) apply(v *View, path string, now int64) error {
	if err := o.shape(path); err != nil {
		return err
	}
	find := func() (int, error) {
		for i, c := range v.Columns {
			if c.ID == o.ColumnID {
				return i, nil
			}
		}
		return -1, schema.Errf(path+".columnId", "no column %q", o.ColumnID)
	}
	switch o.Op {
	case "setTitle":
		v.Title = *o.Title
	case "addColumn":
		idx := len(v.Columns)
		if o.Index != nil {
			if *o.Index < 0 || *o.Index > len(v.Columns) {
				return schema.Errf(path+".index", "out of range")
			}
			idx = *o.Index
		}
		c := *o.Column
		v.Columns = append(v.Columns, Column{})
		copy(v.Columns[idx+1:], v.Columns[idx:])
		v.Columns[idx] = c
	case "removeColumn":
		i, err := find()
		if err != nil {
			return err
		}
		v.Columns = append(v.Columns[:i], v.Columns[i+1:]...)
	case "updateColumn":
		i, err := find()
		if err != nil {
			return err
		}
		c := &v.Columns[i]
		ch := o.Changes
		if ch.Title != nil {
			c.Title = *ch.Title
		}
		if ch.Renderer != nil {
			c.Renderer = *ch.Renderer
		}
		if ch.Width != nil {
			c.Width = *ch.Width
		}
		if ch.SourceIDs != nil {
			c.SourceIDs = append([]string(nil), ch.SourceIDs...)
		}
		if ch.Query != nil {
			c.Query = *ch.Query
		}
	case "moveColumn":
		i, err := find()
		if err != nil {
			return err
		}
		if *o.Index < 0 || *o.Index >= len(v.Columns) {
			return schema.Errf(path+".index", "out of range")
		}
		c := v.Columns[i]
		v.Columns = append(v.Columns[:i], v.Columns[i+1:]...)
		j := *o.Index
		v.Columns = append(v.Columns, Column{})
		copy(v.Columns[j+1:], v.Columns[j:])
		v.Columns[j] = c
	case "setLifetime":
		if err := schema.OneOf(path+".lifetime", o.Lifetime, Lifetimes...); err != nil {
			return err
		}
		if o.Lifetime == "persistent" {
			if o.TTL != "" {
				return schema.Errf(path+".ttl", "persistent views cannot have a ttl")
			}
			v.Lifetime, v.ExpiresAt = "persistent", 0
			break
		}
		secs, ok := TTLs[o.TTL]
		if !ok {
			return schema.Errf(path+".ttl", "must be one of 1h, 8h, 24h, 7d")
		}
		v.Lifetime, v.ExpiresAt = "temporary", now+secs
	}
	return nil
}

// Apply returns a new view with all ops applied and validated, or an error
// leaving the original untouched.
func Apply(base *View, req *PatchRequest, sources SourceResolver, now int64) (*View, error) {
	if len(req.Ops) == 0 || len(req.Ops) > MaxOpsPerPatch {
		return nil, schema.Errf("ops", "must contain 1-%d operations", MaxOpsPerPatch)
	}
	if req.Summary != "" {
		if err := schema.Text("summary", req.Summary, 1, 140); err != nil {
			return nil, err
		}
	}
	next := base.Clone()
	for i := range req.Ops {
		if err := req.Ops[i].apply(next, fmt.Sprintf("ops[%d]", i), now); err != nil {
			return nil, err
		}
	}
	if err := next.Validate(sources); err != nil {
		return nil, err
	}
	return next, nil
}
