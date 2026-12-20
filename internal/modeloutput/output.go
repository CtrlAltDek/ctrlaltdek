// Package modeloutput validates untrusted provider output without granting
// authority to modify views.
package modeloutput

import (
	"errors"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

var ErrInvalid = errors.New("live model output rejected")

type output struct {
	Message string `json:"message"`
	Patch   *patch `json:"patch,omitempty"`
}

type patch struct {
	Summary string    `json:"summary,omitempty"`
	Ops     []view.Op `json:"ops"`
}

// Decode binds an optional validated patch to a broker-selected snapshot. The
// caller supplies a resolver limited to authorized sources and must still
// enforce current policy, consent and revision checks before any mutation.
func Decode(raw []byte, workspace string, base *view.View, sources view.SourceResolver, now time.Time) (string, *view.PatchRequest, error) {
	var out output
	if err := schema.UnmarshalStrict(raw, schema.Limits{MaxBytes: adapterprotocol.MaxResultBytes, MaxDepth: 10, MaxTokens: 4096}, &out); err != nil ||
		schema.MultilineText("message", out.Message, 1, 2000) != nil {
		return "", nil, ErrInvalid
	}
	if out.Patch == nil {
		return out.Message, nil, nil
	}
	if schema.Ident("workspace", workspace) != nil || base == nil || sources == nil ||
		base.Revision < 1 || now.IsZero() || base.Validate(sources) != nil {
		return "", nil, ErrInvalid
	}
	req := &view.PatchRequest{
		WorkspaceID: workspace, ViewID: base.ID, BaseRevision: base.Revision,
		Summary: out.Patch.Summary, Ops: out.Patch.Ops,
	}
	if _, err := view.Apply(base, req, sources, now.Unix()); err != nil {
		return "", nil, ErrInvalid
	}
	return out.Message, req, nil
}
