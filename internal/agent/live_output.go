package agent

import (
	"errors"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

// ErrLiveOutput is deliberately generic: untrusted output is not safe to echo
// in logs or in trusted UI error messages.
var ErrLiveOutput = errors.New("live model output rejected")

type liveOutput struct {
	Message string         `json:"message"`
	Patch   *liveViewPatch `json:"patch,omitempty"`
}

type liveViewPatch struct {
	Summary string    `json:"summary,omitempty"`
	Ops     []view.Op `json:"ops"`
}

// DecodeLiveOutput validates a model response against a closed, bounded
// schema and previews its optional patch against the broker-selected snapshot.
// The supplied resolver must limit sources to the caller's authorized scope.
// This function grants no authority: any returned patch must still pass current
// broker policy, operator consent and the view service's revision check.
func DecodeLiveOutput(raw []byte, workspace string, base *view.View, sources view.SourceResolver, now time.Time) (string, *view.PatchRequest, error) {
	var out liveOutput
	if err := schema.UnmarshalStrict(raw, schema.Limits{MaxBytes: adapterprotocol.MaxResultBytes, MaxDepth: 10, MaxTokens: 4096}, &out); err != nil ||
		schema.MultilineText("message", out.Message, 1, 2000) != nil {
		return "", nil, ErrLiveOutput
	}
	if out.Patch == nil {
		return out.Message, nil, nil
	}
	if schema.Ident("workspace", workspace) != nil || base == nil || sources == nil ||
		base.Revision < 1 || now.IsZero() || base.Validate(sources) != nil {
		return "", nil, ErrLiveOutput
	}
	req := &view.PatchRequest{
		WorkspaceID: workspace, ViewID: base.ID, BaseRevision: base.Revision,
		Summary: out.Patch.Summary, Ops: out.Patch.Ops,
	}
	if _, err := view.Apply(base, req, sources, now.Unix()); err != nil {
		return "", nil, ErrLiveOutput
	}
	return out.Message, req, nil
}
