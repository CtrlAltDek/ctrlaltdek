package agent

import (
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/modeloutput"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

// ErrLiveOutput is deliberately generic: untrusted output is not safe to echo
// in logs or in trusted UI error messages.
var ErrLiveOutput = modeloutput.ErrInvalid

// DecodeLiveOutput validates a model response against a closed, bounded
// schema and previews its optional patch against the broker-selected snapshot.
// The supplied resolver must limit sources to the caller's authorized scope.
// This function grants no authority: any returned patch must still pass current
// broker policy, operator consent and the view service's revision check.
func DecodeLiveOutput(raw []byte, workspace string, base *view.View, sources view.SourceResolver, now time.Time) (string, *view.PatchRequest, error) {
	return modeloutput.Decode(raw, workspace, base, sources, now)
}
