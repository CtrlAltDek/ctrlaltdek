package agent

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

type allowedLiveSources map[string]bool

func (s allowedLiveSources) Known(id string) bool { return s[id] }

func liveView() *view.View {
	return &view.View{
		SchemaVersion: view.SchemaVersion, ID: "selected", Title: "Current",
		Revision: 7, Lifetime: "persistent",
		Columns: []view.Column{{
			ID: "news", Title: "News", Renderer: "feed", Width: "normal",
			SourceIDs: []string{"allowed"},
		}},
	}
}

func TestDecodeLiveOutputBindsValidatedPatchToSelectedRevision(t *testing.T) {
	base := liveView()
	raw := []byte(`{"message":"Updated title","patch":{"summary":"Rename","ops":[{"op":"setTitle","title":"New title"}]}}`)
	message, patch, err := DecodeLiveOutput(raw, "personal", base, allowedLiveSources{"allowed": true}, time.Now())
	if err != nil || message != "Updated title" || patch == nil {
		t.Fatalf("valid result rejected: %v", err)
	}
	if patch.WorkspaceID != "personal" || patch.ViewID != "selected" || patch.BaseRevision != 7 ||
		base.Title != "Current" || *patch.Ops[0].Title != "New title" {
		t.Fatal("patch is not bound to the selected snapshot or changed it")
	}
	message, patch, err = DecodeLiveOutput([]byte(`{"message":"No changes"}`), "", nil, nil, time.Time{})
	if err != nil || message != "No changes" || patch != nil {
		t.Fatalf("message-only response rejected: %v", err)
	}
}

func TestDecodeLiveOutputRejectsUntrustedAuthorityAndMalformedPatch(t *testing.T) {
	for _, raw := range []string{
		`{"message":"x","tools":[{"command":"whoami"}]}`,
		`{"message":"x","proposals":[]}`,
		`{"message":"x","patch":{"workspaceId":"other","ops":[{"op":"setTitle","title":"x"}]}}`,
		`{"message":"x","patch":{"viewId":"","ops":[{"op":"setTitle","title":"x"}]}}`,
		`{"message":"x","patch":{"baseRevision":7,"ops":[{"op":"setTitle","title":"x"}]}}`,
		`{"message":"x","patch":{"ops":[{"op":"setTitle","title":"x","command":"whoami"}]}}`,
		`{"message":"x","patch":{"ops":[{"op":"updateColumn","columnId":"news","changes":{"sourceIds":["other"]}}]}}`,
		`{"message":"x","patch":{"ops":[{"op":"unknown"}]}}`,
		`{"message":"x","message":"y"}`,
		`{"message":"` + strings.Repeat("x", 2001) + `"}`,
	} {
		message, patch, err := DecodeLiveOutput([]byte(raw), "personal", liveView(), allowedLiveSources{"allowed": true}, time.Now())
		if !errors.Is(err, ErrLiveOutput) || message != "" || patch != nil || err.Error() != ErrLiveOutput.Error() {
			t.Fatalf("invalid result was accepted or echoed: %v", err)
		}
	}
}

func TestDecodeLiveOutputRequiresBrokerSelectedSnapshot(t *testing.T) {
	raw := []byte(`{"message":"x","patch":{"ops":[{"op":"setTitle","title":"x"}]}}`)
	for _, tc := range []struct {
		ws      string
		base    *view.View
		sources view.SourceResolver
		now     time.Time
	}{
		{"personal", nil, allowedLiveSources{"allowed": true}, time.Now()},
		{"", liveView(), allowedLiveSources{"allowed": true}, time.Now()},
		{"personal", liveView(), nil, time.Now()},
		{"personal", liveView(), allowedLiveSources{"allowed": true}, time.Time{}},
	} {
		if _, _, err := DecodeLiveOutput(raw, tc.ws, tc.base, tc.sources, tc.now); !errors.Is(err, ErrLiveOutput) {
			t.Fatalf("missing trusted context accepted: %v", err)
		}
	}
}
