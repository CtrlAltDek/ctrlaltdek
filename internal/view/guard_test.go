package view

import "testing"

func TestGuardedPatchCannotEscapeOrMutateCommittedDocument(t *testing.T) {
	s := newSvc(t)
	if _, err := s.Create("personal", "operator", baseInput()); err != nil {
		t.Fatal(err)
	}
	title := "Reviewed title"
	req := &PatchRequest{WorkspaceID: "personal", ViewID: "release-watch", BaseRevision: 1,
		Ops: []Op{{Op: "setTitle", Title: &title}}}
	var escaped func() error
	if result, _, err := s.GuardedPatch(req, func(_ *View, _ Revision, commit func() error) error {
		escaped = commit
		return nil
	}); err == nil || result != nil {
		t.Fatal("guard returned success without a committed write")
	}
	if err := escaped(); err == nil {
		t.Fatal("escaped write remained live")
	}
	current, _ := s.Get("personal", "release-watch")
	if current.Revision != 1 {
		t.Fatal("escaped write changed the view")
	}
	result, _, err := s.GuardedPatch(req, func(base *View, next Revision, commit func() error) error {
		base.Title = "Changed base copy"
		next.Doc.Title = "Changed revision copy"
		if err := commit(); err != nil {
			return err
		}
		if err := commit(); err == nil {
			t.Error("guard committed twice")
		}
		return nil
	})
	if err != nil || result.Title != title || result.Revision != 2 {
		t.Fatalf("guard changed the reviewed write: %v", err)
	}
}
