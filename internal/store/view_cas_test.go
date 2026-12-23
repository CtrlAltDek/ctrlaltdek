package store

import (
	"errors"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

type viewCASSources struct{}

func (viewCASSources) Known(string) bool { return true }

func TestIndependentViewServicesCannotOverwriteDurableRevision(t *testing.T) {
	s, err := Open(t.Context(), Config{Mode: Memory, Vault: vault.NewFixture(), Profile: testMemoryProfile})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	first, err := view.NewService(s, viewCASSources{}, []string{"personal"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = first.Create("personal", "operator", &view.Input{ID: "selected", Title: "Original", Lifetime: "persistent",
		Columns: []view.Column{{ID: "news", Title: "News", Renderer: "feed", Width: "normal", SourceIDs: []string{"known"}}}})
	if err != nil {
		t.Fatal(err)
	}
	stale, err := view.NewService(s, viewCASSources{}, []string{"personal"})
	if err != nil {
		t.Fatal(err)
	}
	winner, loser := "Winner", "Loser"
	patch := func(title *string) *view.PatchRequest {
		return &view.PatchRequest{WorkspaceID: "personal", ViewID: "selected",
			BaseRevision: 1, Ops: []view.Op{{Op: "setTitle", Title: title}}}
	}
	if _, err := first.Patch("operator", patch(&winner)); err != nil {
		t.Fatal(err)
	}
	_, err = stale.Patch("operator", patch(&loser))
	var conflict *view.ConflictError
	if !errors.As(err, &conflict) || conflict.Current != 2 {
		t.Fatalf("stale service overwrote revision: %v", err)
	}
	reloaded, err := view.NewService(s, viewCASSources{}, []string{"personal"})
	if err != nil {
		t.Fatal(err)
	}
	current, _ := reloaded.Get("personal", "selected")
	if current.Revision != 2 || current.Title != winner {
		t.Fatal("durable concurrent winner lost")
	}
}
