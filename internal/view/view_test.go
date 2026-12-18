package view

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

type known map[string]bool

func (k known) Known(id string) bool { return k[id] }

var testSources = known{"gh-prs": true, "gh-checks": true, "advisories": true}

func newSvc(t *testing.T) *Service {
	t.Helper()
	s, err := NewService(&MemoryStore{}, testSources, []string{"personal"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func baseInput() *Input {
	return &Input{ID: "release-watch", Title: "Release watch", Lifetime: "persistent", Columns: []Column{
		{ID: "reviews", Title: "Needs review", Renderer: "feed", SourceIDs: []string{"gh-prs"}, Query: Query{Status: []string{"open"}}, Width: "normal"},
	}}
}

func TestCreatePatchHistoryRestore(t *testing.T) {
	s := newSvc(t)
	v, err := s.Create("personal", "operator", baseInput())
	if err != nil {
		t.Fatal(err)
	}
	if v.Revision != 1 {
		t.Fatalf("revision %d", v.Revision)
	}
	title := "Release watch v2"
	idx := 0
	v2, err := s.Patch("agent:fake", &PatchRequest{WorkspaceID: "personal", ViewID: v.ID, BaseRevision: 1, Ops: []Op{
		{Op: "setTitle", Title: &title},
		{Op: "addColumn", Index: &idx, Column: &Column{ID: "checks", Title: "Failing checks", Renderer: "list", SourceIDs: []string{"gh-checks"}, Query: Query{Status: []string{"failing"}}, Width: "narrow"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if v2.Revision != 2 || v2.Title != title || v2.Columns[0].ID != "checks" {
		t.Fatalf("unexpected %+v", v2)
	}
	r3, err := s.Restore("personal", "operator", v.ID, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if r3.Revision != 3 || r3.Title != "Release watch" || len(r3.Columns) != 1 {
		t.Fatalf("restore %+v", r3)
	}
	h, _ := s.History("personal", v.ID)
	if len(h) != 3 || h[0].Revision != 3 || h[1].Actor != "agent:fake" {
		t.Fatalf("history %+v", h)
	}
}

func TestStalePatchRejectedAndPreserved(t *testing.T) {
	s := newSvc(t)
	s.Create("personal", "operator", baseInput())
	title := "x"
	_, err := s.Patch("agent:fake", &PatchRequest{WorkspaceID: "personal", ViewID: "release-watch", BaseRevision: 7, Ops: []Op{{Op: "setTitle", Title: &title}}})
	var ce *ConflictError
	if !errors.As(err, &ce) || ce.Current != 1 {
		t.Fatalf("expected conflict, got %v", err)
	}
	v, _ := s.Get("personal", "release-watch")
	if v.Title != "Release watch" || v.Revision != 1 {
		t.Fatalf("view changed: %+v", v)
	}
}

func TestInvalidPatchesRejectedAtomically(t *testing.T) {
	bad := []string{
		// unknown fields that would carry executable or network content
		`{"workspaceId":"personal","viewId":"release-watch","baseRevision":1,"ops":[{"op":"setTitle","title":"x","html":"<img onerror=alert(1)>"}]}`,
		`{"workspaceId":"personal","viewId":"release-watch","baseRevision":1,"ops":[{"op":"addColumn","column":{"id":"x","title":"x","renderer":"feed","sourceIds":["gh-prs"],"query":{},"width":"normal","url":"http://169.254.169.254/"}}]}`,
		`{"workspaceId":"personal","viewId":"release-watch","baseRevision":1,"ops":[{"op":"addColumn","column":{"id":"x","title":"x","renderer":"feed","sourceIds":["gh-prs"],"query":{"expr":"process.exit()"},"width":"normal"}}]}`,
		`{"workspaceId":"personal","viewId":"release-watch","baseRevision":1,"ops":[{"op":"setTitle","title":"x"}],"actor":"operator"}`,
		`{"workspaceId":"personal","viewId":"release-watch","baseRevision":1,"ops":[{"op":"setTitle","title":"x"}],"approve":true}`,
	}
	for _, in := range bad {
		var req PatchRequest
		if err := schema.UnmarshalStrict([]byte(in), schema.DefaultLimits, &req); err == nil {
			t.Errorf("strict decode accepted %s", in)
		}
	}

	s := newSvc(t)
	s.Create("personal", "operator", baseInput())
	ten := 10
	ok0 := "x"
	evil := "evil\u202Etxt"
	semantic := []Op{
		{Op: "addColumn", Column: &Column{ID: "x", Title: "x", Renderer: "iframe", SourceIDs: []string{"gh-prs"}, Width: "normal"}},
		{Op: "addColumn", Column: &Column{ID: "x", Title: "x", Renderer: "feed", SourceIDs: []string{"../../etc/passwd"}, Width: "normal"}},
		{Op: "addColumn", Column: &Column{ID: "x", Title: "x", Renderer: "feed", SourceIDs: []string{"unregistered"}, Width: "normal"}},
		{Op: "addColumn", Column: &Column{ID: "reviews", Title: "dup", Renderer: "feed", SourceIDs: []string{"gh-prs"}, Width: "normal"}},
		{Op: "addColumn", Column: &Column{ID: "x", Title: "x", Renderer: "feed", SourceIDs: []string{"gh-prs"}, Width: "normal", Query: Query{Text: "a\nb"}}},
		{Op: "addColumn", Column: &Column{ID: "x", Title: "x", Renderer: "feed", SourceIDs: []string{"gh-prs"}, Width: "normal", Query: Query{Limit: 100000}}},
		{Op: "removeColumn", ColumnID: "reviews"}, // would leave zero columns
		{Op: "moveColumn", ColumnID: "reviews", Index: &ten},
		{Op: "setTitle", Title: &evil},
		{Op: "setTitle", ColumnID: "reviews", Title: &evil},
		{Op: "setLifetime", Lifetime: "temporary", TTL: "100y"},
		{Op: "grantCapability", Title: &ok0},
	}
	for i, op := range semantic {
		_, err := s.Patch("agent:fake", &PatchRequest{WorkspaceID: "personal", ViewID: "release-watch", BaseRevision: 1, Ops: []Op{op}})
		if err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	// A valid op followed by an invalid one must not partially apply.
	ok := "fine"
	_, err := s.Patch("agent:fake", &PatchRequest{WorkspaceID: "personal", ViewID: "release-watch", BaseRevision: 1, Ops: []Op{{Op: "setTitle", Title: &ok}, semantic[0]}})
	if err == nil {
		t.Fatal("accepted mixed patch")
	}
	v, _ := s.Get("personal", "release-watch")
	if v.Revision != 1 || v.Title != "Release watch" {
		t.Fatalf("partial apply: %+v", v)
	}
}

func TestConcurrentPatchesSingleWinner(t *testing.T) {
	s := newSvc(t)
	s.Create("personal", "operator", baseInput())
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			title := "race"
			if _, err := s.Patch("agent:fake", &PatchRequest{WorkspaceID: "personal", ViewID: "release-watch", BaseRevision: 1, Ops: []Op{{Op: "setTitle", Title: &title}}}); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d patches won against the same base", wins.Load())
	}
}

func TestTemporaryViewExpiryAndRestore(t *testing.T) {
	s := newSvc(t)
	now := time.Unix(1_800_000_000, 0)
	s.SetClock(func() time.Time { return now })
	in := baseInput()
	in.ID, in.Lifetime, in.TTL = "incident", "temporary", "1h"
	v, err := s.Create("personal", "agent:fake", in)
	if err != nil {
		t.Fatal(err)
	}
	if v.ExpiresAt != now.Unix()+3600 {
		t.Fatalf("expiresAt %d", v.ExpiresAt)
	}
	now = now.Add(2 * time.Hour)
	if n := s.ExpireDue(); n != 1 {
		t.Fatalf("expired %d", n)
	}
	if _, err := s.Get("personal", "incident"); !errors.Is(err, ErrDeleted) {
		t.Fatalf("expected deleted, got %v", err)
	}
	r, err := s.Restore("personal", "operator", "incident", 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if r.ExpiresAt <= now.Unix() {
		t.Fatal("restored view already expired")
	}
}

func TestServerControlledFieldsRejectedOnCreate(t *testing.T) {
	var in Input
	err := schema.UnmarshalStrict([]byte(`{"id":"a","title":"A","lifetime":"persistent","revision":99,"columns":[]}`), schema.DefaultLimits, &in)
	if err == nil {
		t.Fatal("accepted revision in create input")
	}
}

func TestPersistenceReload(t *testing.T) {
	st := &MemoryStore{}
	s, _ := NewService(st, testSources, []string{"personal"})
	s.Create("personal", "operator", baseInput())
	title := "after"
	s.Patch("operator", &PatchRequest{WorkspaceID: "personal", ViewID: "release-watch", BaseRevision: 1, Ops: []Op{{Op: "setTitle", Title: &title}}})
	s2, err := NewService(st, testSources, []string{"personal"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := s2.Get("personal", "release-watch")
	if err != nil || v.Title != "after" || v.Revision != 2 {
		t.Fatalf("reload: %+v %v", v, err)
	}
}
