package view

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

// Errors returned by the service.
var (
	ErrNotFound = errors.New("view not found")
	ErrExists   = errors.New("view already exists")
	ErrLimit    = errors.New("workspace view limit reached")
	ErrDeleted  = errors.New("view is deleted or expired; restore it first")
)

// ConflictError reports a stale base revision.
type ConflictError struct {
	Current int64
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("stale base revision: current revision is %d", e.Current)
}

// Revision is one immutable history entry.
type Revision struct {
	Workspace string    `json:"workspace"`
	ViewID    string    `json:"viewId"`
	Revision  int64     `json:"revision"`
	Actor     string    `json:"actor"`
	At        time.Time `json:"at"`
	Summary   string    `json:"summary"`
	Deleted   bool      `json:"deleted"`
	Doc       *View     `json:"doc,omitempty"`
}

// Meta is history metadata without the document.
type Meta struct {
	Revision int64     `json:"revision"`
	Actor    string    `json:"actor"`
	At       time.Time `json:"at"`
	Summary  string    `json:"summary"`
	Deleted  bool      `json:"deleted"`
}

// Store persists revisions. Implementations must encrypt documents at rest.
type Store interface {
	AppendViewRevision(r Revision) error
	LoadViewRevisions() ([]Revision, error)
}

type entry struct {
	history []Revision
}

func (e *entry) current() *Revision { return &e.history[len(e.history)-1] }

// Service owns all view documents. It is the only writer of view state.
type Service struct {
	mu         sync.Mutex
	sources    SourceResolver
	store      Store
	workspaces map[string]map[string]*entry
	now        func() time.Time
	onChange   func(ws string, r Revision)
}

// NewService loads persisted revisions.
func NewService(store Store, sources SourceResolver, workspaces []string) (*Service, error) {
	s := &Service{sources: sources, store: store, workspaces: map[string]map[string]*entry{}, now: time.Now}
	for _, ws := range workspaces {
		s.workspaces[ws] = map[string]*entry{}
	}
	revs, err := store.LoadViewRevisions()
	if err != nil {
		return nil, err
	}
	sort.SliceStable(revs, func(i, j int) bool { return revs[i].Revision < revs[j].Revision })
	for _, r := range revs {
		views, ok := s.workspaces[r.Workspace]
		if !ok {
			continue
		}
		e := views[r.ViewID]
		if e == nil {
			e = &entry{}
			views[r.ViewID] = e
		}
		e.history = append(e.history, r)
	}
	return s, nil
}

// SetClock overrides time for tests.
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// OnChange registers a callback invoked (outside the lock) after each committed revision.
func (s *Service) OnChange(fn func(ws string, r Revision)) { s.onChange = fn }

// Workspaces lists workspace IDs.
func (s *Service) Workspaces() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.workspaces))
	for ws := range s.workspaces {
		out = append(out, ws)
	}
	sort.Strings(out)
	return out
}

func (s *Service) ws(ws string) (map[string]*entry, error) {
	views, ok := s.workspaces[ws]
	if !ok {
		return nil, schema.Errf("workspaceId", "unknown workspace")
	}
	return views, nil
}

func validActor(actor string) error {
	switch {
	case actor == "operator", actor == "system:expiry", actor == "system:fixture", actor == "system:live", actor == "system:apex-trial":
		return nil
	case len(actor) > 6 && actor[:6] == "agent:":
		return schema.Ident("actor", actor[6:])
	}
	return schema.Errf("actor", "invalid actor")
}

func (s *Service) commit(ws string, e *entry, r Revision) error {
	if err := s.store.AppendViewRevision(r); err != nil {
		return fmt.Errorf("persist revision: %w", err)
	}
	e.history = append(e.history, r)
	if len(e.history) > MaxHistoryPerView {
		e.history = e.history[len(e.history)-MaxHistoryPerView:]
	}
	return nil
}

func (s *Service) notify(ws string, r Revision) {
	if s.onChange != nil {
		s.onChange(ws, r)
	}
}

// Create adds a new view at revision 1.
func (s *Service) Create(ws, actor string, in *Input) (*View, error) {
	if err := validActor(actor); err != nil {
		return nil, err
	}
	now := s.now()
	v := &View{SchemaVersion: SchemaVersion, ID: in.ID, Title: in.Title, Revision: 1, Lifetime: in.Lifetime, Columns: in.Columns}
	if in.Lifetime == "temporary" {
		secs, ok := TTLs[in.TTL]
		if !ok {
			return nil, schema.Errf("ttl", "temporary views need ttl 1h, 8h, 24h or 7d")
		}
		v.ExpiresAt = now.Unix() + secs
	} else if in.TTL != "" {
		return nil, schema.Errf("ttl", "persistent views cannot have a ttl")
	}
	if err := v.Validate(s.sources); err != nil {
		return nil, err
	}
	v = v.Clone()
	s.mu.Lock()
	views, err := s.ws(ws)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if _, exists := views[v.ID]; exists {
		s.mu.Unlock()
		return nil, ErrExists
	}
	if s.activeCount(views) >= MaxViewsPerWorkspace {
		s.mu.Unlock()
		return nil, ErrLimit
	}
	e := &entry{}
	r := Revision{Workspace: ws, ViewID: v.ID, Revision: 1, Actor: actor, At: now.UTC(), Summary: "Created view", Doc: v}
	if err := s.commit(ws, e, r); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	views[v.ID] = e
	s.mu.Unlock()
	s.notify(ws, r)
	return v.Clone(), nil
}

func (s *Service) activeCount(views map[string]*entry) int {
	n := 0
	for _, e := range views {
		if !e.current().Deleted {
			n++
		}
	}
	return n
}

// Patch applies a typed patch if the base revision matches the current revision.
func (s *Service) Patch(actor string, req *PatchRequest) (*View, error) {
	if err := validActor(actor); err != nil {
		return nil, err
	}
	s.mu.Lock()
	views, err := s.ws(req.WorkspaceID)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	e, ok := views[req.ViewID]
	if !ok {
		s.mu.Unlock()
		return nil, ErrNotFound
	}
	cur := e.current()
	if cur.Revision != req.BaseRevision {
		s.mu.Unlock()
		return nil, &ConflictError{Current: cur.Revision}
	}
	if cur.Deleted {
		s.mu.Unlock()
		return nil, ErrDeleted
	}
	now := s.now()
	next, err := Apply(cur.Doc, req, s.sources, now.Unix())
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	next.Revision = cur.Revision + 1
	summary := req.Summary
	if summary == "" {
		summary = fmt.Sprintf("%d change(s)", len(req.Ops))
	}
	r := Revision{Workspace: req.WorkspaceID, ViewID: req.ViewID, Revision: next.Revision, Actor: actor, At: now.UTC(), Summary: summary, Doc: next}
	if err := s.commit(req.WorkspaceID, e, r); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()
	s.notify(req.WorkspaceID, r)
	return next.Clone(), nil
}

// Delete marks a view deleted (restorable) at a new revision.
func (s *Service) Delete(ws, actor, viewID string, base int64) error {
	return s.tombstone(ws, actor, viewID, base, "Deleted view")
}

func (s *Service) tombstone(ws, actor, viewID string, base int64, summary string) error {
	if err := validActor(actor); err != nil {
		return err
	}
	s.mu.Lock()
	views, err := s.ws(ws)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	e, ok := views[viewID]
	if !ok {
		s.mu.Unlock()
		return ErrNotFound
	}
	cur := e.current()
	if cur.Revision != base {
		s.mu.Unlock()
		return &ConflictError{Current: cur.Revision}
	}
	if cur.Deleted {
		s.mu.Unlock()
		return ErrDeleted
	}
	r := Revision{Workspace: ws, ViewID: viewID, Revision: cur.Revision + 1, Actor: actor, At: s.now().UTC(), Summary: summary, Deleted: true}
	if err := s.commit(ws, e, r); err != nil {
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()
	s.notify(ws, r)
	return nil
}

// Restore re-publishes an earlier revision's document as a new revision.
func (s *Service) Restore(ws, actor, viewID string, target, base int64) (*View, error) {
	if err := validActor(actor); err != nil {
		return nil, err
	}
	s.mu.Lock()
	views, err := s.ws(ws)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	e, ok := views[viewID]
	if !ok {
		s.mu.Unlock()
		return nil, ErrNotFound
	}
	cur := e.current()
	if cur.Revision != base {
		s.mu.Unlock()
		return nil, &ConflictError{Current: cur.Revision}
	}
	var src *View
	for i := range e.history {
		if e.history[i].Revision == target && e.history[i].Doc != nil {
			src = e.history[i].Doc
		}
	}
	if src == nil {
		s.mu.Unlock()
		return nil, schema.Errf("revision", "revision %d has no restorable document", target)
	}
	if cur.Deleted && s.activeCount(views) >= MaxViewsPerWorkspace {
		s.mu.Unlock()
		return nil, ErrLimit
	}
	now := s.now()
	next := src.Clone()
	next.Revision = cur.Revision + 1
	if next.Lifetime == "temporary" && next.ExpiresAt <= now.Unix() {
		next.ExpiresAt = now.Unix() + TTLs["24h"]
	}
	if err := next.Validate(s.sources); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	r := Revision{Workspace: ws, ViewID: viewID, Revision: next.Revision, Actor: actor, At: now.UTC(), Summary: fmt.Sprintf("Restored revision %d", target), Doc: next}
	if err := s.commit(ws, e, r); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()
	s.notify(ws, r)
	return next.Clone(), nil
}

// Duplicate copies the current document into a new view.
func (s *Service) Duplicate(ws, actor, viewID, newID, title string) (*View, error) {
	s.mu.Lock()
	views, err := s.ws(ws)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	e, ok := views[viewID]
	if !ok || e.current().Deleted {
		s.mu.Unlock()
		return nil, ErrNotFound
	}
	src := e.current().Doc.Clone()
	s.mu.Unlock()
	in := &Input{ID: newID, Title: title, Lifetime: "persistent", Columns: src.Columns}
	return s.Create(ws, actor, in)
}

// Get returns the current document of an active view.
func (s *Service) Get(ws, viewID string) (*View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	views, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	e, ok := views[viewID]
	if !ok {
		return nil, ErrNotFound
	}
	if e.current().Deleted {
		return nil, ErrDeleted
	}
	return e.current().Doc.Clone(), nil
}

// Summary describes a view for listings, including deleted views.
type Summary struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Revision  int64     `json:"revision"`
	Lifetime  string    `json:"lifetime"`
	ExpiresAt int64     `json:"expiresAt,omitempty"`
	Deleted   bool      `json:"deleted"`
	UpdatedBy string    `json:"updatedBy"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// List returns active views (full documents) and summaries of deleted ones.
func (s *Service) List(ws string) ([]*View, []Summary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	views, err := s.ws(ws)
	if err != nil {
		return nil, nil, err
	}
	var active []*View
	var all []Summary
	ids := make([]string, 0, len(views))
	for id := range views {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		cur := views[id].current()
		sm := Summary{ID: id, Revision: cur.Revision, Deleted: cur.Deleted, UpdatedBy: cur.Actor, UpdatedAt: cur.At}
		if cur.Doc != nil {
			active = append(active, cur.Doc.Clone())
			sm.Title, sm.Lifetime, sm.ExpiresAt = cur.Doc.Title, cur.Doc.Lifetime, cur.Doc.ExpiresAt
		} else {
			for i := len(views[id].history) - 1; i >= 0; i-- {
				if d := views[id].history[i].Doc; d != nil {
					sm.Title = d.Title
					break
				}
			}
		}
		all = append(all, sm)
	}
	return active, all, nil
}

// History returns revision metadata, newest first.
func (s *Service) History(ws, viewID string) ([]Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	views, err := s.ws(ws)
	if err != nil {
		return nil, err
	}
	e, ok := views[viewID]
	if !ok {
		return nil, ErrNotFound
	}
	out := make([]Meta, 0, len(e.history))
	for i := len(e.history) - 1; i >= 0; i-- {
		r := e.history[i]
		out = append(out, Meta{Revision: r.Revision, Actor: r.Actor, At: r.At, Summary: r.Summary, Deleted: r.Deleted})
	}
	return out, nil
}

// ExpireDue tombstones temporary views whose expiry has passed.
func (s *Service) ExpireDue() int {
	now := s.now().Unix()
	type due struct {
		ws, id string
		rev    int64
	}
	var list []due
	s.mu.Lock()
	for ws, views := range s.workspaces {
		for id, e := range views {
			cur := e.current()
			if !cur.Deleted && cur.Doc.Lifetime == "temporary" && cur.Doc.ExpiresAt <= now {
				list = append(list, due{ws, id, cur.Revision})
			}
		}
	}
	s.mu.Unlock()
	n := 0
	for _, d := range list {
		if s.tombstone(d.ws, "system:expiry", d.id, d.rev, "Expired temporary view") == nil {
			n++
		}
	}
	return n
}

// MemoryStore is a non-persistent Store used for tests.
type MemoryStore struct {
	mu   sync.Mutex
	revs []Revision
}

// AppendViewRevision implements Store.
func (m *MemoryStore) AppendViewRevision(r Revision) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revs = append(m.revs, r)
	return nil
}

// LoadViewRevisions implements Store.
func (m *MemoryStore) LoadViewRevisions() ([]Revision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Revision(nil), m.revs...), nil
}
