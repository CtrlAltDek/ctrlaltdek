package view

import (
	"errors"
	"fmt"
	"sync"
)

// UsesStore binds a trusted guarded writer to the broker's profile store.
func (s *Service) UsesStore(store Store) bool { return s != nil && s.store == store }

func (s *Service) previewLocked(req *PatchRequest) (Revision, *entry, error) {
	views, err := s.ws(req.WorkspaceID)
	if err != nil {
		return Revision{}, nil, err
	}
	e := views[req.ViewID]
	if e == nil {
		return Revision{}, nil, ErrNotFound
	}
	cur := e.current()
	if cur.Revision != req.BaseRevision {
		return Revision{}, nil, &ConflictError{Current: cur.Revision}
	}
	if cur.Deleted {
		return Revision{}, nil, ErrDeleted
	}
	now := s.now()
	next, err := Apply(cur.Doc, req, s.sources, now.Unix())
	if err != nil {
		return Revision{}, nil, err
	}
	next.Revision = cur.Revision + 1
	summary := req.Summary
	if summary == "" {
		summary = fmt.Sprintf("%d change(s)", len(req.Ops))
	}
	return Revision{Workspace: req.WorkspaceID, ViewID: req.ViewID, Revision: next.Revision,
		Actor: "operator", At: now.UTC(), Summary: summary, Doc: next}, e, nil
}

func (s *Service) ValidatePatch(req *PatchRequest) error {
	if req == nil {
		return errors.New("missing patch")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _, err := s.previewLocked(req)
	return err
}

// GuardedPatch retains the selected revision lock through the trusted guard.
// guard must durably consume authorization before invoking the one-shot write.
// Notifications are deferred until the caller releases its authority locks.
func (s *Service) GuardedPatch(req *PatchRequest, guard func(*View, Revision, func() error) error) (*View, func(), error) {
	if req == nil || guard == nil {
		return nil, nil, errors.New("missing guarded patch")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, e, err := s.previewLocked(req)
	if err != nil {
		return nil, nil, err
	}
	attempted, applied, open := false, false, true
	var sendMu sync.Mutex
	guardRevision := r
	guardRevision.Doc = r.Doc.Clone()
	err = guard(e.current().Doc.Clone(), guardRevision, func() error {
		sendMu.Lock()
		defer sendMu.Unlock()
		if !open || attempted {
			return errors.New("view write already attempted")
		}
		attempted = true
		if err := s.commit(req.WorkspaceID, e, r); err != nil {
			return err
		}
		applied = true
		return nil
	})
	sendMu.Lock()
	defer sendMu.Unlock()
	open = false
	var notify func()
	if applied {
		notify = func() { s.notify(req.WorkspaceID, r) }
	}
	if err != nil {
		return nil, notify, err
	}
	if !applied {
		return nil, nil, errors.New("guard did not apply patch")
	}
	return r.Doc.Clone(), notify, nil
}
