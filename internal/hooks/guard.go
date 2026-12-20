package hooks

import (
	"context"
	"errors"
	"time"
)

var ErrStaleSnapshot = errors.New("required hook snapshot unavailable or changed")

// Snapshot is request-specific checked evidence, not transferable authority.
type Snapshot struct {
	registry      *Registry
	generation    uint64
	ids           []string
	requestDigest string
	passed        bool
}

// CheckSnapshot executes callbacks without registry or caller authority locks.
// Any configuration mutation during the checks invalidates the whole result.
func (r *Registry) CheckSnapshot(ctx context.Context, ids []string, req Request) (Snapshot, error) {
	if ctx == nil || ctx.Err() != nil {
		return Snapshot{}, ErrStaleSnapshot
	}
	r.mu.Lock()
	generation := r.generation
	r.mu.Unlock()
	ok, _ := r.EvaluateRequired(ctx, ids, req)
	r.mu.Lock()
	current := r.generation
	r.mu.Unlock()
	if !ok || ctx.Err() != nil || generation != current {
		return Snapshot{}, ErrStaleSnapshot
	}
	return Snapshot{registry: r, generation: generation, ids: append([]string(nil), ids...),
		requestDigest: req.Digest(), passed: true}, nil
}

// GuardSend holds the registry mutex through a synchronous, bounded send.
// send must not call hooks, registry, manager or broker methods. External hook
// callbacks run only in CheckSnapshot, so reentrant checks do not hold locks.
func (s Snapshot) GuardSend(ctx context.Context, req Request, send func() error) error {
	if s.registry == nil || !s.passed || send == nil || ctx == nil || req.Digest() != s.requestDigest {
		return ErrStaleSnapshot
	}
	r := s.registry
	for !r.mu.TryLock() {
		select {
		case <-ctx.Done():
			return ErrStaleSnapshot
		case <-time.After(time.Millisecond):
		}
	}
	defer r.mu.Unlock()
	if ctx.Err() != nil || r.generation != s.generation {
		return ErrStaleSnapshot
	}
	for _, id := range s.ids {
		h := r.hooks[id]
		if h == nil || !h.Approved || h.check == nil || (h.Mode != "" && h.Mode != Pass) {
			return ErrStaleSnapshot
		}
	}
	return send()
}
