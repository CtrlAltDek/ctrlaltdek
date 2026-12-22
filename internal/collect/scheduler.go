// Package collect schedules deterministic collectors and maintains the item cache.
//
// Ordinary refreshes never invoke an agent or model. The scheduler diffs each
// collection against the previous one and publishes only incremental changes.
package collect

import (
	"context"
	"math/rand"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/events"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
)

// CollectFunc fetches the current items for a source.
type CollectFunc func(ctx context.Context) ([]source.Item, error)

// Snapshot is the persisted form of a source cache.
type Snapshot struct {
	Items       []source.Item `json:"items"`
	LastSuccess time.Time     `json:"lastSuccess"`
}

// Delta is the event payload for an incremental update.
type Delta struct {
	SourceID string        `json:"sourceId"`
	Upserts  []source.Item `json:"upserts,omitempty"`
	Removed  []string      `json:"removed,omitempty"`
	State    source.State  `json:"state"`
}

// ReadPolicy decides whether a source may currently be read.
type ReadPolicy func(d source.Descriptor) (allowed bool, reason string)

type entry struct {
	desc    source.Descriptor
	fn      CollectFunc
	items   map[string]source.Item
	state   source.State
	cached  bool
	backoff int
	cancel  context.CancelFunc
	removed bool
}

// Scheduler runs collectors.
type Scheduler struct {
	mu        sync.RWMutex
	order     []string
	entries   map[string]*entry
	hub       *events.Hub
	readable  ReadPolicy
	persist   func(id string, snap Snapshot) error
	now       func() time.Time
	runCtx    context.Context
	refreshes atomic.Int64
	MaxItems  int
}

// NewScheduler creates a scheduler.
func NewScheduler(hub *events.Hub, readable ReadPolicy, persist func(string, Snapshot) error) *Scheduler {
	if persist == nil {
		persist = func(string, Snapshot) error { return nil }
	}
	return &Scheduler{entries: map[string]*entry{}, hub: hub, readable: readable, persist: persist, now: time.Now, MaxItems: 200}
}

// Register adds a source.
func (s *Scheduler) Register(d source.Descriptor, fn CollectFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.Interval <= 0 {
		d.Interval = 30 * time.Second
	}
	d.IntervalSec = int(d.Interval / time.Second)
	s.order = append(s.order, d.ID)
	e := &entry{desc: d, fn: fn, items: map[string]source.Item{}, state: source.State{SourceID: d.ID, Freshness: source.Pending, Simulated: d.Simulated}}
	s.entries[d.ID] = e
	if s.runCtx != nil {
		ctx, cancel := context.WithCancel(s.runCtx)
		e.cancel = cancel
		go s.loop(ctx, e, 0)
	}
}

// Unregister stops a source's collection and forgets its cached items. A
// collection already in flight cannot publish or persist afterwards.
func (s *Scheduler) Unregister(id string) bool {
	s.mu.Lock()
	e, ok := s.entries[id]
	if !ok {
		s.mu.Unlock()
		return false
	}
	e.removed = true
	delete(s.entries, id)
	for i, o := range s.order {
		if o == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	cancel := e.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return true
}

// Seed loads a cached snapshot (e.g. from encrypted storage) shown as "cached"
// until the first successful refresh.
func (s *Scheduler) Seed(id string, snap Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[id]
	if !ok {
		return
	}
	for _, it := range snap.Items {
		e.items[it.ID] = it
	}
	e.cached = true
	e.state.LastSuccess = snap.LastSuccess
	e.state.ItemCount = len(e.items)
	e.state.Freshness = source.Cached
}

// Known implements view.SourceResolver.
func (s *Scheduler) Known(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.entries[id]
	return ok
}

// Descriptor returns a registered descriptor.
func (s *Scheduler) Descriptor(id string) (source.Descriptor, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[id]
	if !ok {
		return source.Descriptor{}, false
	}
	return e.desc, true
}

// Item looks up a cached item.
func (s *Scheduler) Item(sourceID, itemID string) (source.Item, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[sourceID]
	if !ok {
		return source.Item{}, false
	}
	it, ok := e.items[itemID]
	return it, ok
}

// Refreshes returns the number of completed collection attempts.
func (s *Scheduler) Refreshes() int64 { return s.refreshes.Load() }

func (s *Scheduler) freshness(e *entry, now time.Time) source.Freshness {
	if ok, _ := s.readable(e.desc); !ok {
		return source.Disabled
	}
	iv := e.desc.Interval
	switch {
	case e.state.LastSuccess.IsZero() && e.state.Error != "":
		return source.Errored
	case e.state.LastSuccess.IsZero():
		return source.Pending
	case now.Sub(e.state.LastSuccess) > 3*iv+5*time.Second:
		return source.Stale
	case e.state.Error != "":
		return source.Errored
	case e.cached:
		return source.Cached
	}
	return source.Live
}

// Snapshot returns descriptors, states and items for all sources.
func (s *Scheduler) Snapshot() ([]source.Descriptor, []source.State, map[string][]source.Item) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	descs := make([]source.Descriptor, 0, len(s.order))
	states := make([]source.State, 0, len(s.order))
	items := map[string][]source.Item{}
	for _, id := range s.order {
		e := s.entries[id]
		e.state.Freshness = s.freshness(e, now)
		descs = append(descs, e.desc)
		states = append(states, e.state)
		items[id] = sortedItems(e.items)
	}
	return descs, states, items
}

func sortedItems(m map[string]source.Item) []source.Item {
	out := make([]source.Item, 0, len(m))
	for _, it := range m {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// RefreshNow performs one collection for a source.
func (s *Scheduler) RefreshNow(ctx context.Context, id string) {
	s.mu.RLock()
	e, ok := s.entries[id]
	s.mu.RUnlock()
	if !ok {
		return
	}
	s.collect(ctx, e)
}

func (s *Scheduler) collect(ctx context.Context, e *entry) {
	if ok, reason := s.readable(e.desc); !ok {
		s.mu.Lock()
		prev := e.state.Freshness
		e.state.Freshness = source.Disabled
		e.state.Error = reason
		st := e.state
		s.mu.Unlock()
		if prev != source.Disabled {
			s.hub.Publish("delta", Delta{SourceID: e.desc.ID, State: st})
		}
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	items, err := e.fn(cctx)
	cancel()
	s.refreshes.Add(1)
	now := s.now().UTC()

	s.mu.Lock()
	if e.removed {
		s.mu.Unlock()
		return
	}
	e.state.LastAttempt = now
	if err != nil {
		e.backoff++
		e.state.Error = err.Error()
		e.state.Freshness = s.freshness(e, now)
		st := e.state
		s.mu.Unlock()
		s.hub.Publish("delta", Delta{SourceID: e.desc.ID, State: st})
		return
	}
	e.backoff = 0
	e.cached = false
	e.state.Error = ""
	e.state.LastSuccess = now
	e.state.Refreshes++
	if len(items) > s.MaxItems {
		items = items[:s.MaxItems]
	}
	next := make(map[string]source.Item, len(items))
	var upserts []source.Item
	for _, it := range items {
		it.Normalise(e.desc)
		if it.ID == "" {
			continue
		}
		if _, dup := next[it.ID]; dup {
			continue
		}
		next[it.ID] = it
		if old, ok := e.items[it.ID]; !ok || old.Provenance.ContentDigest != it.Provenance.ContentDigest {
			upserts = append(upserts, it)
		}
	}
	var removed []string
	for id := range e.items {
		if _, ok := next[id]; !ok {
			removed = append(removed, id)
		}
	}
	sort.Strings(removed)
	prevFresh := e.state.Freshness
	e.items = next
	e.state.ItemCount = len(next)
	e.state.Freshness = s.freshness(e, now)
	e.state.NextDue = now.Add(e.desc.Interval)
	st := e.state
	snap := Snapshot{Items: sortedItems(next), LastSuccess: now}
	s.mu.Unlock()

	if len(upserts) > 0 || len(removed) > 0 || prevFresh != st.Freshness {
		s.mu.RLock()
		gone := e.removed
		s.mu.RUnlock()
		if gone {
			return
		}
		s.hub.Publish("delta", Delta{SourceID: e.desc.ID, Upserts: upserts, Removed: removed, State: st})
		_ = s.persist(e.desc.ID, snap)
	}
}

// Run starts a goroutine per source and a freshness monitor until ctx ends.
func (s *Scheduler) Run(ctx context.Context) {
	s.mu.Lock()
	if s.runCtx != nil {
		s.mu.Unlock()
		return
	}
	s.runCtx = ctx
	list := make([]*entry, 0, len(s.order))
	for _, id := range s.order {
		list = append(list, s.entries[id])
	}
	s.mu.Unlock()
	for i, e := range list {
		lctx, cancel := context.WithCancel(ctx)
		s.mu.Lock()
		e.cancel = cancel
		gone := e.removed
		s.mu.Unlock()
		if gone {
			cancel()
			continue
		}
		go s.loop(lctx, e, time.Duration(i%10)*150*time.Millisecond)
	}
	go s.monitor(ctx)
}

func (s *Scheduler) loop(ctx context.Context, e *entry, initial time.Duration) {
	rng := rand.New(rand.NewSource(int64(len(e.desc.ID)) * 7919))
	t := time.NewTimer(initial)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.collect(ctx, e)
		s.mu.RLock()
		b := e.backoff
		s.mu.RUnlock()
		wait := e.desc.Interval
		if b > 0 {
			wait = min(e.desc.Interval<<min(b, 6), 5*time.Minute)
		}
		jitter := time.Duration(rng.Int63n(int64(wait/10) + 1))
		t.Reset(wait + jitter)
	}
}

// monitor publishes freshness transitions (e.g. live → stale) that happen without a refresh.
func (s *Scheduler) monitor(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := s.now()
		var changed []source.State
		s.mu.Lock()
		for _, id := range s.order {
			e := s.entries[id]
			f := s.freshness(e, now)
			if f != e.state.Freshness {
				e.state.Freshness = f
				changed = append(changed, e.state)
			}
		}
		s.mu.Unlock()
		for _, st := range changed {
			s.hub.Publish("delta", Delta{SourceID: st.SourceID, State: st})
		}
	}
}
