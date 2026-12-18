// Package events is a bounded in-process event hub with monotonic cursors.
//
// Subscribers resume with Last-Event-ID. If the requested cursor has been
// evicted from the ring buffer, or a subscriber's queue overflows, the client
// is told to resynchronise from a snapshot instead of silently missing data.
//
// Every hub has a random stream ID, and wire event IDs are "<stream>:<n>".
// A cursor from another stream (an earlier process, or another profile) is
// never resumed: its numbers mean nothing here, so the client must resync.
package events

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Event is one published change.
type Event struct {
	ID   int64           `json:"id"`
	Type string          `json:"type"`
	At   time.Time       `json:"at"`
	Data json.RawMessage `json:"data"`
}

// Hub fans out events.
type Hub struct {
	mu      sync.Mutex
	stream  string
	next    int64
	ring    []Event
	ringCap int
	subs    map[*Sub]struct{}
	queue   int
}

// Sub is a subscription.
type Sub struct {
	C      chan Event
	closed bool
	// Overflowed is set when the subscriber fell behind and must resync.
	Overflowed bool
}

// NewHub creates a hub with the given replay capacity and per-subscriber queue length.
func NewHub(ringCap, queue int) *Hub {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return &Hub{stream: hex.EncodeToString(b), ringCap: ringCap, queue: queue, subs: map[*Sub]struct{}{}}
}

// Stream returns this hub's random stream ID.
func (h *Hub) Stream() string { return h.stream }

// WireID formats an event ID for the wire as "<stream>:<n>".
func (h *Hub) WireID(id int64) string { return h.stream + ":" + strconv.FormatInt(id, 10) }

// ParseWireID splits a wire event ID. A bare number has no stream.
func ParseWireID(s string) (stream string, id int64, ok bool) {
	stream, num, found := strings.Cut(s, ":")
	if !found {
		stream, num = "", s
	}
	id, err := strconv.ParseInt(num, 10, 64)
	return stream, id, err == nil && id >= 0
}

// Resume subscribes from a cursor on the given stream. A positive cursor on any
// other stream, including none, cannot be resumed and requires a resync.
func (h *Hub) Resume(stream string, lastID int64) (s *Sub, backlog []Event, resync bool) {
	if lastID > 0 && stream != h.stream {
		s, _, _ = h.Subscribe(0)
		return s, nil, true
	}
	return h.Subscribe(lastID)
}

// Publish marshals v and delivers it to all subscribers.
func (h *Hub) Publish(typ string, v any) int64 {
	data, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.next++
	ev := Event{ID: h.next, Type: typ, At: time.Now().UTC(), Data: data}
	h.ring = append(h.ring, ev)
	if len(h.ring) > h.ringCap {
		h.ring = h.ring[len(h.ring)-h.ringCap:]
	}
	for s := range h.subs {
		select {
		case s.C <- ev:
		default:
			s.Overflowed = true
			h.closeLocked(s)
		}
	}
	return ev.ID
}

// Cursor returns the latest event ID.
func (h *Hub) Cursor() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.next
}

// Subscribe registers a subscriber. If lastID > 0 and still in the ring, the
// backlog is returned; resync is true when the client must reload a snapshot.
func (h *Hub) Subscribe(lastID int64) (s *Sub, backlog []Event, resync bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s = &Sub{C: make(chan Event, h.queue)}
	h.subs[s] = struct{}{}
	if lastID <= 0 {
		return s, nil, false
	}
	if lastID > h.next {
		return s, nil, true
	}
	if lastID == h.next {
		return s, nil, false
	}
	if len(h.ring) == 0 || h.ring[0].ID > lastID+1 {
		return s, nil, true
	}
	for _, ev := range h.ring {
		if ev.ID > lastID {
			backlog = append(backlog, ev)
		}
	}
	return s, backlog, false
}

// Unsubscribe removes a subscriber.
func (h *Hub) Unsubscribe(s *Sub) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closeLocked(s)
}

func (h *Hub) closeLocked(s *Sub) {
	if s.closed {
		return
	}
	s.closed = true
	delete(h.subs, s)
	close(s.C)
}

// Subscribers returns the current subscriber count.
func (h *Hub) Subscribers() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}
