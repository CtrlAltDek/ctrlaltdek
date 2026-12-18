package events

import "testing"

func TestReplayAndResync(t *testing.T) {
	h := NewHub(4, 8)
	for i := 0; i < 3; i++ {
		h.Publish("x", i)
	}
	_, backlog, resync := h.Subscribe(1)
	if resync || len(backlog) != 2 || backlog[0].ID != 2 {
		t.Fatalf("backlog %v resync %v", backlog, resync)
	}
	for i := 0; i < 10; i++ {
		h.Publish("x", i)
	}
	if _, _, resync := h.Subscribe(2); !resync {
		t.Fatal("evicted cursor did not request resync")
	}
	if _, _, resync := h.Subscribe(999); !resync {
		t.Fatal("future cursor did not request resync")
	}
	if _, b, resync := h.Subscribe(h.Cursor()); resync || len(b) != 0 {
		t.Fatal("current cursor should need nothing")
	}
}

func TestCursorFromAnotherStreamNeverResumes(t *testing.T) {
	old, cur := NewHub(16, 8), NewHub(16, 8)
	if old.Stream() == cur.Stream() || len(cur.Stream()) != 16 {
		t.Fatalf("streams %q %q", old.Stream(), cur.Stream())
	}
	for i := 0; i < 5; i++ {
		old.Publish("x", i)
		cur.Publish("x", i)
	}
	// Same number, different stream (an earlier process or another profile): resync, no backlog.
	for _, stream := range []string{old.Stream(), ""} {
		if _, b, resync := cur.Resume(stream, 2); !resync || len(b) != 0 {
			t.Fatalf("stream %q: resync %v backlog %d", stream, resync, len(b))
		}
	}
	if _, b, resync := cur.Resume(cur.Stream(), 2); resync || len(b) != 3 {
		t.Fatalf("own stream: resync %v backlog %d", resync, len(b))
	}
	if _, _, resync := cur.Resume("", 0); resync {
		t.Fatal("fresh subscriber told to resync")
	}

	stream, id, ok := ParseWireID(cur.WireID(42))
	if !ok || stream != cur.Stream() || id != 42 {
		t.Fatalf("round trip %q %d %v", stream, id, ok)
	}
	if stream, id, ok := ParseWireID("17"); !ok || stream != "" || id != 17 {
		t.Fatalf("bare id %q %d %v", stream, id, ok)
	}
	for _, bad := range []string{"", "abc:", "abc:x", ":-1", "a:b:3"} {
		if _, _, ok := ParseWireID(bad); ok {
			t.Fatalf("parsed %q", bad)
		}
	}
}

func TestSlowSubscriberOverflows(t *testing.T) {
	h := NewHub(16, 2)
	s, _, _ := h.Subscribe(0)
	for i := 0; i < 5; i++ {
		h.Publish("x", i)
	}
	if !s.Overflowed {
		t.Fatal("slow subscriber not flagged")
	}
	n := 0
	for range s.C {
		n++
	}
	if n != 2 {
		t.Fatalf("delivered %d before close", n)
	}
	if h.Subscribers() != 0 {
		t.Fatal("overflowed subscriber not removed")
	}
}
