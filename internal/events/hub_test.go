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
