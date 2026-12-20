package copilotauth

import (
	"context"
	"testing"
	"time"
)

func TestSameBindingManagerWaitHonorsCancellation(t *testing.T) {
	m, provider, v, now := setup(t)
	*now = time.Now().UTC()
	if err := m.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	generation, _, err := m.Prepare(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	other, err := New(v, provider, m.binding)
	if err != nil || m.mu != other.mu {
		t.Fatal("same-binding managers no longer serialize")
	}
	if err := m.mu.Lock(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer m.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	called := false
	if err := other.WithBoundAccess(ctx, generation, func(Secret, time.Time) error { called = true; return nil }); err == nil || called {
		t.Fatal("cancelled same-binding wait allowed credential access")
	}
}
