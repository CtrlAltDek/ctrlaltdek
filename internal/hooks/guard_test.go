package hooks

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSnapshotRejectsRegistrationAndModeMutation(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		t.Run(map[bool]string{false: "mode", true: "registration"}[replacement], func(t *testing.T) {
			r := NewRegistry()
			h := Hook{ID: "required", Approved: true, Simulated: true}
			check := func(context.Context, Request) (string, string) { return Pass, "" }
			r.Add(h, check)
			req := Request{Operation: "model.credential", Payload: "synthetic"}
			snapshot, err := r.CheckSnapshot(t.Context(), []string{h.ID}, req)
			if err != nil {
				t.Fatal(err)
			}
			if replacement {
				r.Add(h, check)
			} else {
				r.SetMode(h.ID, Deny)
			}
			called := false
			err = snapshot.GuardSend(t.Context(), req, func() error { called = true; return nil })
			if !errors.Is(err, ErrStaleSnapshot) || called {
				t.Fatal("mutated registry allowed stale send")
			}
		})
	}
}

func TestReentrantHookMutationInvalidatesSnapshotWithoutDeadlock(t *testing.T) {
	r := NewRegistry()
	h := Hook{ID: "required", Approved: true}
	r.Add(h, func(context.Context, Request) (string, string) {
		r.Add(h, func(context.Context, Request) (string, string) { return Deny, "" })
		return Pass, ""
	})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := r.CheckSnapshot(ctx, []string{h.ID}, Request{Payload: "synthetic"}); !errors.Is(err, ErrStaleSnapshot) {
		t.Fatal("reentrant registration change was accepted")
	}
}

func TestGuardSerializesMutationAndCancelsBlockedSend(t *testing.T) {
	r := NewRegistry()
	h := Hook{ID: "required", Approved: true, Simulated: true}
	r.Add(h, func(context.Context, Request) (string, string) { return Pass, "" })
	req := Request{Payload: "synthetic"}
	snapshot, err := r.CheckSnapshot(t.Context(), []string{h.ID}, req)
	if err != nil {
		t.Fatal(err)
	}
	entered, finish := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- snapshot.GuardSend(t.Context(), req, func() error { close(entered); <-finish; return nil })
	}()
	<-entered
	mutated := make(chan error, 1)
	go func() { mutated <- r.SetMode(h.ID, Deny) }()
	select {
	case <-mutated:
		t.Fatal("registry mutation raced synchronous send")
	default:
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := snapshot.GuardSend(ctx, req, func() error { t.Error("cancelled send ran"); return nil }); err == nil {
		t.Fatal("blocked cancelled guard accepted")
	}
	close(finish)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-mutated; err != nil {
		t.Fatal(err)
	}
	if err := snapshot.GuardSend(t.Context(), req, func() error { t.Error("stale send ran"); return nil }); err == nil {
		t.Fatal("post-send mutation did not invalidate snapshot")
	}
}
