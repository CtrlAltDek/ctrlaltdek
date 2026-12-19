package vault

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestOSCallAlreadyCancelledDoesNotStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		timeout time.Duration
	}{
		{"cancelled", ctx, time.Second},
		{"expired timeout", context.Background(), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{}, 1)
			o := &OS{Timeout: tc.timeout}
			if err := o.call(tc.ctx, func() error {
				started <- struct{}{}
				return nil
			}); !errors.Is(err, ErrLocked) {
				t.Fatalf("got %v, want locked", err)
			}
			select {
			case <-started:
				t.Fatal("started a call after cancellation")
			case <-time.After(25 * time.Millisecond):
			}
		})
	}
}

func TestOSCallTimeoutMayMutateAfterRecovery(t *testing.T) {
	for _, lateValue := range []string{"active", ""} {
		t.Run(map[string]string{"active": "late-set", "": "late-delete"}[lateValue], func(t *testing.T) {
			var mu sync.Mutex
			value := "old"
			started, release, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
			o := &OS{Timeout: 25 * time.Millisecond}
			result := make(chan error, 1)
			go func() {
				result <- o.call(context.Background(), func() error {
					close(started)
					<-release
					mu.Lock()
					value = lateValue
					mu.Unlock()
					close(completed)
					return nil
				})
			}()
			<-started
			if err := <-result; !errors.Is(err, ErrLocked) {
				close(release)
				<-completed
				t.Fatalf("got %v, want timeout", err)
			}
			// A later successful operation cannot establish a lasting state while
			// an earlier keyring mutation is still outstanding.
			mu.Lock()
			value = "revoked"
			mu.Unlock()
			close(release)
			<-completed
			mu.Lock()
			got := value
			mu.Unlock()
			if got != lateValue {
				t.Fatalf("late mutation got %q", got)
			}
		})
	}
}
