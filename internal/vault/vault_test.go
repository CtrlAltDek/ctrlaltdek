package vault

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/crypt"
)

func TestFixtureFailClosed(t *testing.T) {
	ctx := context.Background()
	f := NewFixture()
	if err := f.Set(ctx, "a", []byte("s")); err != nil {
		t.Fatal(err)
	}
	f.SetState(StateLocked)
	if _, err := f.Get(ctx, "a"); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked vault returned %v", err)
	}
	f.SetState(StateMissing)
	if _, err := f.Get(ctx, "a"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing vault returned %v", err)
	}
	if st := f.Status(ctx); !st.Simulated || st.State != StateMissing {
		t.Fatalf("status %+v", st)
	}
	if f.SetState("plaintext-fallback") == nil {
		t.Fatal("accepted unknown state")
	}
}

// TestOSVaultRoundTrip exercises the real platform store. It runs only when
// CAD_TEST_OS_VAULT=1 (e.g. inside the keyring test container) because it writes
// to the invoking user's credential store.
func TestOSVaultRoundTrip(t *testing.T) {
	if os.Getenv("CAD_TEST_OS_VAULT") != "1" {
		t.Skip("set CAD_TEST_OS_VAULT=1 to test the OS credential store")
	}
	ctx := context.Background()
	v := NewOS()
	st := v.Status(ctx)
	t.Logf("status: %+v", st)
	if st.State != StateAvailable {
		t.Fatalf("OS vault not available: %+v", st)
	}
	acct := "test/" + crypt.RandomToken(6)
	secret := []byte{0, 1, 2, 255, 'x'}
	if err := v.Set(ctx, acct, secret); err != nil {
		t.Fatal(err)
	}
	got, err := v.Get(ctx, acct)
	if err != nil || string(got) != string(secret) {
		t.Fatalf("get: %v %v", got, err)
	}
	if err := v.Delete(ctx, acct); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get(ctx, acct); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}

// TestOSVaultUnavailableFailsClosed runs where no store exists (CAD_TEST_OS_VAULT=absent).
func TestOSVaultUnavailableFailsClosed(t *testing.T) {
	if os.Getenv("CAD_TEST_OS_VAULT") != "absent" {
		t.Skip("set CAD_TEST_OS_VAULT=absent on a host without a credential store")
	}
	ctx := context.Background()
	v := NewOS()
	if st := v.Status(ctx); st.State == StateAvailable {
		t.Fatalf("expected unavailable, got %+v", st)
	}
	if _, err := v.Get(ctx, "x"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("expected fail-closed error, got %v", err)
	}
	if err := v.Set(ctx, "x", []byte("y")); err == nil {
		t.Fatal("set succeeded without a store")
	}
}
