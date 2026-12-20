//go:build linux

package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

// recordingOSKeyring records only account names written by this test, so
// cleanup can remove its own synthetic items from the ephemeral keyring.
type recordingOSKeyring struct {
	mu       sync.Mutex
	accounts map[string]bool
}

func (k *recordingOSKeyring) Get(service, account string) (string, error) {
	return (systemKeyring{}).Get(service, account)
}

func (k *recordingOSKeyring) Set(service, account, value string) error {
	k.mu.Lock()
	k.accounts[account] = true
	k.mu.Unlock()
	return (systemKeyring{}).Set(service, account, value)
}

func (k *recordingOSKeyring) Delete(service, account string) error {
	return (systemKeyring{}).Delete(service, account)
}

// Run only in the isolated, ephemeral keyring CI container. This exercises
// Secret Service compatibility, not crash durability or production approval.
func TestLinuxCopilotSecretServiceIntegration(t *testing.T) {
	if os.Getenv("CAD_TEST_OS_VAULT") != "1" {
		t.Skip("requires CAD_TEST_OS_VAULT=1 in the isolated keyring CI container")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal("cannot create isolated synthetic test identity")
	}
	installation := "test-install-" + hex.EncodeToString(id[:])
	profile := "test-profile-" + hex.EncodeToString(id[:])
	dir := t.TempDir()
	ctx := context.Background()
	ring := &recordingOSKeyring{accounts: make(map[string]bool)}
	safeCleanup := true
	v, err := NewLinuxCopilotOS(dir, installation, profile)
	if err != nil {
		t.Fatal("cannot construct Linux credential vault")
	}
	v.keyring, v.Timeout = ring, 10*time.Second
	t.Cleanup(func() {
		// A timed-out mutation could still be outstanding; never race cleanup
		// against it. The isolated CI daemon discards all items on exit.
		if !safeCleanup {
			t.Log("skipping keyring cleanup after an uncertain mutation")
			return
		}
		ring.mu.Lock()
		accounts := make([]string, 0, len(ring.accounts))
		for account := range ring.accounts {
			accounts = append(accounts, account)
		}
		ring.mu.Unlock()
		for _, account := range accounts {
			err := v.call(ctx, func() error { return ring.Delete(ServiceName, account) })
			if err != nil && !errors.Is(err, ErrNotFound) {
				t.Error("could not clean up synthetic keyring items")
				return
			}
		}
	})
	if err := v.InitializeCredentialLifecycle(ctx); err != nil {
		safeCleanup = false
		t.Fatal("Secret Service initialization failed")
	}
	ref := copilotTestRef()
	open := func(v *OS) (CopilotScoped, func()) {
		t.Helper()
		tx, release, err := v.BeginCredentialLifecycle(ctx, profile)
		if err != nil {
			t.Fatal("could not open credential lifecycle")
		}
		t.Cleanup(release)
		return tx, release
	}
	reopen := func() *OS {
		t.Helper()
		next, err := NewLinuxCopilotOS(dir, installation, profile)
		if err != nil {
			t.Fatal("could not reconstruct credential vault")
		}
		next.keyring, next.Timeout = ring, 10*time.Second
		return next
	}
	first := []byte("synthetic-secret-service-test-only")
	tx, release := open(v)
	if err := tx.SetScoped(ctx, ref, first); err != nil {
		safeCleanup = false
		t.Fatal("synthetic credential write failed")
	}
	release()

	v = reopen()
	tx, release = open(v)
	got, err := tx.GetScoped(ctx, ref)
	if err != nil || !bytes.Equal(got, first) {
		release()
		t.Fatal("synthetic credential did not survive reopen")
	}
	clear(got)
	release()

	// Inject a local journal failure before the pending record is written.
	// Recovery models independent grant revocation; no provider is contacted.
	custody := v.copilot.(*linuxCopilotCustody)
	custody.persistJournal = func(string, []byte, bool) error {
		return errors.New("synthetic interrupted journal")
	}
	tx, release = open(v)
	if err := tx.SetScoped(ctx, ref, []byte("synthetic-replacement")); err == nil {
		release()
		t.Fatal("expected interrupted journal write")
	}
	release()

	v = reopen()
	tx, release = open(v)
	if _, err := tx.GetScoped(ctx, ref); !errors.Is(err, ErrCommitUncertain) {
		release()
		t.Fatal("interrupted credential was not blocked")
	}
	if err := tx.RecoverScoped(ctx, ref, []byte(`{"state":"revoked"}`)); err != nil {
		safeCleanup = false
		release()
		t.Fatal("synthetic revocation recovery failed")
	}
	release()

	v = reopen()
	tx, release = open(v)
	if _, err := tx.GetScoped(ctx, ref); !errors.Is(err, ErrNotFound) {
		release()
		t.Fatal("revoked credential was available after reopen")
	}
	second := []byte("synthetic-secret-service-replacement")
	if err := tx.SetScoped(ctx, ref, second); err != nil {
		safeCleanup = false
		release()
		t.Fatal("replacement credential write failed")
	}
	got, err = tx.GetScoped(ctx, ref)
	if err != nil || !bytes.Equal(got, second) {
		release()
		t.Fatal("replacement credential read failed")
	}
	clear(got)
	release()
}
