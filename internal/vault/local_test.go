package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
)

const (
	localPassphrase   = "synthetic-only-phrase"
	rotatedPassphrase = "synthetic-rotated-phrase"
	localSecretCanary = "SYNTHETIC-CREDENTIAL-CANARY"
)

func localIdentity() profile.Identity {
	return profile.Identity{
		Installation: "install-test-1234",
		Profile:      "profile-test-1234",
		Mode:         profile.Live,
		Operator:     profile.LocalOperator,
		Persistent:   true,
	}
}

func newTestLocal(t *testing.T, dir string, id profile.Identity) *Local {
	t.Helper()
	l, err := NewLocal(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestLocalInitializeUnlockAndRestartPersistence(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	id := localIdentity()
	l := newTestLocal(t, dir, id)
	if st := l.Status(ctx); st.State != StateMissing {
		t.Fatalf("initial status: %+v", st)
	}
	if err := l.Initialize(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	if st := l.Status(ctx); st.State != StateLocked {
		t.Fatalf("initialized status: %+v", st)
	}
	if err := l.Unlock(ctx, []byte("incorrect-synthetic-passphrase")); !errors.Is(err, ErrUnlockFailed) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if err := l.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	ref := Ref{Purpose: PurposeConnector, Identity: "synthetic-provider/account-1", ID: "token"}
	if err := l.SetScoped(ctx, ref, []byte(localSecretCanary)); err != nil {
		t.Fatal(err)
	}
	got, err := l.GetScoped(ctx, ref)
	if err != nil || string(got) != localSecretCanary {
		t.Fatalf("get: %q, %v", got, err)
	}
	if err := l.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.GetScoped(ctx, ref); !errors.Is(err, ErrLocked) {
		t.Fatalf("get after lock: %v", err)
	}
	reopened := newTestLocal(t, dir, id)
	if err := reopened.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Lock() })
	got, err = reopened.GetScoped(ctx, ref)
	if err != nil || string(got) != localSecretCanary {
		t.Fatalf("restart read: %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "vault.json.lock")); err != nil {
		t.Fatalf("missing lock file: %v", err)
	}
	if err := reopened.Lock(); err != nil {
		t.Fatal(err)
	}
}

func TestLocalFileIsPrivateAndContainsNoSecretMaterial(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	l := newTestLocal(t, dir, localIdentity())
	if err := l.Initialize(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	if err := l.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Lock() })
	ref := Ref{Purpose: PurposeConnector, Identity: "synthetic-provider/account-2", ID: "token"}
	if err := l.SetScoped(ctx, ref, []byte(localSecretCanary)); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "vault.json")
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("vault mode %o", info.Mode().Perm())
	}
	if err := privfs.EnsurePrivateFile(file); err != nil {
		t.Fatalf("vault ACL/permissions: %v", err)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{localSecretCanary, localPassphrase, "synthetic-provider/account-2", "token"} {
		if bytes.Contains(b, []byte(needle)) {
			t.Fatalf("plaintext %q found in vault file", needle)
		}
	}
	if err := l.Lock(); err != nil {
		t.Fatal(err)
	}
}

func TestInspectLocalRequiresExpectedProfileIdentity(t *testing.T) {
	root := t.TempDir()
	id := localIdentity()
	l := newTestLocal(t, filepath.Join(root, string(profile.Live)), id)
	if err := l.Initialize(context.Background(), []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	if st := InspectLocal(root, id); st.State != StateLocked || !st.Initialized {
		t.Fatalf("inspect matching identity: %+v", st)
	}
	other := id
	other.Installation = "other-installation-1234"
	if st := InspectLocal(root, other); st.State != StateError {
		t.Fatalf("inspect substituted identity: %+v", st)
	}
}

func TestLocalRejectsEntryBeforeVaultFileLimit(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	l := newTestLocal(t, dir, localIdentity())
	if err := l.Initialize(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	if err := l.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vault.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ref := Ref{Purpose: PurposeConnector, Identity: "synthetic-provider/oversize", ID: "token"}
	if err := l.SetScoped(ctx, ref, make([]byte, maxLocalSecretSize+1)); !errors.Is(err, ErrCapacity) {
		t.Fatalf("oversized secret: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("oversized secret changed the persisted vault")
	}
	if _, err := l.GetScoped(ctx, ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("oversized secret was persisted: %v", err)
	}
	if err := l.Lock(); err != nil {
		t.Fatal(err)
	}
}

func TestLocalCrossProfileAndPurposeSubstitutionFail(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	id := localIdentity()
	l := newTestLocal(t, dir, id)
	if err := l.Initialize(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	if err := l.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	ref := Ref{Purpose: PurposeConnector, Identity: "synthetic-provider/account-3", ID: "token"}
	if err := l.SetScoped(ctx, ref, []byte(localSecretCanary)); err != nil {
		t.Fatal(err)
	}
	if _, err := l.GetScoped(ctx, Ref{Purpose: PurposeInboundVerifier, Identity: ref.Identity, ID: ref.ID}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("purpose substitution: %v", err)
	}
	if err := l.Lock(); err != nil {
		t.Fatal(err)
	}

	other := id
	other.Profile = "profile-other-5678"
	cross := newTestLocal(t, dir, other)
	if err := cross.Unlock(ctx, []byte(localPassphrase)); !errors.Is(err, ErrUnlockFailed) {
		t.Fatalf("cross-profile unlock: %v", err)
	}
}

func TestLocalTamperingAndInterruptedTemporaryWrite(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	l := newTestLocal(t, dir, localIdentity())
	if err := l.Initialize(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	if err := l.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	ref := Ref{Purpose: PurposeConnector, Identity: "synthetic-provider/account-4", ID: "token"}
	if err := l.SetScoped(ctx, ref, []byte(localSecretCanary)); err != nil {
		t.Fatal(err)
	}
	if err := l.Lock(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vault.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".vault-interrupted.tmp"), []byte(`{"partial":`), 0o600); err != nil {
		t.Fatal(err)
	}
	var f localFile
	if err := json.Unmarshal(original, &f); err != nil {
		t.Fatal(err)
	}
	for key, entry := range f.Entries {
		encoded := []byte(entry.Ciphertext)
		if encoded[0] == 'A' {
			encoded[0] = 'B'
		} else {
			encoded[0] = 'A'
		}
		entry.Ciphertext = string(encoded)
		f.Entries[key] = entry
		break
	}
	tampered, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	check := newTestLocal(t, dir, localIdentity())
	if err := check.Unlock(ctx, []byte(localPassphrase)); !errors.Is(err, ErrUnlockFailed) {
		t.Fatalf("tampered vault unlocked: %v", err)
	}
}

func TestLocalRejectsHostileKDFParametersBeforeDeriving(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	l := newTestLocal(t, dir, localIdentity())
	if err := l.Initialize(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vault.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f localFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	f.KDF.MemoryKiB = ^uint32(0)
	b, err = json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Unlock(ctx, []byte(localPassphrase)); !errors.Is(err, ErrUnlockFailed) {
		t.Fatalf("hostile KDF descriptor: %v", err)
	}
}

func TestLocalPersistenceFailureDoesNotContinueWithStaleState(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	l := newTestLocal(t, dir, localIdentity())
	if err := l.Initialize(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	if err := l.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	ref := Ref{Purpose: PurposeConnector, Identity: "synthetic-provider/atomic", ID: "token"}
	if err := l.SetScoped(ctx, ref, []byte("before")); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "vault.json"))
	if err != nil {
		t.Fatal(err)
	}

	l.persist = func(string, []byte, bool) error { return errors.New("synthetic pre-commit failure") }
	if err := l.SetScoped(ctx, ref, []byte("not-committed")); err == nil {
		t.Fatal("expected persistence failure")
	}
	after, err := os.ReadFile(filepath.Join(dir, "vault.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("failed pre-commit write changed the durable snapshot")
	}
	got, err := l.GetScoped(ctx, ref)
	if err != nil || string(got) != "before" {
		t.Fatalf("old value after pre-commit failure: %q, %v", got, err)
	}

	l.persist = func(path string, data []byte, replace bool) error {
		if err := writeAtomicLocal(path, data, replace); err != nil {
			return err
		}
		return ErrCommitUncertain
	}
	if err := l.SetScoped(ctx, ref, []byte("committed-but-unconfirmed")); !errors.Is(err, ErrCommitUncertain) {
		t.Fatalf("post-commit uncertainty: %v", err)
	}
	if _, err := l.GetScoped(ctx, ref); !errors.Is(err, ErrCommitUncertain) {
		t.Fatalf("continued after uncertain commit: %v", err)
	}
	if err := l.Lock(); err != nil {
		t.Fatal(err)
	}
	reopened := newTestLocal(t, dir, localIdentity())
	if err := reopened.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	got, err = reopened.GetScoped(ctx, ref)
	if err != nil || string(got) != "committed-but-unconfirmed" {
		t.Fatalf("reopened value after uncertain commit: %q, %v", got, err)
	}
	if err := reopened.Lock(); err != nil {
		t.Fatal(err)
	}
}

func TestLocalPassphraseAndMasterKeyRotation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	l := newTestLocal(t, dir, localIdentity())
	if err := l.Initialize(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	if err := l.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	ref := Ref{Purpose: PurposeConnector, Identity: "synthetic-provider/account-5", ID: "token"}
	if err := l.SetScoped(ctx, ref, []byte(localSecretCanary)); err != nil {
		t.Fatal(err)
	}
	if err := l.ChangePassphrase(ctx, []byte(rotatedPassphrase)); err != nil {
		t.Fatal(err)
	}
	if err := l.RotateMasterKey(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := l.Unlock(ctx, []byte(localPassphrase)); !errors.Is(err, ErrUnlockFailed) {
		t.Fatalf("old passphrase still works: %v", err)
	}
	if err := l.Unlock(ctx, []byte(rotatedPassphrase)); err != nil {
		t.Fatal(err)
	}
	got, err := l.GetScoped(ctx, ref)
	if err != nil || string(got) != localSecretCanary {
		t.Fatalf("read after rotation: %q, %v", got, err)
	}
	if err := l.Lock(); err != nil {
		t.Fatal(err)
	}
}

func TestLocalBackupAndRestore(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	id := localIdentity()
	src := newTestLocal(t, filepath.Join(root, "src"), id)
	if err := src.Initialize(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	if err := src.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	ref := Ref{Purpose: PurposeConnector, Identity: "synthetic-provider/account-6", ID: "token"}
	if err := src.SetScoped(ctx, ref, []byte(localSecretCanary)); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(root, "backup", "vault.backup")
	if err := src.Backup(ctx, backup); err != nil {
		t.Fatal(err)
	}
	if err := src.Lock(); err != nil {
		t.Fatal(err)
	}

	restoreDir := filepath.Join(root, "restore")
	if err := RestoreBackup(ctx, backup, restoreDir, id); err != nil {
		t.Fatal(err)
	}
	restored := newTestLocal(t, restoreDir, id)
	if err := restored.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	got, err := restored.GetScoped(ctx, ref)
	if err != nil || string(got) != localSecretCanary {
		t.Fatalf("restored read: %q, %v", got, err)
	}
	if err := restored.Lock(); err != nil {
		t.Fatal(err)
	}

	other := id
	other.Profile = "profile-other-5678"
	if err := RestoreBackup(ctx, backup, filepath.Join(root, "other"), other); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("cross-profile restore: %v", err)
	}
}

func TestLocalConcurrentReferencesAndExclusiveUnlock(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	id := localIdentity()
	first := newTestLocal(t, dir, id)
	second := newTestLocal(t, dir, id)
	if err := first.Initialize(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	if err := first.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	if err := second.Unlock(ctx, []byte(localPassphrase)); !errors.Is(err, ErrVaultBusy) {
		t.Fatalf("second process lock: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ref := Ref{Purpose: PurposeConnector, Identity: "synthetic-provider/concurrent", ID: string(rune('a' + i))}
			value := []byte("synthetic-value-" + ref.ID)
			if err := first.SetScoped(ctx, ref, value); err != nil {
				errs <- err
				return
			}
			got, err := first.GetScoped(ctx, ref)
			if err != nil || !bytes.Equal(got, value) {
				errs <- errors.New("concurrent read did not match synthetic value")
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if err := first.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := second.Unlock(ctx, []byte(localPassphrase)); err != nil {
		t.Fatal(err)
	}
	if err := second.Lock(); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkLocalArgon2idUnlock(b *testing.B) {
	passphrase := []byte(localPassphrase)
	for i := 0; i < b.N; i++ {
		_, key, err := deriveLocalKEK(passphrase)
		if err != nil {
			b.Fatal(err)
		}
		clear(key)
	}
}

func BenchmarkLocalUnlock(b *testing.B) {
	ctx := context.Background()
	dir := b.TempDir()
	l, err := NewLocal(dir, localIdentity())
	if err != nil {
		b.Fatal(err)
	}
	passphrase := []byte(localPassphrase)
	if err := l.Initialize(ctx, passphrase); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = l.Lock() })
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := l.Unlock(ctx, passphrase); err != nil {
			b.Fatal(err)
		}
		if err := l.Lock(); err != nil {
			b.Fatal(err)
		}
	}
	if runtime.GOOS == "linux" {
		status, err := os.ReadFile("/proc/self/status")
		if err != nil {
			b.Fatal(err)
		}
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "VmHWM:") {
				fields := strings.Fields(line)
				if len(fields) != 3 {
					b.Fatalf("unexpected VmHWM line: %q", line)
				}
				kib, err := strconv.ParseFloat(fields[1], 64)
				if err != nil {
					b.Fatal(err)
				}
				b.ReportMetric(kib, "peak-rss-KiB")
				break
			}
		}
	}
}

func BenchmarkLocalScopedGet(b *testing.B) {
	ctx := context.Background()
	dir := b.TempDir()
	l, err := NewLocal(dir, localIdentity())
	if err != nil {
		b.Fatal(err)
	}
	passphrase := []byte(localPassphrase)
	if err := l.Initialize(ctx, passphrase); err != nil {
		b.Fatal(err)
	}
	if err := l.Unlock(ctx, passphrase); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = l.Lock() })
	ref := Ref{Purpose: PurposeConnector, Identity: "synthetic-provider/benchmark", ID: "token"}
	if err := l.SetScoped(ctx, ref, []byte(localSecretCanary)); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		value, err := l.GetScoped(ctx, ref)
		if err != nil {
			b.Fatal(err)
		}
		clear(value)
	}
}
