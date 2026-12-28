package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/crypt"
	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

var recoveryPassphrase = []byte("correct horse battery")

func newRecoveryProfile(t *testing.T) (profile.Identity, string) {
	t.Helper()
	id, dir, err := profile.Open(t.TempDir(), profile.Live)
	if err != nil {
		t.Fatal(err)
	}
	return id, dir
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func newRootKey(t *testing.T) *crypt.Key {
	t.Helper()
	k, err := crypt.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newEncryptedRecoveryStore(t *testing.T, id profile.Identity, dir string) (*vault.Fixture, []byte) {
	t.Helper()
	ctx := context.Background()
	v := vault.NewFixture()
	s, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: id})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := v.Get(ctx, "root/"+string(id.Profile))
	if err != nil {
		s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return v, raw
}

func exportRecoveryKey(t *testing.T, v vault.Vault, id profile.Identity, dir, dst string) {
	t.Helper()
	if err := os.Chmod(filepath.Dir(dst), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ExportRootKey(context.Background(), v, id, dir, recoveryPassphrase, dst); err != nil {
		t.Fatal(err)
	}
}

func writeRecoveryBackup(t *testing.T, id profile.Identity, raw, pass []byte, dst string) {
	t.Helper()
	salt := make([]byte, keyBackupSaltSize)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	aead, err := keyBackupAEAD(context.Background(), pass, salt)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	blob := aead.Seal(nonce, nonce, raw, keyBackupAAD(string(id.Profile)))
	encoded, err := json.Marshal(keyBackupFile{keyBackupFormat, keyBackupVersion, string(id.Profile), salt, blob})
	if err != nil {
		t.Fatal(err)
	}
	if err := privfs.WriteNew(dst, encoded); err != nil {
		t.Fatal(err)
	}
}

func TestRootKeyBackupRoundTripAndRefusals(t *testing.T) {
	ctx := context.Background()
	id, dir := newRecoveryProfile(t)
	src, keyBytes := newEncryptedRecoveryStore(t, id, dir)
	if err := src.Set(ctx, "other/secret", []byte("must-not-leak")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(privateTempDir(t), "k.bak")
	if err := ExportRootKey(ctx, src, id, dir, []byte("short"), file); !errors.Is(err, ErrWeakRecoveryPassphrase) {
		t.Fatalf("weak passphrase accepted: %v", err)
	}
	if err := ExportRootKey(ctx, src, id, dir, recoveryPassphrase, file); err != nil {
		t.Fatal(err)
	}
	if err := ExportRootKey(ctx, src, id, dir, recoveryPassphrase, file); err == nil {
		t.Fatal("export overwrote an existing file")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, keyBytes) || bytes.Contains(raw, []byte("must-not-leak")) {
		t.Fatal("backup contains plaintext key or unrelated secret")
	}
	fi, err := os.Lstat(file)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("backup file/info: %v, %v", fi, err)
	}
	// Windows' POSIX mode bits do not describe its file access control.
	// Keep the exact Unix mode assertion and verify platform privacy on both.
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode: %o", fi.Mode().Perm())
	}
	if err := privfs.EnsurePrivateFile(file); err != nil {
		t.Fatalf("backup not private: %v", err)
	}

	dst := vault.NewFixture()
	if err := ImportRootKey(ctx, dst, id, dir, []byte("wrong passphrase!!"), file); !errors.Is(err, ErrKeyBackupInvalid) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	otherID, otherDir := newRecoveryProfile(t)
	if err := ImportRootKey(ctx, dst, otherID, otherDir, recoveryPassphrase, file); !errors.Is(err, ErrKeyBackupInvalid) {
		t.Fatalf("other profile accepted: %v", err)
	}
	if err := ImportRootKey(ctx, dst, id, dir, recoveryPassphrase, file); err != nil {
		t.Fatal(err)
	}
	got, err := dst.Get(ctx, "root/"+string(id.Profile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, keyBytes) {
		t.Fatal("restored key differs")
	}
	clear(got)
	if err := ImportRootKey(ctx, dst, id, dir, recoveryPassphrase, file); !errors.Is(err, ErrRootKeyExists) {
		t.Fatalf("overwrite not refused: %v", err)
	}
	if _, err := dst.Get(ctx, "other/secret"); !errors.Is(err, vault.ErrNotFound) {
		t.Fatal("unrelated secret was restored")
	}
}

func TestRootKeyImportRejectsWrongKeyForExistingStore(t *testing.T) {
	ctx := context.Background()
	id, dir := newRecoveryProfile(t)
	originalVault, originalKey := newEncryptedRecoveryStore(t, id, dir)
	wrongKey := newRootKey(t)
	file := filepath.Join(privateTempDir(t), "wrong-key.backup")
	writeRecoveryBackup(t, id, wrongKey.Bytes(), recoveryPassphrase, file)

	destination := vault.NewFixture()
	if err := ImportRootKey(ctx, destination, id, dir, recoveryPassphrase, file); !errors.Is(err, ErrRootKeyMismatch) {
		t.Fatalf("wrong backup key was not rejected: %v", err)
	}
	if _, err := destination.Get(ctx, "root/"+string(id.Profile)); !errors.Is(err, vault.ErrNotFound) {
		t.Fatal("mismatched backup key was written to credential custody")
	}
	reopened, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: originalVault, Profile: id})
	if err != nil {
		t.Fatalf("existing store no longer opens with its original key: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	if len(originalKey) != crypt.KeySize+8 {
		t.Fatal("test store returned invalid original root key")
	}
}

func TestRootKeyExportRejectsWrongKeyWithoutCreatingBackup(t *testing.T) {
	id, dir := newRecoveryProfile(t)
	_, _ = newEncryptedRecoveryStore(t, id, dir)
	wrongKey := newRootKey(t)
	wrongVault := vault.NewFixture()
	if err := wrongVault.Set(context.Background(), "root/"+string(id.Profile), wrongKey.Bytes()); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(privateTempDir(t), "wrong-key.backup")
	if err := ExportRootKey(context.Background(), wrongVault, id, dir, recoveryPassphrase, file); !errors.Is(err, ErrRootKeyMismatch) {
		t.Fatalf("wrong backup key was not rejected: %v", err)
	}
	if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed export created backup: %v", err)
	}
}

func TestRootKeyStoreValidationDoesNotRepairFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not a Windows ACL check")
	}
	id, dir := newRecoveryProfile(t)
	source, _ := newEncryptedRecoveryStore(t, id, dir)
	file := filepath.Join(privateTempDir(t), "backup")
	exportRecoveryKey(t, source, id, dir, file)
	dbPath := filepath.Join(dir, "runtime.db")
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatal(err)
	}

	destination := vault.NewFixture()
	if err := ImportRootKey(context.Background(), destination, id, dir, recoveryPassphrase, file); !errors.Is(err, ErrRootKeyMismatch) {
		t.Fatalf("unsafe store file was not refused: %v", err)
	}
	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("read-only validation changed file permissions to %o", info.Mode().Perm())
	}
	if _, err := destination.Get(context.Background(), "root/"+string(id.Profile)); !errors.Is(err, vault.ErrNotFound) {
		t.Fatal("validation failure wrote root key")
	}
}

func TestRootKeyBackupRejectsMalformedInput(t *testing.T) {
	id, dir := newRecoveryProfile(t)
	src, _ := newEncryptedRecoveryStore(t, id, dir)
	dst := vault.NewFixture()
	for name, content := range map[string][]byte{
		"oversized": bytes.Repeat([]byte("x"), maxKeyBackupFile+1),
		"unknown":   []byte(`{"format":"ctrlaltdek-root-key-backup","version":1,"installId":"x","salt":[],"blob":[],"extra":true}`),
		"duplicate": []byte(`{"format":"ctrlaltdek-root-key-backup","Format":"ctrlaltdek-root-key-backup","version":1,"installId":"x","salt":[],"blob":[]}`),
		"trailing":  []byte(`{} {}`),
	} {
		t.Run(name, func(t *testing.T) {
			src := filepath.Join(t.TempDir(), "input")
			if err := os.WriteFile(src, content, 0o600); err != nil {
				t.Fatal(err)
			}
			err := ImportRootKey(context.Background(), dst, id, dir, recoveryPassphrase, src)
			if !errors.Is(err, ErrKeyBackupInvalid) {
				t.Fatalf("malformed input accepted: %v", err)
			}
		})
	}

	valid := filepath.Join(t.TempDir(), "valid")
	exportRecoveryKey(t, src, id, dir, valid)
	if runtime.GOOS != "windows" {
		permissive := filepath.Join(t.TempDir(), "permissive")
		content, err := os.ReadFile(valid)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(permissive, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(permissive, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ImportRootKey(context.Background(), dst, id, dir, recoveryPassphrase, permissive); !errors.Is(err, privfs.ErrNotPrivate) {
			t.Fatalf("permissive recovery file was accepted: %v", err)
		}
		info, err := os.Stat(permissive)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("rejected recovery file permissions changed to %o", info.Mode().Perm())
		}
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(valid, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := ImportRootKey(context.Background(), dst, id, dir, recoveryPassphrase, link); err == nil {
		t.Fatal("symlink recovery input accepted")
	}
	if _, err := dst.Get(context.Background(), "root/"+string(id.Profile)); !errors.Is(err, vault.ErrNotFound) {
		t.Fatal("rejected input changed the credential store")
	}
}

func TestRootKeyExportRequiresPrivateDestinationParent(t *testing.T) {
	id, dir := newRecoveryProfile(t)
	src, _ := newEncryptedRecoveryStore(t, id, dir)
	parent := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(t.TempDir(), parent); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	err := ExportRootKey(context.Background(), src, id, dir, recoveryPassphrase, filepath.Join(parent, "backup"))
	if err == nil {
		t.Fatal("export accepted a symlink destination parent")
	}
	if runtime.GOOS != "windows" {
		public := filepath.Join(t.TempDir(), "public")
		if err := os.Mkdir(public, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(public, 0o755); err != nil {
			t.Fatal(err)
		}
		err := ExportRootKey(context.Background(), src, id, dir, recoveryPassphrase, filepath.Join(public, "backup"))
		if !errors.Is(err, privfs.ErrNotPrivate) {
			t.Fatalf("public destination parent was accepted: %v", err)
		}
		info, err := os.Stat(public)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("rejected export changed directory permissions to %o", info.Mode().Perm())
		}
	}
}

func TestRootKeyBackupHonorsCancellation(t *testing.T) {
	id, dir := newRecoveryProfile(t)
	src, _ := newEncryptedRecoveryStore(t, id, dir)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	file := filepath.Join(t.TempDir(), "backup")
	if err := ExportRootKey(ctx, src, id, dir, recoveryPassphrase, file); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled export: %v", err)
	}
	if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled export wrote a file: %v", err)
	}
	dst := vault.NewFixture()
	if err := ImportRootKey(ctx, dst, id, dir, recoveryPassphrase, "missing"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled import: %v", err)
	}
	if _, err := dst.Get(context.Background(), "root/"+string(id.Profile)); !errors.Is(err, vault.ErrNotFound) {
		t.Fatal("cancelled import touched the credential store")
	}
}

type cancelOnGetVault struct {
	*vault.Fixture
	cancel context.CancelFunc
}

func (v cancelOnGetVault) Get(context.Context, string) ([]byte, error) {
	v.cancel()
	return nil, vault.ErrNotFound
}

func TestRootKeyImportCancellationAfterLookupDoesNotSet(t *testing.T) {
	id, dir := newRecoveryProfile(t)
	source, _ := newEncryptedRecoveryStore(t, id, dir)
	file := filepath.Join(t.TempDir(), "backup")
	exportRecoveryKey(t, source, id, dir, file)

	ctx, cancel := context.WithCancel(context.Background())
	dst := cancelOnGetVault{Fixture: vault.NewFixture(), cancel: cancel}
	if err := ImportRootKey(ctx, dst, id, dir, recoveryPassphrase, file); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled import after lookup: %v", err)
	}
	if _, err := dst.Fixture.Get(context.Background(), "root/"+string(id.Profile)); !errors.Is(err, vault.ErrNotFound) {
		t.Fatal("cancelled import wrote a key")
	}
}

type ambiguousSetVault struct{ *vault.Fixture }

func (v ambiguousSetVault) Set(ctx context.Context, account string, value []byte) error {
	_ = v.Fixture.Set(ctx, account, value)
	return errors.New("simulated ambiguous keychain timeout")
}

func TestRootKeyImportReconcilesUncertainCompletedSet(t *testing.T) {
	id, dir := newRecoveryProfile(t)
	source, _ := newEncryptedRecoveryStore(t, id, dir)
	file := filepath.Join(t.TempDir(), "backup")
	exportRecoveryKey(t, source, id, dir, file)

	dst := ambiguousSetVault{Fixture: vault.NewFixture()}
	if err := ImportRootKey(context.Background(), dst, id, dir, recoveryPassphrase, file); !errors.Is(err, ErrRootKeyRestoreUncertain) {
		t.Fatalf("ambiguous Set result: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, keyRestoreMarker)); err != nil {
		t.Fatalf("pending marker missing: %v", err)
	}
	if err := ImportRootKey(context.Background(), dst, id, dir, recoveryPassphrase, file); err != nil {
		t.Fatalf("matching backup did not reconcile a completed restore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, keyRestoreMarker)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resolved pending marker remains: %v", err)
	}
	if err := ImportRootKey(context.Background(), dst, id, dir, recoveryPassphrase, file); !errors.Is(err, ErrRootKeyExists) {
		t.Fatalf("later restore did not refuse overwrite: %v", err)
	}
}

type ambiguousNoWriteVault struct{ *vault.Fixture }

func (v ambiguousNoWriteVault) Set(context.Context, string, []byte) error {
	return errors.New("simulated ambiguous keychain timeout")
}

func TestRootKeyImportDoesNotRetryUnresolvedSet(t *testing.T) {
	id, dir := newRecoveryProfile(t)
	source, _ := newEncryptedRecoveryStore(t, id, dir)
	file := filepath.Join(t.TempDir(), "backup")
	exportRecoveryKey(t, source, id, dir, file)
	dst := ambiguousNoWriteVault{Fixture: vault.NewFixture()}
	for attempt := 0; attempt < 2; attempt++ {
		if err := ImportRootKey(context.Background(), dst, id, dir, recoveryPassphrase, file); !errors.Is(err, ErrRootKeyRestoreUncertain) {
			t.Fatalf("attempt %d did not fail closed: %v", attempt+1, err)
		}
	}
	if _, err := dst.Fixture.Get(context.Background(), "root/"+string(id.Profile)); !errors.Is(err, vault.ErrNotFound) {
		t.Fatal("unresolved restore unexpectedly created a key")
	}
}

func TestRootKeyImportRefusesConcurrentProfileUse(t *testing.T) {
	id, dir := newRecoveryProfile(t)
	source, _ := newEncryptedRecoveryStore(t, id, dir)
	file := filepath.Join(t.TempDir(), "backup")
	exportRecoveryKey(t, source, id, dir, file)
	unlock, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	dst := vault.NewFixture()
	if err := ImportRootKey(context.Background(), dst, id, dir, recoveryPassphrase, file); err == nil {
		t.Fatal("restore proceeded while profile lock was held")
	}
	if _, err := dst.Get(context.Background(), "root/"+string(id.Profile)); !errors.Is(err, vault.ErrNotFound) {
		t.Fatal("busy-profile refusal changed the credential store")
	}
}

func TestConcurrentRootKeyRestoresCannotOverwrite(t *testing.T) {
	id, dir := newRecoveryProfile(t)
	source, keyA := newEncryptedRecoveryStore(t, id, dir)
	account := "root/" + string(id.Profile)
	fileA := filepath.Join(t.TempDir(), "a.backup")
	exportRecoveryKey(t, source, id, dir, fileA)

	dst := vault.NewFixture()
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- ImportRootKey(context.Background(), dst, id, dir, recoveryPassphrase, fileA)
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successful restores = %d, want one", successes)
	}
	got, err := dst.Get(context.Background(), account)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(got)
	if !bytes.Equal(got, keyA) {
		t.Fatal("stored key differs from the matching backup")
	}
	if err := ImportRootKey(context.Background(), dst, id, dir, recoveryPassphrase, fileA); !errors.Is(err, ErrRootKeyExists) {
		t.Fatalf("later restore did not refuse overwrite: %v", err)
	}
}

func TestRootKeyProfileMustAlreadyExistAndBeLive(t *testing.T) {
	id, dir := newRecoveryProfile(t)
	fixtureID := id
	fixtureID.Mode = profile.Fixture
	if err := ExportRootKey(context.Background(), vault.NewFixture(), fixtureID, dir, recoveryPassphrase, filepath.Join(t.TempDir(), "backup")); err == nil {
		t.Fatal("fixture profile accepted for recovery")
	}
	missingDir := filepath.Join(t.TempDir(), string(profile.Live))
	if err := ImportRootKey(context.Background(), vault.NewFixture(), id, missingDir, recoveryPassphrase, "unused"); err == nil {
		t.Fatal("missing profile directory accepted for recovery")
	}
	if _, err := os.Lstat(missingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recovery created profile state: %v", err)
	}
}

func TestPendingRootKeyRestoreBlocksStoreOpen(t *testing.T) {
	id, dir := newRecoveryProfile(t)
	if err := os.WriteFile(filepath.Join(dir, keyRestoreMarker), []byte(string(id.Profile)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(context.Background(), Config{Mode: Disk, Dir: dir, Vault: vault.NewFixture(), Profile: id})
	if !errors.Is(err, ErrRootKeyRestoreUncertain) {
		t.Fatalf("pending root restore did not block store open: %v", err)
	}
}

func TestRootKeyBackupProfileBindingIsStrict(t *testing.T) {
	id, dir := newRecoveryProfile(t)
	source, _ := newEncryptedRecoveryStore(t, id, dir)
	file := filepath.Join(t.TempDir(), "backup")
	exportRecoveryKey(t, source, id, dir, file)
	wrongDir := filepath.Dir(dir)
	if err := ExportRootKey(context.Background(), source, id, wrongDir, recoveryPassphrase, filepath.Join(t.TempDir(), "bad")); err == nil {
		t.Fatal("incorrect profile directory accepted")
	}
	if _, err := os.Lstat(filepath.Join(wrongDir, "broker.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected profile binding created a lock file: %v", err)
	}
}
