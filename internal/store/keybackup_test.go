package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/crypt"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

func TestRootKeyBackupRoundTripAndRefusals(t *testing.T) {
	ctx := context.Background()
	k, err := crypt.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	src := vault.NewFixture()
	if err := src.Set(ctx, "root/live-a", k.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := src.Set(ctx, "other/secret", []byte("must-not-leak")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "k.bak")
	pass := []byte("correct horse battery")
	if err := ExportRootKey(ctx, src, "live-a", []byte("short"), file); !errors.Is(err, ErrWeakRecoveryPassphrase) {
		t.Fatalf("weak passphrase accepted: %v", err)
	}
	if err := ExportRootKey(ctx, src, "live-a", pass, file); err != nil {
		t.Fatal(err)
	}
	if err := ExportRootKey(ctx, src, "live-a", pass, file); err == nil {
		t.Fatal("export overwrote an existing file")
	}
	raw, _ := os.ReadFile(file)
	if bytes.Contains(raw, k.Bytes()) || bytes.Contains(raw, []byte("must-not-leak")) {
		t.Fatal("backup contains plaintext key or unrelated secret")
	}
	if fi, _ := os.Stat(file); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}

	dst := vault.NewFixture()
	if err := ImportRootKey(ctx, dst, "live-a", []byte("wrong passphrase!!"), file); !errors.Is(err, ErrKeyBackupInvalid) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if err := ImportRootKey(ctx, dst, "live-b", pass, file); !errors.Is(err, ErrKeyBackupInvalid) {
		t.Fatalf("other profile accepted: %v", err)
	}
	if err := ImportRootKey(ctx, dst, "live-a", pass, file); err != nil {
		t.Fatal(err)
	}
	got, _ := dst.Get(ctx, "root/live-a")
	if !bytes.Equal(got, k.Bytes()) {
		t.Fatal("restored key differs")
	}
	if err := ImportRootKey(ctx, dst, "live-a", pass, file); !errors.Is(err, ErrRootKeyExists) {
		t.Fatalf("overwrite not refused: %v", err)
	}
	if _, err := dst.Get(ctx, "other/secret"); !errors.Is(err, vault.ErrNotFound) {
		t.Fatal("unrelated secret was restored")
	}
}
