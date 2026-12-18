//go:build unix

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

func TestStoreRefusesLinkedStateBeforeUse(t *testing.T) {
	for _, name := range storeFiles {
		t.Run(name, func(t *testing.T) {
			dir := tempDir(t)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(filepath.Dir(dir), "unrelated")
			if err := os.WriteFile(target, []byte("unchanged"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(target, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			s, err := Open(context.Background(), Config{Mode: Disk, Dir: dir, Vault: vault.NewFixture(), Profile: testDiskProfile})
			if s != nil {
				s.Close()
			}
			if !errors.Is(err, privfs.ErrNotPrivate) {
				t.Fatalf("linked state not refused: %v", err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Fatal("created files before refusing the linked path")
			}
			if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o644 {
				t.Fatal("target permissions changed")
			}
			if b, err := os.ReadFile(target); err != nil || string(b) != "unchanged" {
				t.Fatal("target contents changed")
			}
		})
	}
}
