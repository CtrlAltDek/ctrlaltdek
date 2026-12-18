//go:build unix

package privfs_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
)

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestMkdirPrivateCreatesOwnerOnlyDirectories(t *testing.T) {
	root := filepath.Join(t.TempDir(), "base", "rt")
	if err := privfs.MkdirPrivate(root); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, root); m != 0o700 {
		t.Fatalf("mode %v", m)
	}
	p := filepath.Join(root, "install.json")
	if err := privfs.WriteNew(p, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, p); m != 0o600 {
		t.Fatalf("file mode %v", m)
	}
	if err := privfs.WriteNew(p, []byte("x")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second WriteNew: %v", err)
	}
}

// The store already tightened its own directory and files; that is kept on Unix.
func TestExistingOwnedPathsAreTightened(t *testing.T) {
	root := filepath.Join(t.TempDir(), "rt")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}

	wal := filepath.Join(root, "runtime.db-wal")
	if err := os.WriteFile(wal, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := privfs.MkdirPrivate(root); err != nil {
		t.Fatal(err)
	}
	if err := privfs.EnsurePrivate(wal); err != nil {
		t.Fatal(err)
	}
	if mode(t, root) != 0o700 || mode(t, wal) != 0o600 {
		t.Fatalf("modes %v %v", mode(t, root), mode(t, wal))
	}
	if err := privfs.EnsurePrivate(filepath.Join(root, "absent")); err != nil {
		t.Fatal(err)
	}
}

func TestLinkedPathsAreNotTightened(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "rt")
	if err := os.Symlink(parent, root); err != nil {
		t.Fatal(err)
	}
	if err := privfs.MkdirPrivate(root); !errors.Is(err, privfs.ErrNotPrivate) {
		t.Fatalf("linked directory: %v", err)
	}
	target := filepath.Join(parent, "unrelated")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "broker.lock")
	if err := os.Link(target, link); err != nil {
		t.Fatal(err)
	}
	if err := privfs.EnsurePrivate(link); !errors.Is(err, privfs.ErrNotPrivate) || mode(t, target) != 0o644 {
		t.Fatalf("hard link was not safely refused: %v", err)
	}
}
