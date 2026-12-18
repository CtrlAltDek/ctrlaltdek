//go:build windows

package privfs_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs/privfstest"
	"golang.org/x/sys/windows"
)

// Runtime files a store directory holds, including SQLite sidecars and the broker lock.
var runtimeFiles = []string{"install.json", "runtime.db", "runtime.db-wal", "runtime.db-shm", "runtime.db-journal", "policy.db", "policy.db-wal", "policy.db-shm", "policy.db-journal", "broker.lock"}

// permissiveParent returns a directory whose inheritable DACL grants Authenticated
// Users read access, as a shared or misconfigured parent might, on any runner.
func permissiveParent(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	privfstest.Grant(t, d, windows.WinAuthenticatedUserSid, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	return d
}

func TestDefaultInheritanceIsRefused(t *testing.T) {
	parent := permissiveParent(t)
	plain := filepath.Join(parent, "plain")
	if err := os.Mkdir(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := privfs.EnsurePrivate(plain); !errors.Is(err, privfs.ErrNotPrivate) {
		t.Fatalf("inherited directory: %v", err)
	}
	if err := privfs.MkdirPrivate(plain); !errors.Is(err, privfs.ErrNotPrivate) {
		t.Fatalf("MkdirPrivate accepted an existing inherited directory: %v", err)
	}
	for _, name := range runtimeFiles {
		p := filepath.Join(parent, name)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := privfs.EnsurePrivate(p); !errors.Is(err, privfs.ErrNotPrivate) || err.Error() != privfs.ErrNotPrivate.Error()+": untrusted access grant" {
			t.Errorf("%s: expected a non-identifying denial for inherited access", name)
		}
	}
}

func TestMkdirPrivateBlocksInheritanceAndFilesInheritOnlyPrivateAccess(t *testing.T) {
	parent := permissiveParent(t)
	root := filepath.Join(parent, "base", "rt")
	if err := privfs.MkdirPrivate(root); err != nil {
		t.Fatal(err)
	}
	if !privfstest.Protected(t, root) {
		t.Fatal("new private directory inherits from its parent")
	}
	for _, name := range runtimeFiles {
		// SQLite, the lock and os.WriteFile create files with default (inherited) security.
		f, err := os.OpenFile(filepath.Join(root, name), os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		if err := privfs.EnsurePrivate(filepath.Join(root, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	nested := filepath.Join(root, "nested")
	if err := privfs.MkdirPrivate(nested); err != nil {
		t.Fatal(err)
	}
	if err := privfs.WriteNew(filepath.Join(nested, "x.json"), []byte("{}")); err != nil {
		t.Fatal(err)
	}
}

func TestExistingUnsafePathsFailClosedWithoutRewrite(t *testing.T) {
	root := filepath.Join(t.TempDir(), "rt")
	if err := privfs.MkdirPrivate(root); err != nil {
		t.Fatal(err)
	}
	before := privfstest.SDDL(t, root)
	if err := privfs.MkdirPrivate(root); err != nil {
		t.Fatalf("existing private directory: %v", err)
	}
	if after := privfstest.SDDL(t, root); after != before {
		t.Fatal("existing private directory was rewritten")
	}

	privfstest.Grant(t, root, windows.WinWorldSid, windows.NO_INHERITANCE)
	before = privfstest.SDDL(t, root)
	if err := privfs.MkdirPrivate(root); !errors.Is(err, privfs.ErrNotPrivate) {
		t.Fatalf("directory granting Everyone: %v", err)
	}
	if after := privfstest.SDDL(t, root); after != before {
		t.Fatal("unsafe directory permissions were rewritten")
	}

	inherit := filepath.Join(t.TempDir(), "inherit-only")
	if err := privfs.MkdirPrivate(inherit); err != nil {
		t.Fatal(err)
	}
	privfstest.Grant(t, inherit, windows.WinWorldSid, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT|windows.INHERIT_ONLY)
	if err := privfs.EnsurePrivate(inherit); !errors.Is(err, privfs.ErrNotPrivate) {
		t.Fatalf("inherit-only grant to future children: %v", err)
	}
}

func TestUnsafeRuntimeFilesFailClosed(t *testing.T) {
	root := filepath.Join(t.TempDir(), "rt")
	if err := privfs.MkdirPrivate(root); err != nil {
		t.Fatal(err)
	}
	for _, name := range runtimeFiles {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		privfstest.Grant(t, p, windows.WinWorldSid, windows.NO_INHERITANCE)
		before := privfstest.SDDL(t, p)
		if err := privfs.EnsurePrivate(p); !errors.Is(err, privfs.ErrNotPrivate) {
			t.Errorf("%s granting Everyone: %v", name, err)
		}
		if privfstest.SDDL(t, p) != before {
			t.Errorf("%s permissions were rewritten", name)
		}
	}
	null := filepath.Join(root, "null.db")
	if err := os.WriteFile(null, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	privfstest.NullDACL(t, null)
	if err := privfs.EnsurePrivate(null); !errors.Is(err, privfs.ErrNotPrivate) {
		t.Fatalf("NULL DACL: %v", err)
	}
}

func TestWriteNewIsExclusiveAndMissingIsNotAnError(t *testing.T) {
	root := filepath.Join(t.TempDir(), "rt")
	if err := privfs.MkdirPrivate(root); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "install.json")
	if err := privfs.WriteNew(p, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := privfs.WriteNew(p, []byte("b")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second WriteNew: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "a" {
		t.Fatalf("content replaced: %q", b)
	}
	if err := privfs.EnsurePrivate(filepath.Join(root, "absent")); err != nil {
		t.Fatal(err)
	}
}
