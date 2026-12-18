//go:build windows

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs/privfstest"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"golang.org/x/sys/windows"
)

func permissiveParent(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	privfstest.Grant(t, d, windows.WinAuthenticatedUserSid, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	return d
}

// A new store root must not inherit access from a parent that grants other principals.
func TestNewStoreRootIsPrivateUnderPermissiveParent(t *testing.T) {
	dir := filepath.Join(permissiveParent(t), "rt")
	s, err := Open(context.Background(), Config{Mode: Disk, Dir: dir, Vault: vault.NewFixture(), Profile: testDiskProfile})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.AppendViewRevision(rev(1, "x")); err != nil {
		t.Fatal(err)
	}
	checkPrivate(t, dir, 0)
	n := 0
	for _, f := range storeFiles {
		p := filepath.Join(dir, f)
		if _, err := os.Stat(p); err == nil {
			checkPrivate(t, p, 0)
			n++
		}
	}
	if n < 4 {
		t.Fatalf("expected the databases, metadata and lock to exist, found %d files", n)
	}
}

// An existing directory with inherited access to other principals is refused, and nothing is written into it.
func TestExistingInheritedStoreRootFailsClosed(t *testing.T) {
	dir := filepath.Join(permissiveParent(t), "rt")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(context.Background(), Config{Mode: Disk, Dir: dir, Vault: vault.NewFixture(), Profile: testDiskProfile}); !errors.Is(err, privfs.ErrNotPrivate) {
		t.Fatalf("inherited root accepted: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("store wrote %d entries into a refused directory", len(entries))
	}
}

func TestStoreRefusesNonInheritingDirectoryBeforeCreatingFiles(t *testing.T) {
	dir := tempDir(t)
	if err := privfs.MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// The directory itself is private, but the grant applies to directories only.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;CI;FA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	before := privfstest.SDDL(t, dir)
	s, err := Open(context.Background(), Config{Mode: Disk, Dir: dir, Vault: vault.NewFixture(), Profile: testDiskProfile})
	if s != nil {
		s.Close()
	}
	if !errors.Is(err, privfs.ErrNotPrivate) {
		t.Fatalf("missing file inheritance: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 || before != privfstest.SDDL(t, dir) {
		t.Fatal("refused directory must remain empty with its original ACL")
	}
}

// Each store file, SQLite sidecar and the lock is verified before use.
func TestUnsafeStoreFilesFailClosed(t *testing.T) {
	for _, name := range []string{"install.json", "runtime.db", "policy.db", "broker.lock", "runtime.db-wal", "runtime.db-shm", "policy.db-wal", "policy.db-shm", "runtime.db-journal"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			dir := tempDir(t)
			v := vault.NewFixture()
			s, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.AppendViewRevision(rev(1, "x")); err != nil {
				t.Fatal(err)
			}
			s.Close()
			p := filepath.Join(dir, name)
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				// Synthetic empty sidecar: SQLite would treat it as empty if it were ever opened.
				if err := os.WriteFile(p, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			privfstest.Grant(t, p, windows.WinWorldSid, windows.NO_INHERITANCE)
			if s, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile}); !errors.Is(err, privfs.ErrNotPrivate) {
				if s != nil {
					s.Close()
				}
				t.Fatalf("store opened with %s readable by Everyone: %v", name, err)
			}
		})
	}
}
