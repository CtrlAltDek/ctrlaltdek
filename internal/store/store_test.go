package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

const sentinel = "SENTINEL-c0ffee-7Q9"

func rev(seq int64, title string) view.Revision {
	return view.Revision{Workspace: "personal", ViewID: "release-watch", Revision: seq, Actor: "operator", At: time.Now(), Summary: "s",
		Doc: &view.View{SchemaVersion: 1, ID: "release-watch", Title: title, Revision: seq, Lifetime: "persistent",
			Columns: []view.Column{{ID: "c", Title: "c", Renderer: "feed", SourceIDs: []string{"s"}, Width: "normal"}}}}
}

func tempDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := CheckOutsideWorktree(d); err != nil {
		t.Skipf("temp dir is inside a worktree: %v", err)
	}
	return filepath.Join(d, "rt")
}

func TestDiskRoundTripNoPlaintext(t *testing.T) {
	ctx := context.Background()
	dir := tempDir(t)
	v := vault.NewFixture()
	s, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s != nil {
			s.Close()
		}
	})
	if err := s.AppendViewRevision(rev(1, "View "+sentinel)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutObservations("gh-prs-"+sentinel, map[string]string{"title": "PR " + sentinel}); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(audit.Record{Kind: "audit", Reasons: []string{sentinel}}); err != nil {
		t.Fatal(err)
	}
	grant, _ := json.Marshal(map[string]string{"target": "#releases " + sentinel})
	if _, err := log.Commit(audit.Record{Kind: "granted", GrantID: "g-" + sentinel}, []audit.Change{{Kind: "grant", ID: "g-" + sentinel, After: grant}}); err != nil {
		t.Fatal(err)
	}
	scan := func(stage string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == 0 {
			t.Fatal("no files written")
		}
		for _, e := range entries {
			path := filepath.Join(dir, e.Name())
			if e.Name() == "broker.lock" {
				// Windows enforces the byte-range lock even for reads. Prove
				// the lock file contains no data without reading a locked byte.
				info, err := e.Info()
				if err != nil {
					t.Fatal(err)
				}
				if info.Size() != 0 {
					t.Fatalf("%s: non-empty broker.lock", stage)
				}
				continue
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(b, []byte(sentinel)) || bytes.Contains(b, []byte("c0ffee")) {
				t.Fatalf("%s: plaintext sentinel found in %s", stage, e.Name())
			}
			if strings.HasSuffix(e.Name(), ".db") {
				checkPrivate(t, path, 0o600)
			}
		}
	}
	scan("open (WAL)")
	checkPrivate(t, dir, 0o700)
	if _, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile}); err == nil {
		t.Fatal("second broker opened a locked runtime directory")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = nil
	scan("closed")
	for _, db := range []string{"runtime.db", "policy.db"} {
		if info, err := os.Stat(filepath.Join(dir, db+"-wal")); err == nil && info.Size() > 0 {
			t.Errorf("%s-wal still holds %d bytes after Close", db, info.Size())
		}
	}

	s2, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile})
	if err != nil {
		t.Fatal(err)
	}
	revs, err := s2.LoadViewRevisions()
	if err != nil || len(revs) != 1 || revs[0].Doc.Title != "View "+sentinel {
		t.Fatalf("reload: %+v %v", revs, err)
	}
	var obs map[string]string
	found, err := s2.GetObservations("gh-prs-"+sentinel, &obs)
	if !found || err != nil || obs["title"] != "PR "+sentinel {
		t.Fatalf("observations: %v %v %v", found, err, obs)
	}
	g, err := s2.LoadPolicy("grant")
	if err != nil || len(g) != 1 {
		t.Fatalf("policy: %v %v", g, err)
	}
	log, err = audit.Open(s2)
	if err != nil || len(log.List(3)) != 2 || log.List(1)[0].GrantID != "g-"+sentinel {
		t.Fatalf("mixed audit reload: %v", err)
	}
	if err := s2.AppendViewRevision(rev(2, "After reopen")); err != nil {
		t.Fatalf("reopened head CAS: %v", err)
	}
	s2.Close()
	s3, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile})
	if err != nil {
		t.Fatal(err)
	}
	defer s3.Close()
	var conflict *view.ConflictError
	if err := s3.AppendViewRevision(rev(2, "Stale reopened writer")); !errors.As(err, &conflict) || conflict.Current != 2 {
		t.Fatalf("cold reopened cache accepted stale revision: %v", err)
	}
	if err := s3.AppendViewRevision(rev(3, "After second reopen")); err != nil {
		t.Fatalf("cold reopened cache rejected next revision: %v", err)
	}
	reopened, err := s3.LoadViewRevisions()
	if err != nil || len(reopened) != 3 || reopened[2].Doc.Title != "After second reopen" {
		t.Fatalf("reopened head/history mismatch: %v", err)
	}
}

func TestFailClosed(t *testing.T) {
	ctx := context.Background()
	dir := tempDir(t)
	v := vault.NewFixture()
	s, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile})
	if err != nil {
		t.Fatal(err)
	}
	s.AppendViewRevision(rev(1, "x"))
	s.Close()

	v.SetState(vault.StateLocked)
	if _, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile}); !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("locked vault: %v", err)
	}
	v.SetState(vault.StateMissing)
	if _, err := Open(ctx, Config{Mode: Memory, Vault: v, Profile: testMemoryProfile}); !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("missing vault (memory mode): %v", err)
	}
	if _, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: vault.NewFixture(), Profile: testDiskProfile}); !errors.Is(err, ErrRootKeyMissing) {
		t.Fatalf("fresh vault against existing data: %v", err)
	}
	if _, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: nil, Profile: testDiskProfile}); !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("nil vault: %v", err)
	}
}

func TestTamperAndSwapDetected(t *testing.T) {
	ctx := context.Background()
	dir := tempDir(t)
	v := vault.NewFixture()
	s, _ := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile})
	s.AppendViewRevision(rev(1, "first"))
	s.AppendViewRevision(rev(2, "second"))
	s.Close()

	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "runtime.db"))
	if err != nil {
		t.Fatal(err)
	}
	// Swap two ciphertexts: each is bound to its own sequence number.
	_, err = db.Exec(`UPDATE view_revisions SET blob = (SELECT blob FROM view_revisions WHERE seq=2) WHERE seq=1`)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	s, err = Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadViewRevisions(); err == nil {
		t.Fatal("swapped record accepted")
	}
	s.Close()
}

func TestRefusesWorktreeAndNewerSchema(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, ".git"), 0o700)
	if _, err := Open(ctx, Config{Mode: Disk, Dir: filepath.Join(root, "rt"), Vault: vault.NewFixture(), Profile: testDiskProfile}); !errors.Is(err, ErrInWorktree) {
		t.Fatalf("worktree: %v", err)
	}

	dir := tempDir(t)
	v := vault.NewFixture()
	s, _ := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile})
	s.Close()
	db, _ := sql.Open("sqlite", "file:"+filepath.Join(dir, "policy.db"))
	db.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(99, 'future')`)
	db.Close()
	if _, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile}); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("newer schema: %v", err)
	}
}

func TestMemoryMode(t *testing.T) {
	s, err := Open(context.Background(), Config{Mode: Memory, Vault: vault.NewFixture(), Profile: testMemoryProfile})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := int64(1); i <= 3; i++ {
		if err := s.AppendViewRevision(rev(i, "m")); err != nil {
			t.Fatal(err)
		}
	}
	revs, err := s.LoadViewRevisions()
	if err != nil || len(revs) != 3 {
		t.Fatalf("%d %v", len(revs), err)
	}
}
