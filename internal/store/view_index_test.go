package store

import (
	"errors"
	"strconv"
	"sync"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

func TestViewHeadCacheBuildsFromLegacyEncryptedHistory(t *testing.T) {
	s, err := Open(t.Context(), Config{Mode: Memory, Vault: vault.NewFixture(), Profile: testMemoryProfile})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := int64(1); i <= 3; i++ {
		r := rev(i, "Legacy document")
		if i == 3 {
			r.Workspace, r.Revision, r.Doc.Revision = "other", 1, 1
		}
		blob, err := s.seal(partViews, r, "view_revisions", strconv.FormatInt(i, 10), "1")
		if err != nil {
			t.Fatal(err)
		}
		// Released schema/AAD: no auxiliary columns, index or re-encryption.
		if _, err := s.runtime.Exec(`INSERT INTO view_revisions(seq,blob) VALUES(?,?)`, i, blob); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AppendViewRevision(rev(3, "After upgrade")); err != nil {
		t.Fatal(err)
	}
	other := rev(2, "Other workspace")
	other.Workspace = "other"
	if err := s.AppendViewRevision(other); err != nil {
		t.Fatal(err)
	}
	revisions, err := s.LoadViewRevisions()
	if err != nil || len(revisions) != 5 || revisions[0].Doc.Title != "Legacy document" ||
		revisions[3].Revision != 3 || revisions[4].Workspace != "other" {
		t.Fatalf("legacy history/CAS compatibility: %v, %+v", err, revisions)
	}
	if err := s.AppendViewRevision(rev(3, "Stale legacy writer")); err == nil {
		t.Fatal("legacy cache revived a stale revision")
	}
}

func TestViewWritesUseAuthenticatedHeadNotHistoricalDecryption(t *testing.T) {
	s, err := Open(t.Context(), Config{Mode: Memory, Vault: vault.NewFixture(), Profile: testMemoryProfile})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.AppendViewRevision(rev(1, "Historical")); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendViewRevision(rev(2, "Authenticated current")); err != nil {
		t.Fatal(err)
	}
	// A historical record need not be decrypted again to append from the
	// already-authenticated current head. Full reads still verify all history.
	if _, err := s.runtime.Exec(`UPDATE view_revisions SET blob=X'00' WHERE seq=1`); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendViewRevision(rev(3, "Next")); err != nil {
		t.Fatalf("write rescanned historical ciphertext: %v", err)
	}
	if _, err := s.LoadViewRevisions(); err == nil {
		t.Fatal("full history read accepted corruption")
	}
	if _, err := s.runtime.Exec(`UPDATE view_revisions SET blob=X'00' WHERE seq=3`); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendViewRevision(rev(4, "Cannot replace tampered head")); !errors.Is(err, audit.ErrUncertain) {
		t.Fatalf("head tampering bypassed authenticated CAS: %v", err)
	}
	var rows int
	if err := s.runtime.QueryRow(`SELECT COUNT(*) FROM view_revisions`).Scan(&rows); err != nil || rows != 3 {
		t.Fatal("tampered-head failure appended a revision")
	}
}

func TestConcurrentViewServicesShareAuthenticatedCAS(t *testing.T) {
	for _, mode := range []profile.Mode{profile.Fixture, profile.Live} {
		t.Run(string(mode), func(t *testing.T) {
			id := testMemoryProfile
			id.Mode = mode
			s, err := Open(t.Context(), Config{Mode: Memory, Vault: vault.NewFixture(), Profile: id})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.AppendViewRevision(rev(1, "Original")); err != nil {
				t.Fatal(err)
			}
			var services []*view.Service
			for range 8 {
				service, err := view.NewService(s, viewCASSources{}, []string{"personal"})
				if err != nil {
					t.Fatal(err)
				}
				services = append(services, service)
			}
			results := make(chan error, len(services))
			var wg sync.WaitGroup
			for i, service := range services {
				wg.Go(func() {
					title := "Winner " + strconv.Itoa(i)
					_, err := service.Patch("operator", &view.PatchRequest{WorkspaceID: "personal", ViewID: "release-watch",
						BaseRevision: 1, Ops: []view.Op{{Op: "setTitle", Title: &title}}})
					results <- err
				})
			}
			wg.Wait()
			close(results)
			winners := 0
			for err := range results {
				if err == nil {
					winners++
				} else {
					var conflict *view.ConflictError
					if !errors.As(err, &conflict) || conflict.Current != 2 {
						t.Fatalf("unexpected contender result: %v", err)
					}
				}
			}
			revisions, err := s.LoadViewRevisions()
			if err != nil || winners != 1 || len(revisions) != 2 || revisions[1].Revision != 2 {
				t.Fatalf("shared CAS lost single-winner history: %v", err)
			}
		})
	}
}
