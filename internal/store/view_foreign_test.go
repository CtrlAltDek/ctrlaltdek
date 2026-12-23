package store

import (
	"errors"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/crypt"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

func TestForeignRuntimeConnectionCannotRefreshViewAuthority(t *testing.T) {
	s, err := Open(t.Context(), Config{Mode: Memory, Vault: vault.NewFixture(), Profile: testMemoryProfile})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	dsn := "file:foreign-view-" + crypt.RandomToken(8) + "?mode=memory&cache=shared"
	db, err := openDB(dsn, runtimeMigrations)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.runtime.Close()
	s.runtime = db
	foreign, err := openDB(dsn, runtimeMigrations)
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	if err := s.AppendViewRevision(rev(1, "Authenticated")); err != nil {
		t.Fatal(err)
	}
	if _, err := foreign.Exec(`UPDATE view_revisions SET blob=X'00' WHERE seq=1`); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendViewRevision(rev(2, "Cannot refresh foreign state")); !errors.Is(err, audit.ErrUncertain) {
		t.Fatalf("foreign write refreshed cached authority: %v", err)
	}
	var rows int
	if err := foreign.QueryRow(`SELECT COUNT(*) FROM view_revisions`).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("foreign-write rejection appended a revision")
	}
}
