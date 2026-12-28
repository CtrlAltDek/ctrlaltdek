package store

import (
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadOnlySQLiteDSN(t *testing.T) {
	// The directory contains URI-reserved characters but is valid on all
	// supported platforms. In particular, Windows drive letters are paths,
	// never URI authorities.
	path := filepath.Join(t.TempDir(), "recovery # %.db")
	dsn := readOnlySQLiteDSN(path)
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme != "file" || u.Host != "" || u.Fragment != "" || u.Query().Get("mode") != "ro" {
		t.Fatalf("invalid read-only SQLite URI: %v (%q)", err, dsn)
	}
	wantPath := filepath.ToSlash(path)
	if volume := filepath.VolumeName(path); len(volume) == 2 && volume[1] == ':' {
		wantPath = "/" + wantPath
	}
	if u.Path != wantPath {
		t.Fatalf("URI path = %q, want %q", u.Path, wantPath)
	}

	// Create a disposable database, then verify the exact read-only URI
	// resolves the same file and refuses writes.
	writer, err := sql.Open("sqlite", strings.TrimSuffix(dsn, "?mode=ro")+"?mode=rwc")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec("CREATE TABLE marker (value TEXT); INSERT INTO marker VALUES ('fixture')"); err != nil {
		writer.Close()
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	reader, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var value string
	if err := reader.QueryRow("SELECT value FROM marker").Scan(&value); err != nil || value != "fixture" {
		t.Fatalf("read-only open: %q, %v", value, err)
	}
	if _, err := reader.Exec("DELETE FROM marker"); err == nil {
		t.Fatal("read-only recovery connection allowed a write")
	}
}

func TestReadOnlySQLiteDSNDoesNotCreateMissingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	db, err := sql.Open("sqlite", readOnlySQLiteDSN(path))
	if err == nil {
		err = db.Ping()
		db.Close()
	}
	if err == nil {
		t.Fatal("read-only connection opened a missing database")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only connection created a missing database: %v", err)
	}
}
