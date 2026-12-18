package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

var (
	testDiskProfile   = profile.Identity{Installation: "test-installation", Profile: "test-profile-disk", Mode: profile.Fixture, Operator: profile.LocalOperator, Persistent: true}
	testMemoryProfile = profile.Identity{Installation: "test-installation", Profile: "test-profile-memory", Mode: profile.Fixture, Operator: profile.LocalOperator}
)

func TestStoreIsBoundToOneProfile(t *testing.T) {
	ctx := context.Background()
	seedGrant := func(s *Store) {
		t.Helper()
		log, err := audit.Open(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := log.Commit(audit.Record{Kind: "test.grant", GrantID: "g1"}, []audit.Change{
			{Kind: "grant", ID: "g1", After: json.RawMessage(`{"id":"g1"}`)},
		}); err != nil {
			t.Fatal(err)
		}
	}
	dir := tempDir(t)
	v := vault.NewFixture()
	s, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: testDiskProfile})
	if err != nil {
		t.Fatal(err)
	}
	if s.Profile() != testDiskProfile || s.InstallID() != string(testDiskProfile.Profile) {
		t.Fatalf("profile %+v install %s", s.Profile(), s.InstallID())
	}
	seedGrant(s)
	s.Close()

	other := testDiskProfile
	other.Profile = "another-profile"
	live := testDiskProfile
	live.Mode = profile.Live
	for name, id := range map[string]profile.Identity{"other profile": other, "same id as live": live} {
		if _, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: id}); !errors.Is(err, ErrProfileMismatch) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	bad := map[string]Config{
		"no identity":          {Mode: Memory, Vault: v},
		"ephemeral on disk":    {Mode: Disk, Dir: dir, Vault: v, Profile: testMemoryProfile},
		"persistent in memory": {Mode: Memory, Vault: v, Profile: testDiskProfile},
	}
	for name, cfg := range bad {
		if _, err := Open(ctx, cfg); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}

	// Two memory stores for the same identity never share a database.
	m1, err := Open(ctx, Config{Mode: Memory, Vault: v, Profile: testMemoryProfile})
	if err != nil {
		t.Fatal(err)
	}
	defer m1.Close()
	seedGrant(m1)
	m2, err := Open(ctx, Config{Mode: Memory, Vault: v, Profile: testMemoryProfile})
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	if recs, err := m2.LoadPolicy("grant"); err != nil || len(recs) != 0 {
		t.Fatalf("memory stores shared policy: %d, %v", len(recs), err)
	}
}

// legacyStore writes a pre-profile store directly in base, as earlier versions did.
func legacyStore(t *testing.T, v vault.Vault) (base string, id profile.ProfileID) {
	t.Helper()
	ctx := context.Background()
	base = tempDir(t)
	id = "0123456789abcdef01234567"
	s, err := Open(ctx, Config{Mode: Disk, Dir: base, Vault: v, Profile: profile.Identity{Installation: "legacy-installation", Profile: id, Mode: profile.Fixture, Operator: profile.LocalOperator, Persistent: true}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AppendViewRevision(rev(1, sentinel)); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(audit.Record{Kind: "refresh", ConnectionID: "http-ext"}); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Commit(audit.Record{Kind: "admin.connection-mode", ConnectionID: "http-ext", ConnectionMode: "disabled"}, []audit.Change{
		{Kind: "connection-mode", ID: "http-ext", After: json.RawMessage(`{"ID":"http-ext","Mode":"disabled"}`)},
	}); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"forge-prs", "ext-status"} {
		if err := s.PutObservations(src, map[string]string{"cached": sentinel}); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	stripMode(t, base)
	return base, id
}

// stripMode rewrites install.json in the pre-profile format, which had no mode.
func stripMode(t *testing.T, base string) {
	t.Helper()
	p := filepath.Join(base, "install.json")
	var m map[string]any
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "mode")
	b, _ = json.Marshal(m)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateLegacyIntoFixtureProfile(t *testing.T) {
	ctx := context.Background()
	v := vault.NewFixture()
	base, legacyID := legacyStore(t, v)

	if _, _, err := profile.Open(base, profile.Fixture); !errors.Is(err, profile.ErrLegacyLayout) {
		t.Fatalf("legacy layout opened before migration: %v", err)
	}
	rep, err := MigrateLegacy(ctx, base, v)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Profile.Profile != legacyID || rep.Profile.Mode != profile.Fixture || rep.ViewRevisions != 1 || rep.AuditRecords != 2 || rep.PolicyRecords != 1 || rep.ObservationsPurged != 2 {
		t.Fatalf("report %+v", rep)
	}
	if legacy, _ := profile.DetectLegacy(base); legacy {
		t.Fatal("legacy files left in base")
	}
	id, dir, err := profile.Open(base, profile.Fixture)
	if err != nil || id != rep.Profile {
		t.Fatalf("fixture profile %+v, %v", id, err)
	}
	s, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: id})
	if err != nil {
		t.Fatal(err)
	}
	revs, _ := s.LoadViewRevisions()
	var snap map[string]string
	found, _ := s.GetObservations("ext-status", &snap)
	s.Close()
	if len(revs) != 1 || revs[0].Doc.Title != sentinel || found {
		t.Fatalf("after migration: %d revisions, observation cache found=%v", len(revs), found)
	}

	// The live profile beside it is new and empty, with its own identity and directory.
	lv, lvDir, err := profile.Open(base, profile.Live)
	if err != nil || lv.Profile == id.Profile || lvDir == dir {
		t.Fatalf("live %+v %s, %v", lv, lvDir, err)
	}
	if _, err := MigrateLegacy(ctx, base, v); !errors.Is(err, ErrNoLegacyStore) {
		t.Fatalf("second migration: %v", err)
	}
}

func TestMigrateLegacyRefusesAndRollsBack(t *testing.T) {
	ctx := context.Background()

	// A missing root key is refused before anything moves.
	v := vault.NewFixture()
	base, _ := legacyStore(t, v)
	if _, err := MigrateLegacy(ctx, base, vault.NewFixture()); !errors.Is(err, ErrRootKeyMissing) {
		t.Fatalf("missing root key: %v", err)
	}
	if legacy, _ := profile.DetectLegacy(base); !legacy {
		t.Fatal("files moved without a root key")
	}

	// A wrong root key fails after the move; everything is put back.
	if err := v.Set(ctx, "root/0123456789abcdef01234567", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadDir(base)
	if _, err := MigrateLegacy(ctx, base, v); err == nil {
		t.Fatal("migrated with the wrong root key")
	}
	after, _ := os.ReadDir(base)
	if len(before) != len(after) {
		t.Fatalf("rollback left %d entries, had %d", len(after), len(before))
	}
	for _, f := range []string{profile.InstallationFile, string(profile.Fixture)} {
		if _, err := os.Lstat(filepath.Join(base, f)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rollback left %s", f)
		}
	}

	// An existing profile beside a legacy store is ambiguous.
	v2 := vault.NewFixture()
	base2, _ := legacyStore(t, v2)
	if err := privfs.MkdirPrivate(filepath.Join(base2, "live")); err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateLegacy(ctx, base2, v2); !errors.Is(err, profile.ErrAmbiguousRoot) {
		t.Fatalf("legacy beside a profile: %v", err)
	}

	// A record that decrypts but breaks the audit hash chain is refused and rolled back.
	v3 := vault.NewFixture()
	base3, legacyID := legacyStore(t, v3)
	s, err := Open(ctx, Config{Mode: Disk, Dir: base3, Vault: v3, Profile: profile.Identity{Installation: "legacy-installation", Profile: legacyID, Mode: profile.Fixture, Operator: profile.LocalOperator, Persistent: true}})
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(s)
	if err != nil {
		t.Fatal(err)
	}
	last := log.List(1)[0]
	if _, err := s.AppendAudit(audit.Record{Seq: last.Seq + 1, Kind: "inserted", PrevHash: last.Hash, Hash: "forged"}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	stripMode(t, base3)
	if _, err := MigrateLegacy(ctx, base3, v3); err == nil {
		t.Fatal("migrated a broken audit chain")
	}
	if legacy, _ := profile.DetectLegacy(base3); !legacy {
		t.Fatal("broken-chain migration did not roll back")
	}
	if _, err := os.Lstat(filepath.Join(base3, profile.InstallationFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("broken-chain migration left an installation")
	}
}
