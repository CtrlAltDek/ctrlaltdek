package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

// ErrNoLegacyStore means there is nothing to migrate.
var ErrNoLegacyStore = errors.New("store: no pre-profile store in this runtime directory")

// MigrationReport describes a completed legacy migration.
type MigrationReport struct {
	Profile profile.Identity `json:"profile"`
	Dir     string           `json:"dir"`
	Moved   []string         `json:"moved"`
	// Retained history: every record was decrypted with the existing root key before the migration was accepted.
	ViewRevisions int `json:"viewRevisions"`
	AuditRecords  int `json:"auditRecords"`
	PolicyRecords int `json:"policyRecords"`
	// ObservationsPurged counts cached source snapshots deleted. Pre-profile
	// fixture stores could cache opt-in live sources beside fixture data; the
	// cache is rebuilt from collectors, so none of it is carried forward.
	ObservationsPurged int `json:"observationsPurged"`
}

// MigrateLegacy moves a pre-profile store found directly in base into the
// fixture profile at base/fixture. Pre-profile stores only ran in fixture mode.
// The legacy installation ID becomes the fixture profile ID, so the existing
// root key entry and record bindings stay valid and nothing is re-encrypted.
//
// It holds the legacy broker lock throughout, refuses if any fixture profile
// already exists, requires the root key, decrypts every retained record and
// purges the observation cache. Any failure moves the files back and removes
// what it created. It never creates or migrates a live profile: opt-in live
// feeds must be registered again on a live profile.
func MigrateLegacy(ctx context.Context, base string, v vault.Vault) (rep MigrationReport, err error) {
	if v == nil {
		return rep, ErrVaultUnavailable
	}
	if st := v.Status(ctx); st.State != vault.StateAvailable {
		return rep, fmt.Errorf("%w (%s: %s)", ErrVaultUnavailable, st.Backend, st.State)
	}
	if base, err = filepath.Abs(base); err != nil {
		return rep, err
	}
	if err := CheckOutsideWorktree(base); err != nil {
		return rep, err
	}
	if legacy, err := profile.DetectLegacy(base); err != nil {
		return rep, err
	} else if !legacy {
		return rep, fmt.Errorf("%w (%s)", ErrNoLegacyStore, base)
	}
	if err := privfs.EnsurePrivate(base); err != nil {
		return rep, err
	}
	if err := ensureFilesPrivate(base); err != nil {
		return rep, err
	}
	for _, f := range []string{profile.InstallationFile, string(profile.Fixture), string(profile.Live)} {
		if _, err := os.Lstat(filepath.Join(base, f)); err == nil {
			return rep, fmt.Errorf("%w: %s already holds %s beside a pre-profile store; resolve it manually", profile.ErrAmbiguousRoot, base, f)
		}
	}
	unlock, err := lockDir(base)
	if err != nil {
		return rep, err
	}
	defer unlock()

	var meta installMeta
	b, err := os.ReadFile(filepath.Join(base, "install.json"))
	if err != nil {
		return rep, fmt.Errorf("store: pre-profile store has no readable install.json: %w", err)
	}
	if err := json.Unmarshal(b, &meta); err != nil || meta.InstallID == "" || meta.Mode != "" {
		return rep, errors.New("store: pre-profile install.json is corrupt or not a legacy store")
	}
	if meta.FormatVersion > 1 {
		return rep, ErrNewerSchema
	}
	if err := profile.ProfileID(meta.InstallID).Validate(); err != nil {
		return rep, err
	}
	if _, err := v.Get(ctx, "root/"+meta.InstallID); errors.Is(err, vault.ErrNotFound) {
		return rep, ErrRootKeyMissing
	} else if err != nil {
		return rep, fmt.Errorf("%w: %v", ErrVaultUnavailable, err)
	}

	dir := profile.Dir(base, profile.Fixture)
	if err := privfs.MkdirPrivate(dir); err != nil {
		return rep, err
	}
	defer func() {
		if err != nil {
			rollbackMigration(base, dir)
			rep = MigrationReport{}
		}
	}()
	for _, f := range storeFiles {
		if f == "broker.lock" {
			continue
		}
		if _, statErr := os.Lstat(filepath.Join(base, f)); errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if err = os.Rename(filepath.Join(base, f), filepath.Join(dir, f)); err != nil {
			return rep, err
		}
		rep.Moved = append(rep.Moved, f)
	}
	rep.Dir = dir
	rep.Profile, err = profile.AdoptLegacy(base, profile.ProfileID(meta.InstallID), meta.CreatedAt, func(id profile.Identity) error {
		s, err := Open(ctx, Config{Mode: Disk, Dir: dir, Vault: v, Profile: id})
		if err != nil {
			return err
		}
		err = s.verifyAndPurge(&rep)
		if cerr := s.Close(); err == nil {
			err = cerr
		}
		return err
	})
	return rep, err
}

// verifyAndPurge decrypts every retained record, verifies the audit hash chain
// and deletes cached observations.
func (s *Store) verifyAndPurge(rep *MigrationReport) error {
	revs, err := s.LoadViewRevisions()
	if err != nil {
		return err
	}
	rep.ViewRevisions = len(revs)
	entries, err := s.LoadAudit()
	if err != nil {
		return err
	}
	rep.AuditRecords = len(entries)
	if _, err := audit.Open(s); err != nil {
		return err
	}
	rows, err := s.policy.Query(`SELECT DISTINCT kind FROM records`)
	if err != nil {
		return err
	}
	var kinds []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			rows.Close()
			return err
		}
		kinds = append(kinds, k)
	}
	rows.Close()
	for _, k := range kinds {
		if k == policyAudit {
			continue // Already verified and counted in the merged audit trail.
		}
		recs, err := s.LoadPolicy(k)
		if err != nil {
			return err
		}
		rep.PolicyRecords += len(recs)
	}
	res, err := s.runtime.Exec(`DELETE FROM observations`)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	rep.ObservationsPurged = int(n)
	return err
}

// rollbackMigration restores base. The fixture directory was created by this
// migration, so every store file in it, including sidecars SQLite created
// during the failed open, belongs back in base.
func rollbackMigration(base, dir string) {
	for _, f := range storeFiles {
		if f == "broker.lock" {
			continue
		}
		if _, err := os.Lstat(filepath.Join(dir, f)); err == nil {
			os.Rename(filepath.Join(dir, f), filepath.Join(base, f))
		}
	}
	os.Remove(filepath.Join(dir, profile.ProfileFile))
	os.Remove(filepath.Join(dir, "broker.lock"))
	os.Remove(dir)
	os.Remove(filepath.Join(base, profile.InstallationFile))
}
