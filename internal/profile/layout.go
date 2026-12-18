package profile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
)

// On-disk layout under a runtime base directory:
//
//	<base>/installation.json         installation identity
//	<base>/fixture/profile.json      fixture profile identity and its store
//	<base>/live/profile.json         live profile identity and its store
const (
	InstallationFile = "installation.json"
	ProfileFile      = "profile.json"
	formatVersion    = 1
)

// Errors.
var (
	ErrLegacyLayout  = errors.New("profile: runtime directory holds a pre-profile store; run 'ctrlaltdek migrate-profile' to move it into the fixture profile (see docs/RUNNING.md)")
	ErrAmbiguousRoot = errors.New("profile: ambiguous runtime directory")
	ErrMismatch      = errors.New("profile: identity does not match this runtime directory")
	ErrNewerFormat   = errors.New("profile: written by a newer CtrlAltDek version")
)

// legacyFiles are the files a pre-profile store kept directly in the base directory.
var legacyFiles = []string{"install.json", "runtime.db", "policy.db"}

type installationFile struct {
	FormatVersion int            `json:"formatVersion"`
	Installation  InstallationID `json:"installationId"`
	CreatedAt     time.Time      `json:"createdAt"`
}

type profileFile struct {
	FormatVersion int            `json:"formatVersion"`
	Installation  InstallationID `json:"installationId"`
	Profile       ProfileID      `json:"profileId"`
	Mode          Mode           `json:"mode"`
	Operator      OperatorID     `json:"operatorId"`
	CreatedAt     time.Time      `json:"createdAt"`
	// AdoptedFrom is "legacy" when a pre-profile store was migrated into this profile.
	AdoptedFrom string `json:"adoptedFrom,omitempty"`
}

// Dir returns the profile directory for mode under base.
func Dir(base string, mode Mode) string { return filepath.Join(base, string(mode)) }

// Open returns the persistent identity and directory of the mode profile under
// base, creating the installation and profile on first use. Directories and
// identity files are created private (see privfs). It refuses a pre-profile
// layout, a base that is itself a profile directory or nested in another
// installation, an unidentified non-empty profile directory and any identity
// file that does not match the installation or the requested mode.
func Open(base string, mode Mode) (Identity, string, error) {
	if !mode.Valid() {
		return Identity{}, "", fmt.Errorf("%w: mode %q", ErrInvalid, mode)
	}
	base, err := filepath.Abs(base)
	if err != nil {
		return Identity{}, "", err
	}
	if exists(filepath.Join(filepath.Dir(base), InstallationFile)) {
		return Identity{}, "", fmt.Errorf("%w: %s is inside another installation; use that installation's base directory", ErrAmbiguousRoot, base)
	}
	if exists(filepath.Join(base, ProfileFile)) {
		return Identity{}, "", fmt.Errorf("%w: %s is a profile directory; use its parent as the runtime directory", ErrAmbiguousRoot, base)
	}
	if err := privfs.MkdirPrivate(base); err != nil {
		return Identity{}, "", err
	}
	if legacy, err := DetectLegacy(base); err != nil {
		return Identity{}, "", err
	} else if legacy {
		return Identity{}, "", fmt.Errorf("%w (%s)", ErrLegacyLayout, base)
	}
	inst, err := openInstallation(base, false)
	if err != nil {
		return Identity{}, "", err
	}
	dir := Dir(base, mode)
	if err := privfs.MkdirPrivate(dir); err != nil {
		return Identity{}, "", err
	}
	p, err := readProfile(dir)
	if errors.Is(err, os.ErrNotExist) {
		if nonEmpty(dir) {
			return Identity{}, "", fmt.Errorf("%w: %s has files but no %s", ErrAmbiguousRoot, dir, ProfileFile)
		}
		p = profileFile{FormatVersion: formatVersion, Installation: inst.Installation, Profile: ProfileID(token(12)), Mode: mode, Operator: LocalOperator, CreatedAt: time.Now().UTC()}
		if err = writeNew(filepath.Join(dir, ProfileFile), p); errors.Is(err, os.ErrExist) {
			p, err = readProfile(dir)
		}
	}
	if err != nil {
		return Identity{}, "", err
	}
	id := Identity{Installation: p.Installation, Profile: p.Profile, Mode: p.Mode, Operator: p.Operator, Persistent: true}
	if err := id.Validate(); err != nil {
		return Identity{}, "", fmt.Errorf("%s: %w", filepath.Join(dir, ProfileFile), err)
	}
	if id.Installation != inst.Installation || id.Mode != mode {
		return Identity{}, "", fmt.Errorf("%w: %s records installation %s mode %s, expected %s mode %s", ErrMismatch, filepath.Join(dir, ProfileFile), id.Installation, id.Mode, inst.Installation, mode)
	}
	return id, dir, nil
}

// Inspect returns an existing profile identity without creating or changing
// runtime state. It is intended for status and health reporting.
func Inspect(base string, mode Mode) (Identity, string, error) {
	if !mode.Valid() {
		return Identity{}, "", fmt.Errorf("%w: mode %q", ErrInvalid, mode)
	}
	base, err := filepath.Abs(base)
	if err != nil {
		return Identity{}, "", err
	}
	if err := privfs.EnsurePrivate(base); err != nil {
		return Identity{}, "", err
	}
	var inst installationFile
	if err := readStrict(filepath.Join(base, InstallationFile), &inst); err != nil {
		return Identity{}, "", err
	}
	if inst.FormatVersion > formatVersion {
		return Identity{}, "", fmt.Errorf("%w (%s)", ErrNewerFormat, filepath.Join(base, InstallationFile))
	}
	if err := inst.Installation.Validate(); err != nil || inst.FormatVersion < 1 {
		return Identity{}, "", fmt.Errorf("%w: %s is corrupt", ErrMismatch, filepath.Join(base, InstallationFile))
	}
	dir := Dir(base, mode)
	if err := privfs.EnsurePrivate(dir); err != nil {
		return Identity{}, "", err
	}
	p, err := readProfile(dir)
	if err != nil {
		return Identity{}, "", err
	}
	id := Identity{Installation: p.Installation, Profile: p.Profile, Mode: p.Mode, Operator: p.Operator, Persistent: true}
	if err := id.Validate(); err != nil {
		return Identity{}, "", err
	}
	if id.Installation != inst.Installation || id.Mode != mode {
		return Identity{}, "", fmt.Errorf("%w: %s does not match installation and requested mode", ErrMismatch, filepath.Join(dir, ProfileFile))
	}
	return id, dir, nil
}

// DetectLegacy reports whether base holds a pre-profile store.
func DetectLegacy(base string) (bool, error) {
	for _, f := range legacyFiles {
		if _, err := os.Lstat(filepath.Join(base, f)); err == nil {
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

// AdoptLegacy records a migrated pre-profile store, already moved into
// Dir(base, Fixture), as the fixture profile. The legacy installation ID
// becomes the profile ID so existing record bindings and the root key entry
// remain valid. Pre-profile stores only ever ran in fixture mode.
//
// verify runs with the adopted identity before profile.json is written, so the
// profile only becomes openable once verify has succeeded. An interruption
// before then leaves a directory that Open refuses as ambiguous.
func AdoptLegacy(base string, legacy ProfileID, createdAt time.Time, verify func(Identity) error) (Identity, error) {
	if err := legacy.Validate(); err != nil {
		return Identity{}, err
	}
	inst, err := openInstallation(base, true)
	if err != nil {
		return Identity{}, err
	}
	dir := Dir(base, Fixture)
	if err := privfs.EnsurePrivate(dir); err != nil {
		return Identity{}, err
	}
	if exists(filepath.Join(dir, ProfileFile)) {
		return Identity{}, fmt.Errorf("%w: %s", os.ErrExist, filepath.Join(dir, ProfileFile))
	}
	p := profileFile{FormatVersion: formatVersion, Installation: inst.Installation, Profile: legacy, Mode: Fixture, Operator: LocalOperator, CreatedAt: createdAt.UTC(), AdoptedFrom: "legacy"}
	id := Identity{Installation: p.Installation, Profile: p.Profile, Mode: Fixture, Operator: p.Operator, Persistent: true}
	if verify != nil {
		if err := verify(id); err != nil {
			return Identity{}, err
		}
	}
	if err := writeNew(filepath.Join(dir, ProfileFile), p); err != nil {
		return Identity{}, err
	}
	return id, nil
}

// openInstallation reads or creates the installation identity. A profile
// directory without one is ambiguous, except the fixture directory a legacy
// migration has just populated (adopting).
func openInstallation(base string, adopting bool) (installationFile, error) {
	p := filepath.Join(base, InstallationFile)
	var inst installationFile
	err := readStrict(p, &inst)
	if errors.Is(err, os.ErrNotExist) {
		for _, m := range []Mode{Fixture, Live} {
			if exists(Dir(base, m)) && !(adopting && m == Fixture) {
				return inst, fmt.Errorf("%w: %s exists without %s", ErrAmbiguousRoot, Dir(base, m), InstallationFile)
			}
		}
		if !adopting {
			if other, err := unrelatedEntry(base); err != nil {
				return inst, err
			} else if other != "" {
				return inst, fmt.Errorf("%w: %s holds %q but no %s; use an empty or dedicated directory", ErrAmbiguousRoot, base, other, InstallationFile)
			}
		}
		inst = installationFile{FormatVersion: formatVersion, Installation: InstallationID(token(12)), CreatedAt: time.Now().UTC()}
		if err = writeNew(p, inst); errors.Is(err, os.ErrExist) {
			err = readStrict(p, &inst)
		}
	}
	if err != nil {
		return inst, err
	}
	if inst.FormatVersion > formatVersion {
		return inst, fmt.Errorf("%w (%s)", ErrNewerFormat, p)
	}
	if err := inst.Installation.Validate(); err != nil || inst.FormatVersion < 1 {
		return inst, fmt.Errorf("%w: %s is corrupt", ErrMismatch, p)
	}
	return inst, nil
}

func readProfile(dir string) (profileFile, error) {
	var p profileFile
	path := filepath.Join(dir, ProfileFile)
	if err := readStrict(path, &p); err != nil {
		return p, err
	}
	if p.FormatVersion > formatVersion {
		return p, fmt.Errorf("%w (%s)", ErrNewerFormat, path)
	}
	if p.FormatVersion < 1 {
		return p, fmt.Errorf("%w: %s is corrupt", ErrMismatch, path)
	}
	return p, nil
}

// readStrict verifies the file is private, then decodes exactly one JSON
// object with no unknown fields.
func readStrict(path string, v any) error {
	if err := privfs.EnsurePrivate(path); err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrMismatch, path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: %s: trailing data", ErrMismatch, path)
	}
	return nil
}

func writeNew(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return privfs.WriteNew(path, append(b, '\n'))
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func nonEmpty(dir string) bool {
	entries, err := os.ReadDir(dir)
	return err != nil || len(entries) > 0
}

// unrelatedEntry returns the name of an entry in base other than an
// installation identity a concurrent first start may have just written.
func unrelatedEntry(base string) (string, error) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.Name() != InstallationFile {
			return e.Name(), nil
		}
	}
	return "", nil
}
