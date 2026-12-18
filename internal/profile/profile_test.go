package profile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/privfs"
)

func TestParseModeIsExact(t *testing.T) {
	for _, s := range []string{"fixture", "live"} {
		if m, err := ParseMode(s); err != nil || string(m) != s {
			t.Fatalf("ParseMode(%q) = %q, %v", s, m, err)
		}
	}
	for _, s := range []string{"", "Fixture", "LIVE", " live", "lab", "fixture,live"} {
		if _, err := ParseMode(s); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ParseMode(%q) accepted", s)
		}
	}
}

func TestIdentifierValidation(t *testing.T) {
	good := []error{
		InstallationID("0123456789abcdef01234567").Validate(), ProfileID("mem-0123456789abcdef").Validate(),
		OperatorID("local").Validate(), WorkspaceID("release-team").Validate(), ConnectionID("git-local").Validate(),
		TenantID("Example Org").Validate(), DestinationID("octo/repo#12").Validate(),
	}
	for i, err := range good {
		if err != nil {
			t.Fatalf("good[%d]: %v", i, err)
		}
	}
	bad := []error{
		InstallationID("short").Validate(), ProfileID("UPPERCASE-123456").Validate(), ProfileID("../../etc/x").Validate(),
		OperatorID("").Validate(), WorkspaceID("Personal").Validate(), WorkspaceID("a/b").Validate(), ConnectionID("-x").Validate(),
		TenantID("").Validate(), TenantID(" padded").Validate(), TenantID("line\nbreak").Validate(),
		DestinationID(strings.Repeat("x", 257)).Validate(), DestinationID("\xff").Validate(),
	}
	for i, err := range bad {
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("bad[%d] accepted", i)
		}
	}
	d := Destination{Connection: Connection{Profile: "profile-0001", ID: "forge"}, Tenant: "octo", ID: "octo/repo"}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	d.Connection.Profile = ""
	if d.Validate() == nil {
		t.Fatal("destination without a profile accepted")
	}
}

func TestEphemeralIdentitiesNeverRepeat(t *testing.T) {
	a, err := Ephemeral(Fixture)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Ephemeral(Fixture)
	if err := a.Validate(); err != nil || a.Persistent || a.Operator != LocalOperator {
		t.Fatalf("bad ephemeral identity %+v: %v", a, err)
	}
	if a.Profile == b.Profile || a.Installation == b.Installation || a == b {
		t.Fatal("ephemeral identities repeated")
	}
	if _, err := Ephemeral("lab"); err == nil {
		t.Fatal("unknown mode accepted")
	}
	if a.Workspace("personal") == b.Workspace("personal") || a.Connection("git-local") == b.Connection("git-local") {
		t.Fatal("qualified references from different profiles compared equal")
	}
}

func TestOpenSeparatesModesAndIsStable(t *testing.T) {
	base := privateBase(t)
	fx, fxDir, err := Open(base, Fixture)
	if err != nil {
		t.Fatal(err)
	}
	lv, lvDir, err := Open(base, Live)
	if err != nil {
		t.Fatal(err)
	}
	if fxDir != filepath.Join(base, "fixture") || lvDir != filepath.Join(base, "live") {
		t.Fatalf("dirs %s %s", fxDir, lvDir)
	}
	if fx.Installation != lv.Installation || fx.Profile == lv.Profile || fx.Mode != Fixture || lv.Mode != Live || !fx.Persistent {
		t.Fatalf("fixture %+v live %+v", fx, lv)
	}
	again, _, err := Open(base, Fixture)
	if err != nil || again != fx {
		t.Fatalf("reopen = %+v, %v; want %+v", again, err, fx)
	}
}

func TestInspectIsReadOnlyAndChecksProfileBinding(t *testing.T) {
	base := privateBase(t)
	if _, _, err := Inspect(base, Live); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inspect absent profile: %v", err)
	}
	if exists(filepath.Join(base, InstallationFile)) || exists(Dir(base, Live)) {
		t.Fatal("inspect created runtime state")
	}
	want, _, err := Open(base, Live)
	if err != nil {
		t.Fatal(err)
	}
	got, dir, err := Inspect(base, Live)
	if err != nil || got != want || dir != Dir(base, Live) {
		t.Fatalf("inspect = %+v, %s, %v; want %+v", got, dir, err, want)
	}
	if _, _, err := Inspect(base, Fixture); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inspect absent fixture profile: %v", err)
	}
}

func TestOpenRefusesMismatchedAndAmbiguousRoots(t *testing.T) {
	base := privateBase(t)
	if _, _, err := Open(base, Fixture); err != nil {
		t.Fatal(err)
	}
	fxProfile := filepath.Join(base, "fixture", ProfileFile)

	// A fixture identity copied into the live directory is refused.
	b, _ := os.ReadFile(fxProfile)
	copyInto(t, filepath.Join(base, "live"), ProfileFile, b)
	if _, _, err := Open(base, Live); !errors.Is(err, ErrMismatch) {
		t.Fatalf("copied fixture identity opened as live: %v", err)
	}

	// A profile directory used as a base, or a base nested in an installation, is refused.
	if _, _, err := Open(filepath.Join(base, "fixture"), Fixture); !errors.Is(err, ErrAmbiguousRoot) {
		t.Fatalf("profile dir as base: %v", err)
	}
	if _, _, err := Open(filepath.Join(base, "nested"), Fixture); !errors.Is(err, ErrAmbiguousRoot) {
		t.Fatalf("nested base: %v", err)
	}

	// Unknown fields and trailing data are refused rather than ignored.
	other := privateBase(t)
	if _, _, err := Open(other, Fixture); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(other, "fixture", ProfileFile)
	orig, _ := os.ReadFile(p)
	for _, tampered := range []string{
		strings.Replace(string(orig), `"mode"`, `"grants": [], "mode"`, 1),
		string(orig) + "{}",
	} {
		rewrite(t, p, tampered)
		if _, _, err := Open(other, Fixture); !errors.Is(err, ErrMismatch) {
			t.Fatalf("tampered profile accepted: %v", err)
		}
	}

	// Files in a profile directory without an identity are refused.
	amb := privateBase(t)
	if _, _, err := Open(amb, Fixture); err != nil {
		t.Fatal(err)
	}
	copyInto(t, filepath.Join(amb, "live"), "runtime.db", []byte("x"))
	if _, _, err := Open(amb, Live); !errors.Is(err, ErrAmbiguousRoot) {
		t.Fatalf("unidentified live dir: %v", err)
	}

	// Profile directories without an installation are refused.
	orphan := privateBase(t)
	copyInto(t, filepath.Join(orphan, "fixture"), "x", []byte("x"))
	if _, _, err := Open(orphan, Fixture); !errors.Is(err, ErrAmbiguousRoot) {
		t.Fatalf("orphan profile dir: %v", err)
	}

	// A new installation is never created beside unrelated content.
	shared := privateBase(t)
	copyInto(t, filepath.Join(shared, "WSL"), "ext4.vhdx", []byte("x"))
	if _, _, err := Open(shared, Fixture); !errors.Is(err, ErrAmbiguousRoot) {
		t.Fatalf("shared directory used as a base: %v", err)
	}
	if exists(filepath.Join(shared, InstallationFile)) || exists(filepath.Join(shared, "fixture")) {
		t.Fatal("refused open wrote into the shared directory")
	}
}

func TestLegacyLayoutIsDetectedAndAdopted(t *testing.T) {
	base := privateBase(t)
	copyInto(t, base, "install.json", []byte(`{"installId":"0123456789abcdef01234567"}`))
	if _, _, err := Open(base, Fixture); !errors.Is(err, ErrLegacyLayout) {
		t.Fatalf("legacy layout opened: %v", err)
	}
	if _, _, err := Open(base, Live); !errors.Is(err, ErrLegacyLayout) {
		t.Fatalf("legacy layout opened as live: %v", err)
	}
	if exists(filepath.Join(base, InstallationFile)) {
		t.Fatal("refused open wrote an installation")
	}

	// After the store files move into fixture/, the legacy ID is adopted as the profile ID.
	copyInto(t, filepath.Join(base, "fixture"), "install.json", []byte("{}"))
	os.Remove(filepath.Join(base, "install.json"))
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	// Until verification succeeds the profile is not written, so an interrupted
	// or failed adoption leaves a directory that Open refuses.
	failed := errors.New("verification failed")
	if _, err := AdoptLegacy(base, "0123456789abcdef01234567", created, func(Identity) error { return failed }); !errors.Is(err, failed) {
		t.Fatalf("failed verification: %v", err)
	}
	if exists(filepath.Join(base, "fixture", ProfileFile)) {
		t.Fatal("profile written before verification succeeded")
	}
	if _, _, err := Open(base, Fixture); !errors.Is(err, ErrAmbiguousRoot) {
		t.Fatalf("unverified adoption opened: %v", err)
	}

	var verified Identity
	id, err := AdoptLegacy(base, "0123456789abcdef01234567", created, func(id Identity) error {
		verified = id
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := Open(base, Fixture)
	if err != nil || got != id || got != verified || got.Profile != "0123456789abcdef01234567" || got.Mode != Fixture {
		t.Fatalf("adopted %+v, verified %+v, reopened %+v, %v", id, verified, got, err)
	}
	if _, err := AdoptLegacy(base, "0123456789abcdef01234567", created, nil); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second adoption: %v", err)
	}
}

func copyInto(t *testing.T, dir, name string, b []byte) {
	t.Helper()
	if err := privfs.MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// privateBase returns a new private base directory, so tests exercise profile
// rules rather than the host temp directory's inherited permissions.
func privateBase(t *testing.T) string {
	t.Helper()
	base := filepath.Join(t.TempDir(), "rt")
	if err := privfs.MkdirPrivate(base); err != nil {
		t.Fatal(err)
	}
	return base
}

func rewrite(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}
