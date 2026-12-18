package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/collect"
	"github.com/ctrlaltdek/ctrlaltdek/internal/connector/gitlocal"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

func TestDefaultIsAnOfflineFixtureProfileWithoutCredentials(t *testing.T) {
	a, err := New(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx := context.Background()
	m := a.ModeInfo(ctx)
	if a.Profile.Mode != profile.Fixture || a.Profile.Persistent || a.Cfg.Store != store.Memory || !m.Fixture || !strings.HasPrefix(m.Egress, "none") {
		t.Fatalf("default profile %+v mode %+v", a.Profile, m)
	}
	if !m.StorageVault.Simulated || !m.CredVault.Simulated || a.World == nil || a.FixtureState() == nil {
		t.Fatalf("default is not the simulated fixture: storage %+v credentials %+v", m.StorageVault, m.CredVault)
	}
}

func TestMixedOrAmbiguousInputsAreRejected(t *testing.T) {
	http := httpCfg("ext-status")
	repo := []gitlocal.Repo{{ID: "git-self", Title: "Self", Path: t.TempDir()}}
	mixed := map[string]Config{
		"fixture with http sources":         {HTTPSources: http},
		"fixture with git repos":            {Mode: profile.Fixture, GitRepos: repo},
		"fixture with process-memory vault": {StorageVault: "memory"},
		"live with synthetic sources":       {Mode: profile.Live, ExtraSources: 2},
		"live with fixture speed":           {Mode: profile.Live, Speed: 1},
		"live with fixture world tick":      {Mode: profile.Live, WorldTick: 1},
		"live with fixture seed":            {Mode: profile.Live, Seed: 2026},
		"live with simulated vault":         {Mode: profile.Live, StorageVault: "fixture"},
	}
	for name, cfg := range mixed {
		if _, err := New(context.Background(), cfg); !errors.Is(err, ErrMixedInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
	invalid := map[string]Config{
		"unknown mode":             {Mode: "lab"},
		"mode case":                {Mode: "Live"},
		"unknown store":            {Store: "cloud"},
		"unknown vault":            {StorageVault: "env"},
		"disk without dir":         {Store: store.Disk},
		"disk with sim vault":      {Store: store.Disk, Dir: t.TempDir(), StorageVault: "fixture"},
		"live disk mem vault":      {Mode: profile.Live, Store: store.Disk, Dir: t.TempDir(), StorageVault: "memory"},
		"fixture local vault":      {Store: store.Disk, Dir: t.TempDir(), StorageVault: "local"},
		"local vault memory store": {Mode: profile.Live, StorageVault: "local"},
	}
	for name, cfg := range invalid {
		if _, err := New(context.Background(), cfg); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestNewClearsLocalPassphraseOnValidationFailure(t *testing.T) {
	passphrase := []byte("synthetic-local-vault-passphrase")
	_, err := New(context.Background(), Config{
		Mode: profile.Fixture, Store: store.Disk, Dir: t.TempDir(), StorageVault: "local",
		LocalVaultPassphrase: passphrase,
	})
	if err == nil {
		t.Fatal("fixture accepted the local vault")
	}
	if !bytes.Equal(passphrase, make([]byte, len(passphrase))) {
		t.Fatal("New retained the supplied passphrase after validation failed")
	}
}

func TestLiveProfileHasNoFixtureWorldOrAuthority(t *testing.T) {
	ctx := context.Background()
	a, err := New(ctx, Config{Mode: profile.Live})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	m := a.ModeInfo(ctx)
	if a.Profile.Mode != profile.Live || m.Fixture || a.World != nil || a.FixtureVault != nil || a.FixtureState() != nil {
		t.Fatalf("live profile carries fixture state: %+v", m)
	}
	if m.StorageVault.Simulated || m.StorageVault.Backend != "process-memory" || m.CredVault.Backend != "none" || m.CredVault.State == vault.StateAvailable {
		t.Fatalf("live vaults: storage %+v credentials %+v", m.StorageVault, m.CredVault)
	}
	if len(a.Broker.Connections()) != 0 || len(a.Hooks.List()) != 0 || len(a.Broker.Org().Processors) != 0 || !strings.HasPrefix(m.Egress, "none") {
		t.Fatalf("live profile without sources has connections %v hooks %v org %+v egress %q", a.Broker.Connections(), a.Hooks.List(), a.Broker.Org(), m.Egress)
	}
	if ws := a.Views.Workspaces(); len(ws) != 1 || ws[0] != "personal" {
		t.Fatalf("live workspaces %v", ws)
	}
	if active, all, _ := a.Views.List("personal"); len(active)+len(all) != 0 {
		t.Fatal("live profile seeded fixture views")
	}
	if a.Agent.Info(ctx).Enabled {
		t.Fatal("live profile enabled an agent")
	}
	if _, err := a.Agent.Run(ctx, "personal", "", "summarise"); err == nil {
		t.Fatal("live agent ran")
	}
}

func TestLocalVaultPersistsLiveStoreWithoutEnablingCredentials(t *testing.T) {
	ctx := context.Background()
	base := filepath.Join(t.TempDir(), "runtime")
	id, dir, err := profile.Open(base, profile.Live)
	if err != nil {
		t.Fatal(err)
	}
	local, err := vault.NewLocal(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	passphrase := []byte("synthetic-local-vault-passphrase")
	if err := local.Initialize(ctx, passphrase); err != nil {
		t.Fatal(err)
	}
	clear(passphrase)

	a, err := New(ctx, Config{
		Mode: profile.Live, Store: store.Disk, Dir: base, StorageVault: "local",
		LocalVaultPassphrase: []byte("synthetic-local-vault-passphrase"),
	})
	if err != nil {
		t.Fatal(err)
	}
	mode := a.ModeInfo(ctx)
	if mode.StorageVault.Backend != "local-encrypted" || mode.StorageVault.State != vault.StateAvailable ||
		mode.CredVault.Backend != "none" || mode.LiveOperationsPermitted {
		t.Fatalf("local profile status: storage %+v credentials %+v liveOps=%v", mode.StorageVault, mode.CredVault, mode.LiveOperationsPermitted)
	}
	statusJSON, err := json.Marshal(mode)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(statusJSON), "synthetic-local-vault-passphrase") {
		t.Fatal("vault passphrase leaked into the mode status")
	}
	if a.Agent.Info(ctx).Enabled || len(a.Broker.Connections()) != 0 {
		t.Fatal("local storage vault enabled an agent or connector")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := New(ctx, Config{
		Mode: profile.Live, Store: store.Disk, Dir: base, StorageVault: "local",
		LocalVaultPassphrase: []byte("synthetic-local-vault-passphrase"),
	})
	if err != nil {
		t.Fatalf("reopen after process lock: %v", err)
	}
	defer reopened.Close()
	if reopened.Profile != id {
		t.Fatalf("profile changed across restart: got %+v want %+v", reopened.Profile, id)
	}
}

func BenchmarkLocalVaultAppStartup(b *testing.B) {
	ctx := context.Background()
	base := filepath.Join(b.TempDir(), "runtime")
	id, dir, err := profile.Open(base, profile.Live)
	if err != nil {
		b.Fatal(err)
	}
	local, err := vault.NewLocal(dir, id)
	if err != nil {
		b.Fatal(err)
	}
	if err := local.Initialize(ctx, []byte("synthetic-local-vault-passphrase")); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a, err := New(ctx, Config{
			Mode: profile.Live, Store: store.Disk, Dir: base, StorageVault: "local",
			LocalVaultPassphrase: []byte("synthetic-local-vault-passphrase"),
		})
		if err != nil {
			b.Fatal(err)
		}
		if err := a.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

// A disk runtime directory inside a Git worktree is refused before any profile
// identity is written there.
func TestDiskProfileInsideAWorktreeWritesNothing(t *testing.T) {
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(repo, "rt")
	for _, m := range []profile.Mode{profile.Fixture, profile.Live} {
		if _, err := New(context.Background(), Config{Mode: m, Store: store.Disk, Dir: base, storageVault: vault.NewFixture()}); !errors.Is(err, store.ErrInWorktree) {
			t.Fatalf("%s profile in a worktree: %v", m, err)
		}
	}
	if _, err := os.Lstat(base); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused start wrote into the worktree: %v", err)
	}
}

// Fixture and live profiles on one runtime base, restarted in turn, never see
// each other's views, observation cache, history, grants, keys or event stream.
func TestProfilesShareNothingAcrossRestarts(t *testing.T) {
	ctx := context.Background()
	base := filepath.Join(t.TempDir(), "rt")
	keys := vault.NewFixture()
	open := func(m profile.Mode) *App {
		t.Helper()
		a, err := New(ctx, Config{Mode: m, Store: store.Disk, Dir: base, storageVault: keys})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	fx := open(profile.Fixture)
	fxID, fxDir := fx.Profile, fx.Store.Dir
	if _, err := fx.Views.Create("personal", "operator", &view.Input{ID: "fixture-only", Title: "Fixture only", Lifetime: "persistent",
		Columns: []view.Column{{ID: "c", Title: "c", Renderer: "list", SourceIDs: []string{"forge-prs"}, Width: "normal"}}}); err != nil {
		t.Fatal(err)
	}
	fx.Sched.RefreshNow(ctx, "forge-prs")
	seedGrant := func(a *App, rec audit.Record, raw json.RawMessage) {
		t.Helper()
		notify, err := a.Audit.Commit(rec, []audit.Change{{Kind: "grant", ID: rec.GrantID, After: raw}})
		if err != nil {
			t.Fatal(err)
		}
		if notify != nil {
			notify()
		}
	}
	seedGrant(fx, audit.Record{Kind: "test.fixture", Actor: "operator", Simulated: true, GrantID: "g-fixture"},
		json.RawMessage(`{"id":"g-fixture","connectionId":"discord-fixture"}`))
	fxStream, fxCursor := fx.Hub.Stream(), fx.Hub.Cursor()
	fx.Close()

	lv := open(profile.Live)
	if lv.Profile.Installation != fxID.Installation || lv.Profile.Profile == fxID.Profile || lv.Store.Dir == fxDir {
		t.Fatalf("live %+v in %s, fixture %+v in %s", lv.Profile, lv.Store.Dir, fxID, fxDir)
	}
	assertEmpty(t, "live after fixture", lv, "fixture-only", "g-fixture", "test.fixture")
	if _, backlog, resync := lv.Hub.Resume(fxStream, fxCursor); !resync || len(backlog) != 0 || lv.Hub.Stream() == fxStream {
		t.Fatal("live event stream resumed a fixture cursor")
	}
	seedGrant(lv, audit.Record{Kind: "test.live", Actor: "operator", GrantID: "g-live"}, json.RawMessage(`{"id":"g-live"}`))
	lvID, lvStream := lv.Profile, lv.Hub.Stream()
	lv.Close()

	fxKey, err1 := keys.Get(ctx, "root/"+string(fxID.Profile))
	lvKey, err2 := keys.Get(ctx, "root/"+string(lvID.Profile))
	if err1 != nil || err2 != nil || bytes.Equal(fxKey, lvKey) {
		t.Fatalf("root keys not separate: %v %v", err1, err2)
	}

	fx2 := open(profile.Fixture)
	if fx2.Profile != fxID {
		t.Fatalf("fixture identity changed: %+v", fx2.Profile)
	}
	if _, err := fx2.Views.Get("personal", "fixture-only"); err != nil {
		t.Fatalf("fixture view lost: %v", err)
	}
	var snap collect.Snapshot
	if found, _ := fx2.Store.GetObservations("forge-prs", &snap); !found || !hasGrant(fx2, "g-fixture") || hasGrant(fx2, "g-live") || !hasAudit(fx2, "test.fixture") || hasAudit(fx2, "test.live") {
		t.Fatal("fixture restart lost its own state or gained live state")
	}
	if s := fx2.Hub.Stream(); s == fxStream || s == lvStream {
		t.Fatal("restarted hub reused a stream id")
	}
	fx2.Close()

	lv2 := open(profile.Live)
	defer lv2.Close()
	if lv2.Profile != lvID || !hasGrant(lv2, "g-live") || !hasAudit(lv2, "test.live") {
		t.Fatal("live restart lost its own state")
	}
	assertEmpty(t, "live restart", lv2, "fixture-only", "g-fixture", "test.fixture")
}

func assertEmpty(t *testing.T, when string, a *App, viewID, grantID, auditKind string) {
	t.Helper()
	var snap collect.Snapshot
	if _, err := a.Views.Get("personal", viewID); !errors.Is(err, view.ErrNotFound) {
		t.Fatalf("%s: view %s: %v", when, viewID, err)
	}
	if found, _ := a.Store.GetObservations("forge-prs", &snap); found {
		t.Fatalf("%s: fixture observation cache visible", when)
	}
	if _, _, items := a.Sched.Snapshot(); len(items) != 0 {
		t.Fatalf("%s: items visible: %v", when, items)
	}
	if hasGrant(a, grantID) || hasAudit(a, auditKind) {
		t.Fatalf("%s: grant %s or audit %s visible", when, grantID, auditKind)
	}
}

func hasGrant(a *App, id string) bool {
	for _, g := range a.Broker.Grants() {
		if g.ID == id {
			return true
		}
	}
	return false
}

func hasAudit(a *App, kind string) bool {
	for _, r := range a.Audit.List(1000) {
		if r.Kind == kind {
			return true
		}
	}
	return false
}
