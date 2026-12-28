// Package app wires CtrlAltDek components together.
package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/agent"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/collect"
	"github.com/ctrlaltdek/ctrlaltdek/internal/connector/gitlocal"
	"github.com/ctrlaltdek/ctrlaltdek/internal/connector/httpsrc"
	"github.com/ctrlaltdek/ctrlaltdek/internal/events"
	"github.com/ctrlaltdek/ctrlaltdek/internal/fixture"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/netguard"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/version"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

// Config selects the runtime profile. The zero value is the default: a
// fixture profile in process memory, offline and without credentials.
type Config struct {
	// Mode selects the profile: fixture (default) or live. The two never share
	// storage, keys, caches, history, grants or event streams.
	Mode  profile.Mode
	Store store.Mode
	// Dir is the runtime base directory for disk storage. Each mode's profile
	// lives in its own subdirectory (see internal/profile).
	Dir string
	// StorageVault selects storage key custody: "fixture" (simulated, fixture
	// memory stores only), "memory" (process memory, live memory stores only)
	// "os" (OS credential store) or "local" (operator-unlocked encrypted file,
	// live disk only). Empty picks the default.
	StorageVault string
	// LocalVaultPassphrase is accepted only from trusted operator input and is
	// cleared by New immediately after unlocking. Never load it from config,
	// argv, environment, browser or agent data.
	LocalVaultPassphrase []byte

	// Fixture-only inputs.
	ExtraSources int
	Speed        time.Duration
	WorldTick    time.Duration
	Seed         int64

	// Live-only inputs. HTTPSources registers operator-configured read-only
	// HTTP sources (validated by httpsrc.Load); nil means no outbound requests.
	// GitRepos registers operator-selected local repositories (read-only `git
	// log`, no network).
	HTTPSources *httpsrc.Config
	GitRepos    []gitlocal.Repo

	// ApexTrial is supplied only by trusted in-process operator setup. It
	// binds a bounded live trial to this persistent profile, not to a request
	// or view. It does not configure or enable a runtime.
	ApexTrial *ApexTrialConfig

	// ApexTrialSetup resolves trusted trial settings after the profile, store
	// and audit are open, so credential readiness can be checked at startup.
	// It is mutually exclusive with ApexTrial.
	ApexTrialSetup func(context.Context, profile.Identity, *store.Store, *audit.Log) (*ApexTrialConfig, error)

	// storageVault replaces key custody in package tests. It is unexported so
	// no configuration file or flag can reach it.
	storageVault vault.Vault
}

// ApexTrialConfig supplies separate trusted policy and transfer consent.
type ApexTrialConfig struct {
	Policy   broker.OrgPolicy
	Transfer broker.LiveTransferConfig
}

// App holds all components.
type App struct {
	Cfg Config
	// Profile is the immutable identity of the running profile.
	Profile      profile.Identity
	Store        *store.Store
	StorageVault vault.Vault
	CredVault    vault.Vault
	// FixtureVault and World exist only in the fixture profile.
	FixtureVault   *vault.Fixture
	Hub            *events.Hub
	Views          *view.Service
	Sched          *collect.Scheduler
	Broker         *broker.Broker
	Hooks          *hooks.Registry
	Audit          *audit.Log
	Agent          *agent.Runner
	World          *fixture.World
	Started        time.Time
	sourceMu       sync.Mutex
	browserSources map[string]httpsrc.Endpoint
	removedSources map[string]bool
}

// Workspaces per profile. Workspaces organise views; they are not a security
// boundary within a profile.
var (
	FixtureWorkspaces = []string{"personal", "release-team"}
	LiveWorkspaces    = []string{"personal"}
)

const (
	ApexSyntheticSourceID = "apex-synthetic-trial"
	ApexSyntheticViewID   = "apex-synthetic-trial"
	apexSyntheticActor    = "system:apex-trial"
)

// ErrMixedInput reports configuration that mixes fixture and live inputs.
var ErrMixedInput = errors.New("mixed fixture and live inputs")

// resolve applies defaults and rejects ambiguous or mixed configuration.
func (cfg *Config) resolve() error {
	if cfg.Mode == "" {
		cfg.Mode = profile.Fixture
	}
	if _, err := profile.ParseMode(string(cfg.Mode)); err != nil {
		return err
	}
	switch cfg.Store {
	case "":
		cfg.Store = store.Memory
	case store.Memory, store.Disk:
	default:
		return fmt.Errorf("unknown storage %q", cfg.Store)
	}
	var foreign []string
	if cfg.Mode == profile.Fixture {
		if cfg.HTTPSources != nil {
			foreign = append(foreign, "HTTP sources")
		}
		if len(cfg.GitRepos) > 0 {
			foreign = append(foreign, "Git repositories")
		}
		if len(foreign) > 0 {
			return fmt.Errorf("%w: %s read live data and cannot run in the fixture profile; register them on the live profile (--mode live, see docs/RUNNING.md)", ErrMixedInput, strings.Join(foreign, " and "))
		}
		if cfg.StorageVault == "memory" {
			return fmt.Errorf("%w: the process-memory vault is for live memory storage; fixture memory storage uses the simulated vault", ErrMixedInput)
		}
		if cfg.Speed <= 0 {
			cfg.Speed = time.Second
		}
		if cfg.WorldTick <= 0 {
			cfg.WorldTick = 4 * cfg.Speed
		}
	} else {
		if cfg.ExtraSources != 0 {
			foreign = append(foreign, "synthetic fixture sources")
		}
		if cfg.Speed != 0 || cfg.WorldTick != 0 || cfg.Seed != 0 {
			foreign = append(foreign, "fixture world settings")
		}
		if cfg.StorageVault == "fixture" {
			foreign = append(foreign, "the simulated fixture vault")
		}
		if len(foreign) > 0 {
			return fmt.Errorf("%w: %s belong to the fixture profile and cannot run in the live profile", ErrMixedInput, strings.Join(foreign, ", "))
		}
	}
	switch cfg.StorageVault {
	case "":
		switch {
		case cfg.Store == store.Disk:
			cfg.StorageVault = "os"
		case cfg.Mode == profile.Fixture:
			cfg.StorageVault = "fixture"
		default:
			cfg.StorageVault = "memory"
		}
	case "os", "local":
		if cfg.StorageVault == "local" {
			if cfg.Mode != profile.Live {
				return fmt.Errorf("%w: the local credential vault is live-profile only", ErrMixedInput)
			}
			if cfg.Store != store.Disk {
				return errors.New("the local credential vault requires encrypted disk storage")
			}
		}
	case "fixture", "memory":
		if cfg.Store == store.Disk {
			return errors.New("disk storage requires the OS credential store (--vault os); a simulated or process-memory vault cannot protect persistent data")
		}
	default:
		return fmt.Errorf("unknown vault %q", cfg.StorageVault)
	}
	if cfg.Store == store.Disk && cfg.Dir == "" {
		return errors.New("disk storage needs a runtime directory")
	}
	if cfg.ApexTrial != nil && cfg.ApexTrialSetup != nil {
		return errors.New("the Apex trial configuration and setup are mutually exclusive")
	}
	if (cfg.ApexTrial != nil || cfg.ApexTrialSetup != nil) && (cfg.Mode != profile.Live || cfg.Store != store.Disk ||
		cfg.StorageVault != "os" || cfg.ApexTrial != nil && !cfg.ApexTrial.Transfer.LiveTrial && !cfg.ApexTrial.Transfer.UserRequested) {
		return errors.New("the Apex trial requires a persistent live profile with OS key custody")
	}
	return nil
}

// New builds the application for one profile.
func New(ctx context.Context, cfg Config) (*App, error) {
	defer clear(cfg.LocalVaultPassphrase)
	if err := cfg.resolve(); err != nil {
		return nil, err
	}
	a := &App{Cfg: cfg, Started: time.Now().UTC(), Hub: events.NewHub(2048, 512)}
	var dir string
	var err error
	if cfg.Store == store.Disk {
		// Refuse a runtime directory inside a Git worktree before any identity file is written.
		var base string
		if base, err = filepath.Abs(cfg.Dir); err == nil {
			if err = store.CheckOutsideWorktree(base); err == nil {
				a.Profile, dir, err = profile.Open(base, cfg.Mode)
			}
		}
	} else {
		a.Profile, err = profile.Ephemeral(cfg.Mode)
	}
	if err != nil {
		return nil, err
	}
	switch {
	case cfg.storageVault != nil:
		a.StorageVault = cfg.storageVault
	case cfg.StorageVault == "os":
		a.StorageVault = vault.NewOS()
	case cfg.StorageVault == "local":
		local, err := vault.NewLocal(dir, a.Profile)
		if err != nil {
			return nil, err
		}
		if len(cfg.LocalVaultPassphrase) == 0 {
			return nil, errors.New("local vault is locked; supply a passphrase through the trusted terminal")
		}
		if err := local.Unlock(ctx, cfg.LocalVaultPassphrase); err != nil {
			return nil, err
		}
		a.StorageVault = local
	case cfg.StorageVault == "fixture":
		a.StorageVault = vault.NewFixture()
	default:
		a.StorageVault = vault.NewEphemeral()
	}
	if a.Store, err = store.Open(ctx, store.Config{Mode: cfg.Store, Dir: dir, Vault: a.StorageVault, Profile: a.Profile}); err != nil {
		if l, ok := a.StorageVault.(interface{ Lock() error }); ok {
			_ = l.Lock()
		}
		return nil, err
	}
	if err := a.wire(ctx); err != nil {
		_ = a.Close()
		return nil, err
	}
	return a, nil
}

func (a *App) wire(ctx context.Context) error {
	var err error
	if a.Audit, err = audit.Open(a.Store); err != nil {
		return err
	}
	if a.Cfg.ApexTrialSetup != nil {
		trial, err := a.Cfg.ApexTrialSetup(ctx, a.Profile, a.Store, a.Audit)
		if err != nil {
			return fmt.Errorf("set up Apex trial: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("set up Apex trial: %w", err)
		}
		if trial == nil || !trial.Transfer.LiveTrial && !trial.Transfer.UserRequested {
			return errors.New("the Apex trial setup returned invalid trial configuration")
		}
		a.Cfg.ApexTrial, a.Cfg.ApexTrialSetup = trial, nil
	}
	if a.Profile.Mode == profile.Live {
		if err := a.loadHTTPSources(); err != nil {
			return err
		}
	}
	var b *broker.Broker
	readable := func(d source.Descriptor) (bool, string) { return b.ReadAllowed(d) }
	a.Sched = collect.NewScheduler(a.Hub, readable, func(id string, snap collect.Snapshot) error { return a.Store.PutObservations(id, snap) })

	fixtureMode := a.Profile.Mode == profile.Fixture
	bc := broker.Config{Audit: a.Audit, Persist: a.Store, Hub: a.Hub, Items: a.Sched, Simulated: fixtureMode}
	workspaces := LiveWorkspaces
	if fixtureMode {
		// Connector credentials in fixture mode always live in a separate simulated vault.
		a.FixtureVault = vault.NewFixture()
		a.CredVault = a.FixtureVault
		if err := fixture.SeedCredentials(ctx, a.FixtureVault.Set); err != nil {
			return err
		}
		a.World = fixture.NewWorld(a.Cfg.Seed)
		a.Hooks = fixture.Hooks(a.World)
		for _, r := range fixture.Sources(a.World, a.Cfg.ExtraSources, a.Cfg.Speed) {
			a.register(r.Desc, r.Collect)
		}
		bc.Connections, bc.Org = fixture.Connections(), fixture.Org()
		bc.Identity = broker.FixtureIdentity{Installation: string(a.Profile.Profile), Principal: "operator", ControlClient: "fixture-browser", Workspaces: FixtureWorkspaces,
			Processor: broker.FixtureProcessor{ID: "fake-v1", Provider: "fixture", Host: "in-process", Client: "fake-runner",
				Principal: "fixture-agent", Account: "fixture-account", Workspace: "fixture-workspace", Evidence: "simulated",
				TrustProfile: "local-fixture", HandlingPolicy: "no-egress-v1"}}
		bc.Handlers = []broker.Handler{fixture.ApproveHandler{W: a.World}, fixture.PublishHandler{W: a.World}}
		workspaces = FixtureWorkspaces
	} else {
		a.CredVault = vault.None{Detail: "The live profile holds no connector credentials; its sources are credential-free and read-only."}
		a.Hooks = hooks.NewRegistry()
		if bc.Connections, err = a.registerLive(); err != nil {
			return err
		}
		trialSource, err := a.needsApexSyntheticSource()
		if err != nil {
			return err
		}
		if trialSource {
			if _, exists := a.Sched.Descriptor(ApexSyntheticSourceID); exists {
				return errors.New("the Apex synthetic trial source ID is already registered")
			}
			a.Sched.Register(source.Descriptor{ID: ApexSyntheticSourceID, Title: "Synthetic trial (local, empty)",
				Kind: source.KindStatus, Provider: "synthetic-trial", ConnectionID: ApexSyntheticSourceID,
				Classification: source.Public, Interval: time.Hour},
				func(context.Context) ([]source.Item, error) { return nil, nil })
			bc.Connections = append(bc.Connections, broker.Connection{
				ID: ApexSyntheticSourceID, Provider: "synthetic-trial", Title: "Synthetic trial (local, empty)",
				Mode: broker.ModeReadOnly, ReadOps: []string{"synthetic.read"},
			})
		}
		bc.Org = broker.OrgPolicy{Version: 1, DenyOperations: []string{}, RequireHooks: map[string][]string{}, Processors: map[string]source.Classification{}}
	}
	bc.Hooks, bc.Vault = a.Hooks, a.CredVault
	if a.Cfg.ApexTrial != nil {
		if a.Views, err = view.NewService(a.Store, a.Sched, workspaces); err != nil {
			return err
		}
		bc.LiveViews = a.Views
		bc.LiveTransfer = &a.Cfg.ApexTrial.Transfer
		bc.Org = a.Cfg.ApexTrial.Policy
		if bc.LiveTransfer.UserRequested {
			b, err = broker.NewLiveInference(bc, a.Profile)
		} else {
			b, err = broker.NewLiveTrial(bc, a.Profile)
		}
	} else {
		b, err = broker.New(bc)
	}
	if err != nil {
		return err
	}
	a.Broker = b
	if a.Views == nil {
		if a.Views, err = view.NewService(a.Store, a.Sched, workspaces); err != nil {
			return err
		}
	}
	a.Views.OnChange(func(ws string, r view.Revision) {
		a.Hub.Publish("view", map[string]any{"workspaceId": ws, "viewId": r.ViewID, "revision": r.Revision, "actor": r.Actor, "summary": r.Summary, "deleted": r.Deleted, "doc": r.Doc})
	})
	a.Audit.OnAppend(func(r audit.Record) { a.Hub.Publish("audit", r) })
	if fixtureMode {
		a.World.SetOnEffect(func() { a.Hub.Publish("fixture", a.FixtureState()) })
		if err := a.seedViews(); err != nil {
			return err
		}
		a.Agent = agent.NewRunner(agent.Fake{}, a.Views, a.Broker.AgentProposals(), a.Sched, a.Audit)
	} else {
		if err := a.seedLiveViews(); err != nil {
			return err
		}
		if a.Cfg.ApexTrial != nil && !a.Cfg.ApexTrial.Transfer.UserRequested {
			if err := a.seedApexSyntheticView(); err != nil {
				return err
			}
		}
		a.Agent = agent.NewDisabledRunner()
	}
	return nil
}

func (a *App) needsApexSyntheticSource() (bool, error) {
	if a.Cfg.ApexTrial != nil && !a.Cfg.ApexTrial.Transfer.UserRequested {
		return true, nil
	}
	revisions, err := a.Store.LoadViewRevisions()
	if err != nil {
		return false, err
	}
	for _, revision := range revisions {
		if revision.Workspace == "personal" && revision.ViewID == ApexSyntheticViewID &&
			revision.Revision == 1 && revision.Actor == apexSyntheticActor {
			return true, nil
		}
	}
	return false, nil
}

func (a *App) seedApexSyntheticView() error {
	history, err := a.Views.History("personal", ApexSyntheticViewID)
	if errors.Is(err, view.ErrNotFound) {
		_, err = a.Views.Create("personal", apexSyntheticActor, &view.Input{
			ID: ApexSyntheticViewID, Title: "Synthetic Copilot trial", Lifetime: "persistent",
			Columns: []view.Column{{ID: "synthetic", Title: "Synthetic trial (local, empty)",
				Renderer: "status", SourceIDs: []string{ApexSyntheticSourceID}, Width: "normal"}},
		})
		return err
	}
	if err != nil {
		return err
	}
	if len(history) == 0 || history[len(history)-1].Revision != 1 || history[len(history)-1].Actor != apexSyntheticActor {
		return errors.New("the Apex synthetic trial view ID is already in use")
	}
	return nil
}

// register adds a source and restores its cached snapshot from this profile's store.
func (a *App) register(d source.Descriptor, fn collect.CollectFunc) {
	a.Sched.Register(d, fn)
	var snap collect.Snapshot
	if found, err := a.Store.GetObservations(d.ID, &snap); err == nil && found {
		a.Sched.Seed(d.ID, snap)
	}
}

// registerLive registers the operator's read-only live sources and their connections.
func (a *App) registerLive() ([]broker.Connection, error) {
	conns := []broker.Connection{}
	if c := a.Cfg.HTTPSources; c != nil {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		for _, e := range c.Sources {
			if _, dup := a.Sched.Descriptor(e.ID); dup {
				return nil, fmt.Errorf("http source %q is registered twice", e.ID)
			}
			max := int64(e.MaxBytes)
			if max == 0 {
				max = httpsrc.DefaultMaxBody
			}
			client, err := netguard.New(netguard.Policy{AllowedHosts: []string{e.Host()}, MaxBytes: max})
			if err != nil {
				return nil, err
			}
			d := e.Descriptor()
			a.register(d, httpsrc.Collector(e, client))
			conns = append(conns, broker.Connection{ID: d.ConnectionID, Provider: "http", Title: e.Title + " (HTTP read)", Mode: broker.ModeReadOnly,
				ReadOps: []string{"http.get"}, Egress: []string{e.Host()}, Simulated: false})
		}
	}
	if len(a.Cfg.GitRepos) > 0 {
		for _, r := range a.Cfg.GitRepos {
			if _, dup := a.Sched.Descriptor(r.ID); dup {
				return nil, fmt.Errorf("git repo source %q is registered twice or collides with another source", r.ID)
			}
			a.register(r.Descriptor(time.Minute), gitlocal.Collector(r))
		}
		conns = append(conns, broker.Connection{ID: gitlocal.ConnectionID, Provider: "git", Title: "Local Git (read)", Mode: broker.ModeReadOnly,
			ReadOps: []string{"git.log.read"}, Egress: []string{}, Simulated: false})
	}
	return conns, nil
}

func (a *App) seedViews() error {
	active, all, err := a.Views.List("personal")
	if err != nil {
		return err
	}
	if len(active) > 0 || len(all) > 0 {
		return nil
	}
	_, err = a.Views.Create("personal", "system:fixture", &view.Input{ID: "release-watch", Title: "Release watch", Lifetime: "persistent", Columns: []view.Column{
		{ID: "projects", Title: "Projects", Renderer: "feed", SourceIDs: []string{"forge-prs"}, Query: view.Query{Status: []string{"open"}}, Width: "normal"},
		{ID: "checks", Title: "CI checks", Renderer: "list", SourceIDs: []string{"forge-checks"}, Query: view.Query{Status: []string{"failing", "pending", "passing"}}, Width: "normal"},
		{ID: "advisories", Title: "Security news", Renderer: "feed", SourceIDs: []string{"advisories"}, Query: view.Query{Sort: "newest", Limit: 30}, Width: "normal"},
		{ID: "social", Title: "Social", Renderer: "feed", SourceIDs: []string{"social-mastodon"}, Query: view.Query{Limit: 40}, Width: "normal"},
		{ID: "commits", Title: "Commits", Renderer: "list", SourceIDs: []string{"git-commits"}, Query: view.Query{Limit: 20}, Width: "narrow"},
	}})
	if err != nil {
		return err
	}
	ids := []string{"status-api"}
	for i := 1; i <= a.Cfg.ExtraSources && i <= 7; i++ {
		ids = append(ids, fmt.Sprintf("synthetic-%02d", i))
	}
	_, err = a.Views.Create("release-team", "system:fixture", &view.Input{ID: "ops-overview", Title: "Ops overview", Lifetime: "persistent", Columns: []view.Column{
		{ID: "status", Title: "Service status", Renderer: "status", SourceIDs: ids, Width: "normal"},
		{ID: "latency", Title: "Latency", Renderer: "chart", SourceIDs: []string{"status-api"}, Width: "normal"},
		{ID: "summary", Title: "Check summary", Renderer: "summary", SourceIDs: []string{"forge-checks"}, Width: "narrow"},
		{ID: "x", Title: "X timeline", Renderer: "feed", SourceIDs: []string{"x-timeline"}, Width: "normal"},
		{ID: "threat-model", Title: "Threat model", Renderer: "table", SourceIDs: []string{"threat-model"}, Width: "wide"},
	}})
	return err
}

func (a *App) seedLiveViews() error {
	active, all, err := a.Views.List("personal")
	if err != nil {
		return err
	}
	if len(active) > 0 || len(all) > 0 {
		return nil
	}
	sources, _, _ := a.Sched.Snapshot()
	groups := []struct {
		id, title string
		include   func(source.Descriptor) bool
	}{
		{id: "live-overview", title: "Live overview", include: func(source.Descriptor) bool { return true }},
		{id: "live-status", title: "Service status", include: func(d source.Descriptor) bool { return d.Kind == source.KindStatus }},
		{id: "live-reading", title: "Reading list", include: func(d source.Descriptor) bool {
			return d.Kind == source.KindFeed || d.Kind == source.KindAdvisory
		}},
		{id: "live-repositories", title: "Repository activity", include: func(d source.Descriptor) bool { return d.Kind == source.KindGit }},
	}
	for _, group := range groups {
		selected := make([]source.Descriptor, 0, len(sources))
		for _, d := range sources {
			if group.include(d) {
				selected = append(selected, d)
			}
		}
		for start := 0; start < len(selected); start += view.MaxColumns {
			end := min(start+view.MaxColumns, len(selected))
			batch := selected[start:end]
			id, title := group.id, group.title
			if len(selected) > view.MaxColumns {
				n := start/view.MaxColumns + 1
				id, title = fmt.Sprintf("%s-%02d", group.id, n), fmt.Sprintf("%s %02d", group.title, n)
			}
			columns := make([]view.Column, 0, len(batch))
			for i, d := range batch {
				renderer := "feed"
				switch d.Kind {
				case source.KindStatus:
					renderer = "status"
				case source.KindGit:
					renderer = "list"
				}
				columns = append(columns, view.Column{
					ID: fmt.Sprintf("source-%02d", i+1), Title: liveColumnTitle(d.Title), Renderer: renderer,
					SourceIDs: []string{d.ID}, Query: view.Query{Limit: 50, Sort: "newest"}, Width: "normal",
				})
			}
			if _, err := a.Views.Create("personal", "system:live", &view.Input{
				ID: id, Title: title, Lifetime: "persistent", Columns: columns,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func liveColumnTitle(title string) string {
	runes := []rune(title)
	if len(runes) > 48 {
		return string(runes[:45]) + "..."
	}
	return title
}

// Start runs collectors, the fixture world (fixture profile only) and expiry until ctx ends.
func (a *App) Start(ctx context.Context) {
	a.Sched.Run(ctx)
	if a.World != nil {
		go func() {
			t := time.NewTicker(a.Cfg.WorldTick)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					a.World.Advance()
				}
			}
		}()
	}
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.Views.ExpireDue()
			}
		}
	}()
}

// Close releases resources.
func (a *App) Close() error {
	var err error
	if a.Store != nil {
		err = a.Store.Close()
	}
	if l, ok := a.StorageVault.(interface{ Lock() error }); ok {
		err = errors.Join(err, l.Lock())
	}
	return err
}

// FixtureState is the fixture-lab view of the simulated world: the simulated
// credential vault state, simulated provider effects and simulated hook modes.
// It is nil outside the fixture profile.
func (a *App) FixtureState() map[string]any {
	if a.World == nil {
		return nil
	}
	st := map[string]any{"vault": a.FixtureVault.Status(context.Background()).State, "effects": a.World.Effects()}
	hm := map[string]string{}
	for _, h := range a.Hooks.List() {
		if h.Simulated && h.Mode != "" {
			hm[h.ID] = h.Mode
		}
	}
	st["hookModes"] = hm
	return st
}

// Mode describes the running profile for the UI.
type Mode struct {
	Fixture                 bool              `json:"fixture"`
	Profile                 profile.Mode      `json:"profile"`
	ProfileID               profile.ProfileID `json:"profileId"`
	Label                   string            `json:"label"`
	Store                   string            `json:"store"`
	StorageVault            vault.Status      `json:"storageVault"`
	CredVault               vault.Status      `json:"credentialVault"`
	LiveOperationsPermitted bool              `json:"liveOperationsPermitted"`
	LiveOperationsReason    string            `json:"liveOperationsReason"`
	Version                 version.Info      `json:"version"`
	Started                 time.Time         `json:"started"`
	Egress                  string            `json:"egress"`
	LiveSources             []string          `json:"liveSources"`
}

// ModeInfo returns mode details.
func (a *App) ModeInfo(ctx context.Context) Mode {
	a.sourceMu.Lock()
	defer a.sourceMu.Unlock()
	m := Mode{Fixture: a.Profile.Mode == profile.Fixture, Profile: a.Profile.Mode, ProfileID: a.Profile.Profile, Store: string(a.Cfg.Store),
		StorageVault: a.StorageVault.Status(ctx), CredVault: a.CredVault.Status(ctx), Version: version.Get(), Started: a.Started,
		LiveSources: []string{}, LiveOperationsPermitted: false,
		LiveOperationsReason: "No credentialed live connector or verified live agent is enabled in this build."}
	if m.Fixture {
		m.Label = "Fixture mode — simulated data, no external effects"
		m.Egress = "none (fixture mode performs no network requests)"
		return m
	}
	m.Label = "Live profile — operator-registered read-only sources; no agent, no provider writes"
	m.Egress = "none (no HTTP sources registered)"
	for _, r := range a.Cfg.GitRepos {
		m.LiveSources = append(m.LiveSources, r.ID)
	}
	if c := a.Cfg.HTTPSources; c != nil && len(c.Sources) > 0 {
		hosts := []string{}
		for _, e := range c.Sources {
			m.LiveSources = append(m.LiveSources, e.ID)
			hosts = append(hosts, e.Host())
		}
		m.Egress = "read-only GET to operator-registered HTTP sources only: " + strings.Join(hosts, ", ")
	}
	return m
}
