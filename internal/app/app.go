// Package app wires CtrlAltDek components together.
package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/agent"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/collect"
	"github.com/ctrlaltdek/ctrlaltdek/internal/events"
	"github.com/ctrlaltdek/ctrlaltdek/internal/fixture"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/version"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

// Config selects the runtime mode.
type Config struct {
	Fixture      bool
	Store        store.Mode
	Dir          string
	StorageVault string // "fixture" | "os"
	ExtraSources int
	Speed        time.Duration
	WorldTick    time.Duration
	Seed         int64
}

// App holds all components.
type App struct {
	Cfg          Config
	Store        *store.Store
	StorageVault vault.Vault
	CredVault    vault.Vault
	FixtureVault *vault.Fixture
	Hub          *events.Hub
	Views        *view.Service
	Sched        *collect.Scheduler
	Broker       *broker.Broker
	Hooks        *hooks.Registry
	Audit        *audit.Log
	Agent        *agent.Runner
	World        *fixture.World
	Started      time.Time
}

// Workspaces available in this build.
var Workspaces = []string{"personal", "release-team"}

// ErrLiveModeUnavailable is returned when fixture mode is disabled.
var ErrLiveModeUnavailable = errors.New("live mode is not available yet: real connectors remain disabled until approved test resources and security acceptance (see docs/RUNNING.md)")

// New builds the application.
func New(ctx context.Context, cfg Config) (*App, error) {
	if !cfg.Fixture {
		return nil, ErrLiveModeUnavailable
	}
	if cfg.Speed <= 0 {
		cfg.Speed = time.Second
	}
	if cfg.WorldTick <= 0 {
		cfg.WorldTick = 4 * cfg.Speed
	}
	a := &App{Cfg: cfg, Started: time.Now().UTC(), Hub: events.NewHub(2048, 512)}

	switch cfg.StorageVault {
	case "os":
		a.StorageVault = vault.NewOS()
	case "fixture", "":
		if cfg.Store == store.Disk {
			return nil, errors.New("disk storage requires the OS credential store (--vault os); a simulated vault cannot protect persistent data")
		}
		fv := vault.NewFixture()
		a.StorageVault = fv
	default:
		return nil, fmt.Errorf("unknown vault %q", cfg.StorageVault)
	}
	// Connector credentials in fixture mode always live in a separate simulated vault.
	a.FixtureVault = vault.NewFixture()
	a.CredVault = a.FixtureVault
	if err := fixture.SeedCredentials(ctx, a.FixtureVault.Set); err != nil {
		return nil, err
	}

	var err error
	if a.Store, err = store.Open(ctx, store.Config{Mode: cfg.Store, Dir: cfg.Dir, Vault: a.StorageVault}); err != nil {
		return nil, err
	}
	if a.Audit, err = audit.Open(a.Store); err != nil {
		a.Store.Close()
		return nil, err
	}
	a.World = fixture.NewWorld(cfg.Seed)
	a.Hooks = fixture.Hooks(a.World)

	var b *broker.Broker
	readable := func(d source.Descriptor) (bool, string) { return b.ReadAllowed(d) }
	a.Sched = collect.NewScheduler(a.Hub, readable, func(id string, snap collect.Snapshot) error { return a.Store.PutObservations(id, snap) })
	for _, r := range fixture.Sources(a.World, cfg.ExtraSources, cfg.Speed) {
		a.Sched.Register(r.Desc, r.Collect)
		var snap collect.Snapshot
		if found, err := a.Store.GetObservations(r.Desc.ID, &snap); err == nil && found {
			a.Sched.Seed(r.Desc.ID, snap)
		}
	}
	b, err = broker.New(broker.Config{Connections: fixture.Connections(), Org: fixture.Org(),
		Handlers: []broker.Handler{fixture.ApproveHandler{W: a.World}, fixture.PublishHandler{W: a.World}},
		Hooks:    a.Hooks, Vault: a.CredVault, Items: a.Sched, Audit: a.Audit, Persist: a.Store, Hub: a.Hub, Simulated: true})
	if err != nil {
		a.Store.Close()
		return nil, err
	}
	a.Broker = b
	if a.Views, err = view.NewService(a.Store, a.Sched, Workspaces); err != nil {
		a.Store.Close()
		return nil, err
	}
	a.Views.OnChange(func(ws string, r view.Revision) {
		a.Hub.Publish("view", map[string]any{"workspaceId": ws, "viewId": r.ViewID, "revision": r.Revision, "actor": r.Actor, "summary": r.Summary, "deleted": r.Deleted, "doc": r.Doc})
	})
	a.Audit.OnAppend(func(r audit.Record) { a.Hub.Publish("audit", r) })
	if err := a.seedViews(); err != nil {
		a.Store.Close()
		return nil, err
	}
	a.Agent = agent.NewRunner(agent.Fake{}, a.Views, a.Broker, a.Sched, a.Audit)
	return a, nil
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

// Start runs collectors, the fixture world and expiry until ctx ends.
func (a *App) Start(ctx context.Context) {
	a.Sched.Run(ctx)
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
func (a *App) Close() error { return a.Store.Close() }

// Mode describes the running mode for the UI.
type Mode struct {
	Fixture      bool         `json:"fixture"`
	Label        string       `json:"label"`
	Store        string       `json:"store"`
	StorageVault vault.Status `json:"storageVault"`
	CredVault    vault.Status `json:"credentialVault"`
	Version      version.Info `json:"version"`
	Started      time.Time    `json:"started"`
	Egress       string       `json:"egress"`
}

// ModeInfo returns mode details.
func (a *App) ModeInfo(ctx context.Context) Mode {
	return Mode{Fixture: a.Cfg.Fixture, Label: "Fixture mode — simulated data, no external effects", Store: string(a.Cfg.Store),
		StorageVault: a.StorageVault.Status(ctx), CredVault: a.CredVault.Status(ctx), Version: version.Get(), Started: a.Started,
		Egress: "none (fixture mode performs no network requests)"}
}
