package broker_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

type selectedAnySources struct{}

func (selectedAnySources) Known(id string) bool { return id != "" }

func TestNonselectedExchangeCannotAuthorizeViewProposal(t *testing.T) {
	cfg, storage, _, _, _ := liveViewEnvironment(t, false)
	current, _ := cfg.LiveViews.Get("live-workspace", "selected")
	claims, _ := storage.LoadPolicy("view-claim")
	if current.Revision != 1 || len(claims) != 0 {
		t.Fatal("nonselected model output became view authority")
	}
}

func TestSelectedProjectionDeniesOutOfScopeColumnsAndFields(t *testing.T) {
	for _, denial := range []string{"columns", "fields", "workspace", "base", "hook-replaced"} {
		t.Run(denial, func(t *testing.T) {
			cfg := adapterConfig()
			if denial != "fields" {
				cfg.LiveTransfer.Scope.Fields = append(cfg.LiveTransfer.Scope.Fields,
					"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title", "selectedView.revision",
					"selectedView.lifetime", "selectedView.expiresAt", "selectedView.columns", "selectedView.columns.id",
					"selectedView.columns.title", "selectedView.columns.renderer", "selectedView.columns.sourceIds",
					"selectedView.columns.query", "selectedView.columns.width")
			}
			if denial == "hook-replaced" {
				h := hooks.Hook{ID: "model-check", Required: true, Approved: true, Operations: []string{broker.ModelRequestOp}}
				cfg.Hooks.Add(h, func(context.Context, hooks.Request) (string, string) {
					cfg.Hooks.Add(h, func(context.Context, hooks.Request) (string, string) { return hooks.Pass, "" })
					return hooks.Pass, ""
				})
			}
			s, err := store.Open(t.Context(), store.Config{Mode: store.Memory, Vault: vault.NewFixture(),
				Profile: profile.Identity{Installation: profile.InstallationID(cfg.LiveTransfer.Installation),
					Profile: profile.ProfileID(cfg.LiveTransfer.ProfileID), Mode: profile.Live, Operator: profile.LocalOperator}})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			cfg.Persist = s
			cfg.LiveViews, err = view.NewService(s, selectedAnySources{}, []string{"live-workspace"})
			if err != nil {
				t.Fatal(err)
			}
			ids := []string{"live-issues"}
			if denial == "columns" {
				ids = append(ids, "out-of-scope")
			}
			_, err = cfg.LiveViews.Create("live-workspace", "operator", &view.Input{ID: "selected", Title: "Private title", Lifetime: "persistent",
				Columns: []view.Column{{ID: "news", Title: "Secret column", Renderer: "feed", Width: "normal", SourceIDs: ids}}})
			if err != nil {
				t.Fatal(err)
			}
			b := newLiveBroker(t, cfg)
			a, ok := b.CopilotAutoTransfer()
			if !ok {
				t.Fatal("missing transfer")
			}
			client, peer := net.Pipe()
			defer peer.Close()
			workspace, base := "live-workspace", int64(1)
			if denial == "workspace" {
				workspace = "other"
			}
			if denial == "base" {
				base = 2
			}
			if _, err := a.ExchangeSelected(t.Context(), "Synthetic selection.", workspace, "selected", base, client); !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatalf("unscoped/stale selection disclosed: %v", err)
			}
			if _, ok := b.CopilotAutoTransfer(); !ok {
				t.Fatal("denial consumed disclosure consent")
			}
			for _, r := range liveAudit(t, cfg).List(100) {
				if r.Kind == "model.transfer" {
					t.Fatal("denied selected context was committed for disclosure")
				}
			}
		})
	}
}
