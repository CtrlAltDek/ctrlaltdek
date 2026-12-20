//go:build linux && cad_synthetic_apex

package apexruntime

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

type selectedItems struct{ descriptor source.Descriptor }

func (s selectedItems) Known(id string) bool { return id == s.descriptor.ID }
func (s selectedItems) Descriptor(id string) (source.Descriptor, bool) {
	return s.descriptor, s.Known(id)
}
func (selectedItems) Item(string, string) (source.Item, bool) { return source.Item{}, false }
func (s selectedItems) Snapshot() ([]source.Descriptor, []source.State, map[string][]source.Item) {
	return []source.Descriptor{s.descriptor}, nil, nil
}

type selectedLifecycle struct {
	requests chan adapterprotocol.Request
	cleaned  bool
}

func (l *selectedLifecycle) RunWithSupervisor(ctx context.Context, action func(context.Context, *net.UnixConn) error) error {
	parent, child, err := adapterprotocol.NewPrivateSocketPair()
	if err != nil {
		return err
	}
	defer parent.Close()
	childConn, err := net.FileConn(child)
	_ = child.Close()
	if err != nil {
		return err
	}
	defer childConn.Close()
	done := make(chan error, 1)
	go func() {
		files, err := adapterprotocol.ReceiveCapabilities(ctx, childConn.(*net.UnixConn))
		if err != nil {
			done <- err
			return
		}
		var channels [3]net.Conn
		for i, file := range files {
			channels[i], err = net.FileConn(file)
			_ = file.Close()
			if err != nil {
				for _, conn := range channels {
					if conn != nil {
						_ = conn.Close()
					}
				}
				done <- err
				return
			}
			defer channels[i].Close()
		}
		err = adapterprotocol.ServeOne(ctx, channels[0], func(ctx context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			l.requests <- req
			client, err := adapterprotocol.NewCredentialClient(ctx, channels[1], req)
			if err != nil {
				return adapterprotocol.Response{}, err
			}
			token, _, err := client.Get("github.com", "initial")
			_ = client.Close()
			if err != nil || token != adapterprotocol.SyntheticCredential {
				return adapterprotocol.Response{}, errors.New("synthetic credential unavailable")
			}
			return adapterprotocol.Response{Version: req.Version, RequestID: req.RequestID, ProfileID: req.ProfileID,
				ProcessorID: req.ProcessorID, CredentialGeneration: req.CredentialGeneration, Outcome: adapterprotocol.OutcomeCompleted,
				ResultJSON: `{"message":"Synthetic proposal","patch":{"summary":"Rename selected","ops":[{"op":"setTitle","title":"Synthetic title"}]}}`}, nil
		})
		if err == nil {
			_, _ = io.Copy(io.Discard, channels[2])
		}
		done <- err
	}()
	err = action(ctx, parent.(*net.UnixConn))
	_ = parent.Close()
	peerErr := <-done
	l.cleaned = true
	if err == nil {
		return peerErr
	}
	return err
}

func TestSelectedManagedExchangeRetainsExactReceipt(t *testing.T) {
	for _, selection := range []struct {
		name, workspace, viewID string
		revision                int64
		allowed                 bool
	}{
		{"selected", "synthetic-workspace", "selected", 1, true},
		{"wrong workspace", "other", "selected", 1, false},
		{"wrong view", "synthetic-workspace", "other", 1, false},
		{"stale revision", "synthetic-workspace", "selected", 2, false},
	} {
		t.Run(selection.name, func(t *testing.T) {
			manager, err := copilotauth.NewApexSyntheticManager()
			if err != nil {
				t.Fatal(err)
			}
			if err := manager.Acquire(t.Context()); err != nil {
				t.Fatal(err)
			}
			generation, _, err := manager.Prepare(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			storage, err := store.Open(t.Context(), store.Config{Mode: store.Memory, Vault: vault.NewFixture(),
				Profile: profile.Identity{Installation: "apex-synthetic-install", Profile: "apex-synthetic-profile",
					Mode: profile.Live, Operator: profile.LocalOperator}})
			if err != nil {
				t.Fatal(err)
			}
			defer storage.Close()
			log, err := audit.Open(storage)
			if err != nil {
				t.Fatal(err)
			}
			items := selectedItems{source.Descriptor{ID: "live-issues", Title: "Synthetic issues", Kind: source.KindForge,
				Provider: "github", ConnectionID: "github-read", Classification: source.Internal}}
			views, err := view.NewService(storage, items, []string{"synthetic-workspace"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := views.Create("synthetic-workspace", "operator", &view.Input{ID: "selected", Title: "Original", Lifetime: "persistent",
				Columns: []view.Column{{ID: "news", Title: "News", Renderer: "feed", Width: "normal", SourceIDs: []string{"live-issues"}}}}); err != nil {
				t.Fatal(err)
			}
			b, err := broker.New(broker.Config{Audit: log, Persist: storage, Hooks: hooks.NewRegistry(), Items: items, LiveViews: views,
				Connections: []broker.Connection{{ID: "github-read", Provider: "github", Mode: broker.ModeReadOnly,
					ReadOps: []string{"forge.prs"}, Targets: []string{"repo:synthetic/selected"}}},
				Org: broker.OrgPolicy{Version: 1, Processors: map[string]source.Classification{"synthetic-copilot": source.Internal}},
				LiveTransfer: &broker.LiveTransferConfig{
					Installation: "apex-synthetic-install", ControlClient: "synthetic-control", ProfileID: "apex-synthetic-profile",
					CredentialGeneration: generation, Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto,
					Processor: broker.LiveProcessorIdentity{Registration: "synthetic-copilot", Provider: broker.CopilotProvider,
						Host: "synthetic-host", Client: "synthetic-client", Principal: "synthetic-operator", Account: "synthetic-account",
						Workspace: "synthetic-workspace", TrustProfile: "synthetic-trust", HandlingPolicy: "synthetic-only", Evidence: "operator-asserted"},
					Scope: broker.TransferScope{ID: "synthetic-apex-grant", Operation: broker.ModelRequestOp,
						Workspaces: []string{"synthetic-workspace"}, Sources: []string{"live-issues"}, Ceiling: source.Internal,
						TTL: time.Hour, MaxItems: 100, MaxFields: 2048,
						Fields: []string{"protocolVersion", "provider", "modelPolicy", "parameters", "parameters.maxOutputBytes",
							"prompt", "responseFormat", "workspaceId", "sources", "sources.id", "sources.title", "sources.kind", "items", "count",
							"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title", "selectedView.revision",
							"selectedView.lifetime", "selectedView.expiresAt", "selectedView.columns", "selectedView.columns.id",
							"selectedView.columns.title", "selectedView.columns.renderer", "selectedView.columns.sourceIds",
							"selectedView.columns.query", "selectedView.columns.width"}},
					Consent: broker.LiveTransferConsent{ID: "synthetic-apex-consent", ApprovedBy: string(profile.LocalOperator),
						Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto, Purpose: "disconnected synthetic test",
						ApprovedAt: time.Now().UTC(), AllowUnknownDownstream: true, AcceptOpaqueNativeTraffic: true,
						AllowCredentialHandoff: true}, MaxOutputBytes: 4096, MaxReleases: 1,
				}})
			if err != nil {
				t.Fatal(err)
			}
			adapter, ok := b.CopilotAutoTransfer()
			if !ok {
				t.Fatal("synthetic broker authority unavailable")
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			_, port, err := net.SplitHostPort(server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			proxy, err := providerproxy.New(providerproxy.Config{ProxyURL: "https://127.0.0.1:" + port,
				ProxyAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ProxyRoots: roots,
				AllowedDestinations: []string{"example.com:443"}, ProxyEnforcesPublicDestinations: true})
			if err != nil {
				t.Fatal(err)
			}
			lifecycle := &selectedLifecycle{requests: make(chan adapterprotocol.Request, 1)}
			r := New(lifecycle, adapter, manager, proxy)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			response, err := r.runSelected(ctx, "Synthetic request.", selection.workspace, selection.viewID, selection.revision)
			if !lifecycle.cleaned {
				t.Fatal("synthetic lifecycle not cleaned")
			}
			if !selection.allowed {
				if !errors.Is(err, broker.ErrTransferDenied) {
					t.Fatalf("mismatched selection was not denied: %v", err)
				}
				select {
				case <-lifecycle.requests:
					t.Fatal("denied selection was disclosed")
				default:
				}
				for _, record := range log.List(100) {
					if record.Kind == "model.transfer" {
						t.Fatal("denied selection was committed for disclosure")
					}
				}
				if operator, ok := b.LiveViewChanges(); !ok || len(operator.Pending()) != 0 {
					t.Fatal("denied request produced a proposal")
				}
				return
			}
			if err != nil || response.Outcome != adapterprotocol.OutcomeCompleted {
				t.Fatalf("synthetic selected exchange failed: %v", err)
			}
			req := <-lifecycle.requests
			var projection broker.CopilotAutoRequest
			if json.Unmarshal([]byte(req.PayloadJSON), &projection) != nil || projection.SelectedView == nil ||
				projection.SelectedView.ID != "selected" || projection.SelectedView.Revision != 1 ||
				projection.SelectedView.Title != "Original" || projection.WorkspaceID != "synthetic-workspace" {
				t.Fatal("exact selected snapshot was not disclosed")
			}
			sum := sha256.Sum256([]byte(req.PayloadJSON))
			var transfer, credential, outcome *audit.Record
			records := log.List(100)
			for i := range records {
				record := &records[i]
				switch record.Kind {
				case "model.transfer":
					transfer = record
				case "model.credential.outcome":
					credential = record
				case "model.adapter.outcome":
					outcome = record
				}
			}
			if transfer == nil || credential == nil || outcome == nil || transfer.PayloadDigest != fmt.Sprintf("%x", sum) ||
				transfer.AdapterRequestID != response.RequestID || credential.AdapterRequestID != response.RequestID ||
				outcome.AdapterRequestID != response.RequestID || credential.Outcome != "released" || outcome.Outcome != "completed" {
				t.Fatal("selected transfer and response audit is missing or uncorrelated")
			}
			operator, ok := b.LiveViewChanges()
			if !ok {
				t.Fatal("missing view operator")
			}
			if _, err := operator.Propose(ctx, response.RequestID, "synthetic-workspace", "selected", 2); !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatal("receipt accepted for wrong revision")
			}
			proposal, err := operator.Propose(ctx, response.RequestID, selection.workspace, selection.viewID, selection.revision)
			if err != nil || proposal.ModelRequestID != response.RequestID || proposal.Patch.ViewID != "selected" ||
				proposal.Patch.BaseRevision != 1 || proposal.Patch.WorkspaceID != selection.workspace {
				t.Fatalf("matching selected receipt failed: %v", err)
			}
			current, err := views.Get(selection.workspace, selection.viewID)
			if err != nil || current.Revision != 1 || current.Title != "Original" {
				t.Fatal("proposal changed the view without an operator decision")
			}
		})
	}
}
