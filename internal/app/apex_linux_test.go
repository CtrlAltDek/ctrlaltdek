//go:build linux

package app

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/apexruntime"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/collect"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

type apexTestLifecycle struct{ called bool }

func syntheticApexTrial(id profile.Identity) *ApexTrialConfig {
	return &ApexTrialConfig{
		Policy: broker.OrgPolicy{Version: 1, Processors: map[string]source.Classification{"copilot-trial": source.Public}},
		Transfer: broker.LiveTransferConfig{
			Installation: string(id.Installation), ProfileID: string(id.Profile), ControlClient: "trusted-control",
			CredentialGeneration: "synthetic-generation", Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto,
			Processor: broker.LiveProcessorIdentity{Registration: "copilot-trial", Provider: broker.CopilotProvider,
				Host: "apex", Client: "trial-client", Principal: "trial-account", Account: "trial-account",
				Workspace: "personal", TrustProfile: "opaque-native-v1", HandlingPolicy: "synthetic-only", Evidence: "operator-asserted"},
			Scope: broker.TransferScope{ID: "apex-scope", Operation: broker.ModelRequestOp,
				Workspaces: []string{"personal"}, Ceiling: source.Public, TTL: time.Hour,
				MaxItems: 1, MaxFields: 4, Fields: []string{"prompt"}},
			Consent: broker.LiveTransferConsent{ID: "apex-consent", ApprovedBy: string(id.Operator),
				Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto, Purpose: "synthetic trial",
				ApprovedAt: time.Now().UTC(), AllowUnknownDownstream: true, AcceptOpaqueNativeTraffic: true},
			MaxOutputBytes: 4096, MaxReleases: 5, MaxTotalReleases: 5, LiveTrial: true,
		},
	}
}

func TestApexTrialBindsAppBrokerAndViewService(t *testing.T) {
	runtimeEnabled := apexruntime.Enabled()
	base := t.TempDir()
	id, _, err := profile.Open(base, profile.Live)
	if err != nil {
		t.Fatal(err)
	}
	trial := syntheticApexTrial(id)
	cfg := Config{Mode: profile.Live, Store: store.Disk, Dir: base, StorageVault: "os",
		storageVault: vault.NewFixture(), ApexTrial: trial}
	a, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if _, ok := a.Broker.CopilotAutoTransfer(); !ok {
		t.Fatal("configured trial transfer not bound")
	}
	if _, ok := a.liveViewOperator(); !ok {
		t.Fatal("broker did not bind the app's view service")
	}
	if apexruntime.Enabled() != runtimeEnabled {
		t.Fatal("app configuration changed the runtime build gate")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	trial.Transfer.MaxReleases = 10001
	if _, err := New(t.Context(), cfg); !errors.Is(err, broker.ErrReadOnly) {
		t.Fatalf("app accepted a trial above the submission ceiling: %v", err)
	}
}

func TestApexTrialSetupUsesOpenedProfile(t *testing.T) {
	runtimeEnabled := apexruntime.Enabled()
	called := 0
	cfg := Config{Mode: profile.Live, Store: store.Disk, Dir: t.TempDir(), StorageVault: "os",
		storageVault: vault.NewFixture()}
	cfg.ApexTrialSetup = func(ctx context.Context, id profile.Identity, storage *store.Store, log *audit.Log) (*ApexTrialConfig, error) {
		called++
		if ctx.Err() != nil || storage == nil || storage.Profile() != id || log == nil {
			t.Fatal("setup did not receive the opened profile, store and audit")
		}
		return syntheticApexTrial(id), nil
	}
	a, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if called != 1 || a.Cfg.ApexTrialSetup != nil {
		t.Fatal("trial setup was not consumed exactly once")
	}
	if _, ok := a.Broker.CopilotAutoTransfer(); !ok {
		t.Fatal("setup did not bind the trial transfer")
	}
	if apexruntime.Enabled() != runtimeEnabled {
		t.Fatal("trial setup changed the runtime build gate")
	}
}

func TestApexTrialSetupFailsClosed(t *testing.T) {
	sentinel := errors.New("credential unavailable")
	for _, result := range []struct {
		name  string
		trial *ApexTrialConfig
		err   error
	}{
		{"credential unavailable", nil, sentinel},
		{"missing configuration", nil, nil},
		{"non-trial configuration", &ApexTrialConfig{}, nil},
	} {
		t.Run(result.name, func(t *testing.T) {
			cfg := Config{Mode: profile.Live, Store: store.Disk, Dir: t.TempDir(), StorageVault: "os",
				storageVault: vault.NewFixture(),
				ApexTrialSetup: func(context.Context, profile.Identity, *store.Store, *audit.Log) (*ApexTrialConfig, error) {
					return result.trial, result.err
				}}
			if _, err := New(t.Context(), cfg); err == nil || result.err != nil && !errors.Is(err, result.err) {
				t.Fatalf("setup error not propagated: %v", err)
			}
		})
	}
}

func TestApexTrialSetupRejectsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cfg := Config{Mode: profile.Live, Store: store.Disk, Dir: t.TempDir(), StorageVault: "os",
		storageVault: vault.NewFixture(),
		ApexTrialSetup: func(_ context.Context, id profile.Identity, _ *store.Store, _ *audit.Log) (*ApexTrialConfig, error) {
			cancel()
			return syntheticApexTrial(id), nil
		}}
	if _, err := New(ctx, cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled trial setup was not rejected: %v", err)
	}
}

func TestApexTrialSetupRejectsMissingCredentialSelection(t *testing.T) {
	cfg := Config{Mode: profile.Live, Store: store.Disk, Dir: t.TempDir(), StorageVault: "os",
		storageVault: vault.NewFixture(),
		ApexTrialSetup: func(ctx context.Context, id profile.Identity, storage *store.Store, log *audit.Log) (*ApexTrialConfig, error) {
			credentials, err := copilotauth.NewOperatorCredentials(id, storage, log)
			if err != nil {
				return nil, err
			}
			if _, _, _, _, err := credentials.ReadySelection(ctx); err != nil {
				return nil, err
			}
			return syntheticApexTrial(id), nil
		}}
	if _, err := New(t.Context(), cfg); !errors.Is(err, copilotauth.ErrUnavailable) {
		t.Fatalf("missing credential selection did not fail closed: %v", err)
	}
}

func TestApexTrialSetupRejectsAnotherProfile(t *testing.T) {
	other, _, err := profile.Open(t.TempDir(), profile.Live)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Mode: profile.Live, Store: store.Disk, Dir: t.TempDir(), StorageVault: "os",
		storageVault: vault.NewFixture(),
		ApexTrialSetup: func(context.Context, profile.Identity, *store.Store, *audit.Log) (*ApexTrialConfig, error) {
			return syntheticApexTrial(other), nil
		}}
	if _, err := New(t.Context(), cfg); !errors.Is(err, broker.ErrReadOnly) {
		t.Fatalf("trial for another profile was not rejected: %v", err)
	}
}

func TestApexSyntheticSourceDoesNotRestorePriorObservations(t *testing.T) {
	base := t.TempDir()
	id, dir, err := profile.Open(base, profile.Live)
	if err != nil {
		t.Fatal(err)
	}
	keyVault := vault.NewFixture()
	storage, err := store.Open(t.Context(), store.Config{Mode: store.Disk, Dir: dir, Vault: keyVault, Profile: id})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.PutObservations(ApexSyntheticSourceID, collect.Snapshot{
		Items: []source.Item{{ID: "previous", Title: "prior data"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := storage.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Mode: profile.Live, Store: store.Disk, Dir: base, StorageVault: "os",
		storageVault: keyVault, ApexTrial: syntheticApexTrial(id)}
	a, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	desc, ok := a.Sched.Descriptor(ApexSyntheticSourceID)
	_, _, items := a.Sched.Snapshot()
	if !ok || desc.Title != "Synthetic trial (local, empty)" || len(items[ApexSyntheticSourceID]) != 0 {
		t.Fatal("synthetic trial source restored prior observations")
	}
	if _, err := a.Views.Get("personal", ApexSyntheticViewID); err != nil {
		t.Fatal("synthetic trial view was not created")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.ApexTrial = nil
	a, err = New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, ok := a.Sched.Descriptor(ApexSyntheticSourceID); !ok {
		t.Fatal("synthetic source for the saved trial view was lost on restart")
	}
	if _, err := a.Views.Get("personal", ApexSyntheticViewID); err != nil {
		t.Fatal("synthetic trial view was lost on restart")
	}
}

func TestApexSyntheticSourceRejectsRegisteredCollision(t *testing.T) {
	base := t.TempDir()
	id, _, err := profile.Open(base, profile.Live)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Mode: profile.Live, Store: store.Disk, Dir: base, StorageVault: "os",
		storageVault: vault.NewFixture(), ApexTrial: syntheticApexTrial(id), HTTPSources: httpCfg(ApexSyntheticSourceID)}
	if _, err := New(t.Context(), cfg); err == nil {
		t.Fatal("synthetic trial source ID collision was accepted")
	}
}

func TestApexTrialRejectsNonpersistentAndFixtureProfiles(t *testing.T) {
	setup := func(context.Context, profile.Identity, *store.Store, *audit.Log) (*ApexTrialConfig, error) {
		t.Fatal("setup called for an invalid profile")
		return nil, nil
	}
	for _, cfg := range []Config{
		{ApexTrial: &ApexTrialConfig{}},
		{Mode: profile.Live, Store: store.Memory, ApexTrial: &ApexTrialConfig{}},
		{Mode: profile.Live, Store: store.Disk, Dir: t.TempDir(), StorageVault: "local", ApexTrial: &ApexTrialConfig{}},
		{ApexTrialSetup: setup},
		{Mode: profile.Live, Store: store.Memory, ApexTrialSetup: setup},
		{Mode: profile.Live, Store: store.Disk, Dir: t.TempDir(), StorageVault: "os", ApexTrial: &ApexTrialConfig{}, ApexTrialSetup: setup},
	} {
		if _, err := New(t.Context(), cfg); err == nil {
			t.Fatal("trial accepted fixture, nonpersistent, or local-vault profile")
		}
	}
}

func (l *apexTestLifecycle) RunWithSupervisor(context.Context, func(context.Context, *net.UnixConn) error) error {
	l.called = true
	return errors.New("synthetic lifecycle invoked")
}

func TestApexSelectedAvailabilityRequiresCurrentTrustedBinding(t *testing.T) {
	a := apexSelectedApp(t)
	lifecycle := &apexTestLifecycle{}
	launch, err := NewTrustedApexLaunch(lifecycle, &copilotauth.Manager{}, &providerproxy.Broker{})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := a.ApexSelectedAvailability(launch); ok != apexruntime.Enabled() {
		t.Fatalf("availability did not follow the build gate: enabled=%v available=%v", apexruntime.Enabled(), ok)
	}
	if ok, reason := a.apexSelectedAvailability(launch, true); !ok || reason != "" {
		t.Fatalf("synthetic enabled gate with valid binding: %v %q", ok, reason)
	}
	var nilLifecycle *apexTestLifecycle
	for _, invalid := range []TrustedApexLaunch{
		{},
		{lifecycle: nilLifecycle, credentials: &copilotauth.Manager{}, proxy: &providerproxy.Broker{}},
		{lifecycle: lifecycle, proxy: &providerproxy.Broker{}},
		{lifecycle: lifecycle, credentials: &copilotauth.Manager{}},
	} {
		if ok, _ := a.apexSelectedAvailability(invalid, true); ok {
			t.Fatal("invalid launch reported available")
		}
	}
	fixture, err := New(t.Context(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	if ok, _ := fixture.apexSelectedAvailability(launch, true); ok {
		t.Fatal("fixture reported available")
	}
	originalViews := a.Views
	a.Views = nil
	if ok, _ := a.apexSelectedAvailability(launch, true); ok {
		t.Fatal("broken live binding reported available")
	}
	a.Views = originalViews
	if err := a.Broker.RevokeProcessor("synthetic-scope"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := a.apexSelectedAvailability(launch, true); ok {
		t.Fatal("revoked transfer reported available")
	}
}

type apexTestSources struct{ descriptor source.Descriptor }

func (s apexTestSources) Known(id string) bool { return id == s.descriptor.ID }
func (s apexTestSources) Descriptor(id string) (source.Descriptor, bool) {
	return s.descriptor, s.Known(id)
}
func (apexTestSources) Item(string, string) (source.Item, bool) { return source.Item{}, false }
func (s apexTestSources) Snapshot() ([]source.Descriptor, []source.State, map[string][]source.Item) {
	return []source.Descriptor{s.descriptor}, nil, nil
}

func apexSelectedApp(t *testing.T) *App {
	t.Helper()
	a, err := New(t.Context(), Config{Mode: profile.Live, Store: store.Memory})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	items := apexTestSources{source.Descriptor{ID: "live-issues", Title: "Synthetic issues", Kind: source.KindForge,
		Provider: "github", ConnectionID: "github-read", Classification: source.Internal}}
	a.Views, err = view.NewService(a.Store, items, []string{"personal"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Views.Create("personal", "operator", &view.Input{ID: "selected", Title: "Original", Lifetime: "persistent",
		Columns: []view.Column{{ID: "news", Title: "News", Renderer: "feed", Width: "normal", SourceIDs: []string{"live-issues"}}}}); err != nil {
		t.Fatal(err)
	}
	a.Broker, err = broker.New(broker.Config{Audit: a.Audit, Persist: a.Store, Hooks: a.Hooks, Hub: a.Hub, Items: items, LiveViews: a.Views,
		Connections: []broker.Connection{{ID: "github-read", Provider: "github", Mode: broker.ModeReadOnly,
			ReadOps: []string{"forge.prs"}, Targets: []string{"repo:synthetic/selected"}}},
		Org: broker.OrgPolicy{Version: 1, Processors: map[string]source.Classification{"copilot-test": source.Internal}},
		LiveTransfer: &broker.LiveTransferConfig{
			Installation: string(a.Profile.Installation), ProfileID: string(a.Profile.Profile), ControlClient: "trusted-control",
			CredentialGeneration: "synthetic-generation", Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto,
			Processor: broker.LiveProcessorIdentity{Registration: "copilot-test", Provider: broker.CopilotProvider,
				Host: "synthetic-host", Client: "synthetic-client", Principal: "synthetic-account", Account: "synthetic-account",
				Workspace: "personal", TrustProfile: "opaque-native-v1", HandlingPolicy: "synthetic-only", Evidence: "operator-asserted"},
			Scope: broker.TransferScope{ID: "synthetic-scope", Operation: broker.ModelRequestOp, Workspaces: []string{"personal"},
				Sources: []string{"live-issues"}, Ceiling: source.Internal, TTL: time.Hour, MaxItems: 100, MaxFields: 2048,
				Fields: []string{"protocolVersion", "provider", "modelPolicy", "parameters", "parameters.maxOutputBytes",
					"prompt", "responseFormat", "workspaceId", "sources", "sources.id", "sources.title", "sources.kind", "items", "count",
					"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title", "selectedView.revision",
					"selectedView.lifetime", "selectedView.expiresAt", "selectedView.columns", "selectedView.columns.id",
					"selectedView.columns.title", "selectedView.columns.renderer", "selectedView.columns.sourceIds",
					"selectedView.columns.query", "selectedView.columns.width"}},
			Consent: broker.LiveTransferConsent{ID: "synthetic-consent", ApprovedBy: string(a.Profile.Operator),
				Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto, Purpose: "synthetic route contract",
				ApprovedAt: time.Now().UTC(), AllowUnknownDownstream: true, AcceptOpaqueNativeTraffic: true},
			MaxOutputBytes: 4096, MaxReleases: 1,
		}})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func apexSelectedReceipt(t *testing.T, a *App, result string) adapterprotocol.Response {
	t.Helper()
	transfer, ok := a.Broker.CopilotAutoTransfer()
	if !ok {
		t.Fatal("synthetic transfer unavailable")
	}
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	done := make(chan error, 1)
	go func() {
		done <- adapterprotocol.ServeOne(t.Context(), peer, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			return adapterprotocol.Response{Version: req.Version, RequestID: req.RequestID, ProfileID: req.ProfileID,
				ProcessorID: req.ProcessorID, CredentialGeneration: req.CredentialGeneration,
				Outcome: adapterprotocol.OutcomeCompleted, ResultJSON: result}, nil
		})
	}()
	response, err := transfer.ExchangeSelected(t.Context(), "Synthetic selected request.", "personal", "selected", 1, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return response
}

func TestApexAppEntryPointIsDisabledAndRequiresTrustedBinding(t *testing.T) {
	a := apexSelectedApp(t)
	lifecycle := &apexTestLifecycle{}
	launch, err := NewTrustedApexLaunch(lifecycle, &copilotauth.Manager{}, &providerproxy.Broker{})
	if err != nil {
		t.Fatal(err)
	}
	_, runErr := a.RunApexSelected(t.Context(), launch, "Synthetic request.", "personal", "selected", 1)
	if apexruntime.Enabled() {
		if runErr == nil || !lifecycle.called {
			t.Fatalf("experimental entry point did not invoke the trusted lifecycle: %v", runErr)
		}
	} else if !errors.Is(runErr, apexruntime.ErrDisabled) || lifecycle.called {
		t.Fatalf("disabled entry point started the lifecycle: %v", runErr)
	}
	if _, err := a.RunApexSelected(t.Context(), TrustedApexLaunch{}, "Synthetic.", "personal", "selected", 1); !errors.Is(err, ErrApexLaunchUnavailable) {
		t.Fatal("zero trusted launch was accepted")
	}
	var decoded TrustedApexLaunch
	//lint:ignore SA9005 Deliberate negative test: untrusted JSON cannot populate the private launch fields.
	if err := json.Unmarshal([]byte(`{"lifecycle":{},"credentials":{},"proxy":{}}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RunApexSelected(t.Context(), decoded, "Synthetic.", "personal", "selected", 1); !errors.Is(err, ErrApexLaunchUnavailable) {
		t.Fatal("request data constructed a trusted launch")
	}
	var missing *apexTestLifecycle
	if _, err := NewTrustedApexLaunch(missing, &copilotauth.Manager{}, &providerproxy.Broker{}); !errors.Is(err, ErrApexLaunchUnavailable) {
		t.Fatal("typed nil lifecycle was accepted")
	}
	fixture, err := New(t.Context(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	fixtureLifecycle := &apexTestLifecycle{}
	fixtureLaunch, err := NewTrustedApexLaunch(fixtureLifecycle, &copilotauth.Manager{}, &providerproxy.Broker{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.RunApexSelected(t.Context(), fixtureLaunch, "Synthetic.", "personal", "selected", 1); err == nil || fixtureLifecycle.called {
		t.Fatal("fixture app accepted a live launch")
	}
}

func TestApexAppReturnsOnlyBrokerBoundValidatedReceipt(t *testing.T) {
	for _, tc := range []struct {
		name, output, message string
		allowed, hasProposal  bool
	}{
		{"rename", `{"message":"Renamed suggestion","patch":{"summary":"Rename","ops":[{"op":"setTitle","title":"Synthetic title"}]}}`, "Renamed suggestion", true, true},
		{"message only", `{"message":"No changes needed"}`, "No changes needed", true, false},
		{"unsupported field", `{"message":"Synthetic","tools":[]}`, "", false, false},
		{"unsupported operation", `{"message":"Synthetic","patch":{"ops":[{"op":"setLifetime","lifetime":"persistent"}]}}`, "", false, false},
		{"oversized message", `{"message":"` + strings.Repeat("x", 2001) + `"}`, "", false, false},
		{"secret-shaped message", `{"message":"` + "github" + "_pat_" + strings.Repeat("x", 20) + `"}`, "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := apexSelectedApp(t)
			response := apexSelectedReceipt(t, a, tc.output)
			forged := response
			forged.RequestID = "adapter-forged"
			if _, err := a.completeApexResponse(t.Context(), forged, "personal", "selected", 1); !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatal("unretained response was accepted")
			}
			failed := response
			failed.Outcome = adapterprotocol.OutcomeFailed
			if _, err := a.completeApexResponse(t.Context(), failed, "personal", "selected", 1); !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatal("failed response was accepted")
			}
			if _, err := a.completeApexResponse(t.Context(), response, "personal", "selected", 2); !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatal("receipt authorized a different revision")
			}
			originalViews := a.Views
			otherViews, err := view.NewService(a.Store, apexTestSources{}, []string{"personal"})
			if err != nil {
				t.Fatal(err)
			}
			a.Views = otherViews
			if _, err := a.completeApexResponse(t.Context(), response, "personal", "selected", 1); !errors.Is(err, ErrLiveViewUnavailable) {
				t.Fatal("receipt accepted for a different view service")
			}
			a.Views = originalViews
			response.ResultJSON = `{"message":"tampered","patch":{"ops":[{"op":"setTitle","title":"Not the receipt"}]}}`
			result, err := a.completeApexResponse(t.Context(), response, "personal", "selected", 1)
			if (err == nil) != tc.allowed {
				t.Fatalf("unexpected proposal result: %v", err)
			}
			if tc.allowed && (result.Message != tc.message || (result.Proposal != nil) != tc.hasProposal) {
				t.Fatal("message or optional proposal does not match the retained response")
			}
			if tc.hasProposal && (result.Proposal.ModelRequestID != response.RequestID || result.Proposal.Patch.WorkspaceID != "personal" ||
				result.Proposal.Patch.ViewID != "selected" || result.Proposal.Patch.BaseRevision != 1) {
				t.Fatal("proposal lost its selected receipt binding")
			}
			if tc.hasProposal && (len(result.Proposal.Patch.Ops) != 1 || result.Proposal.Patch.Ops[0].Title == nil ||
				*result.Proposal.Patch.Ops[0].Title != "Synthetic title") {
				t.Fatal("proposal used caller-supplied response bytes")
			}
			operator, ok := a.Broker.LiveViewChanges()
			if !ok || (len(operator.Pending()) != 0) != tc.hasProposal {
				t.Fatal("unexpected pending proposal")
			}
			current, err := a.Views.Get("personal", "selected")
			if err != nil || current.Revision != 1 || current.Title != "Original" {
				t.Fatal("proposal changed the view without an operator decision")
			}
		})
	}
}

func TestApexAppRejectsStaleOrRevokedMessageReceipt(t *testing.T) {
	for _, change := range []string{"view changed", "transfer revoked", "cancelled"} {
		t.Run(change, func(t *testing.T) {
			a := apexSelectedApp(t)
			response := apexSelectedReceipt(t, a, `{"message":"No changes needed"}`)
			ctx := t.Context()
			switch change {
			case "view changed":
				title := "Changed"
				if _, err := a.Views.Patch("operator", &view.PatchRequest{WorkspaceID: "personal", ViewID: "selected",
					BaseRevision: 1, Ops: []view.Op{{Op: "setTitle", Title: &title}}}); err != nil {
					t.Fatal(err)
				}
			case "transfer revoked":
				if err := a.Broker.RevokeProcessor("synthetic-scope"); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			}
			if _, err := a.completeApexResponse(ctx, response, "personal", "selected", 1); !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatalf("stale or revoked receipt accepted: %v", err)
			}
		})
	}
}
