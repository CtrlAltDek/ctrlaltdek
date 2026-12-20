//go:build linux && cad_synthetic_apex

package launcher

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"strings"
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
)

const syntheticPrompt = "Disconnected synthetic lifecycle test."
const syntheticGuardHash = "34afa9087013a0d104dcf56d86ace869a9d3f4ef3151d0052e55eb2a27746da2"

type emptyApexItems struct{}

func (emptyApexItems) Item(string, string) (source.Item, bool) { return source.Item{}, false }
func (emptyApexItems) Descriptor(string) (source.Descriptor, bool) {
	return source.Descriptor{}, false
}
func (emptyApexItems) Snapshot() ([]source.Descriptor, []source.State, map[string][]source.Item) {
	return nil, nil, nil
}

func syntheticBroker(t *testing.T) (broker.CopilotAutoAdapter, *copilotauth.Manager, *audit.Log) {
	t.Helper()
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
	t.Cleanup(func() { _ = storage.Close() })
	log, err := audit.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	cfg := broker.Config{
		Org:   broker.OrgPolicy{Version: 1, Processors: map[string]source.Classification{"synthetic-copilot": source.Internal}},
		Hooks: hooks.NewRegistry(), Items: emptyApexItems{}, Persist: storage, Audit: log,
		LiveTransfer: &broker.LiveTransferConfig{
			Installation: "apex-synthetic-install", ControlClient: "synthetic-control",
			ProfileID: "apex-synthetic-profile", CredentialGeneration: generation,
			Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto,
			Processor: broker.LiveProcessorIdentity{
				Registration: "synthetic-copilot", Provider: broker.CopilotProvider, Host: "synthetic-host",
				Client: "synthetic-client", Principal: "synthetic-operator", Account: "synthetic-account",
				Workspace: "synthetic-workspace", TrustProfile: "synthetic-trust", HandlingPolicy: "synthetic-only",
				Evidence: "operator-asserted",
			},
			Scope: broker.TransferScope{
				ID: "synthetic-apex-grant", Operation: broker.ModelRequestOp,
				Workspaces: []string{"synthetic-workspace"}, Ceiling: source.Internal, TTL: time.Hour,
				MaxItems: 100, MaxFields: 2048,
				Fields: []string{"protocolVersion", "provider", "modelPolicy", "parameters", "parameters.maxOutputBytes",
					"prompt", "responseFormat", "workspaceId", "sources", "items", "count"},
			},
			Consent: broker.LiveTransferConsent{
				ID: "synthetic-apex-consent", ApprovedBy: string(profile.LocalOperator), Provider: broker.CopilotProvider,
				ModelPolicy: broker.ModelPolicyAuto, Purpose: "disconnected synthetic test",
				ApprovedAt: time.Now().UTC(), AllowUnknownDownstream: true, AcceptOpaqueNativeTraffic: true,
				AllowCredentialHandoff: true,
			},
			MaxOutputBytes: 1024, MaxReleases: 1,
		},
	}
	b, err := broker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	adapter, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("synthetic broker authority unavailable")
	}
	return adapter, manager, log
}

func syntheticRejectingProxy(t *testing.T) *providerproxy.Broker {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, err := providerproxy.New(providerproxy.Config{
		ProxyURL: "https://127.0.0.1:" + port, ProxyAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		ProxyRoots: pool, AllowedDestinations: []string{"example.com:443"}, ProxyEnforcesPublicDestinations: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func validateSyntheticGuard(manifest []RootFile) error {
	for _, file := range manifest {
		if file.Path == "opt/ctrlaltdek/exec-guard" && file.Executable && file.SHA256 == syntheticGuardHash {
			return nil
		}
	}
	return errors.New("approved synthetic loopback guard missing or mismatched")
}

func TestApexSyntheticGuardAndNetworkProfile(t *testing.T) {
	guard := RootFile{Path: "opt/ctrlaltdek/exec-guard", SHA256: syntheticGuardHash, Executable: true}
	if err := validateSyntheticGuard([]RootFile{guard}); err != nil {
		t.Fatal(err)
	}
	guard.SHA256 = strings.Repeat("0", 64)
	if err := validateSyntheticGuard([]RootFile{guard}); err == nil {
		t.Fatal("mismatched execution guard accepted")
	}
	unit := testApexSystemdUnit()
	unit.cfg.syntheticLoopback = true
	args := strings.Join(unit.startArgs(), "\n")
	for _, required := range []string{"--property=PrivateNetwork=yes", "--property=RestrictNamespaces=yes",
		"--property=RestrictAddressFamilies=AF_UNIX AF_INET", "--property=CapabilityBoundingSet=",
		"/run/ctrlaltdek:rw,nosuid,nodev,noexec,size=64M,mode=0777"} {
		if !strings.Contains(args, required) {
			t.Fatalf("synthetic unit missing %s", required)
		}
	}
}

func TestApexSyntheticProxyRejectsAllowedSentinel(t *testing.T) {
	proxy := syntheticRejectingProxy(t)
	brokerSide, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := proxy.Serve(ctx, brokerSide, "example.com:443"); !errors.Is(err, providerproxy.ErrProxyRejected) {
		t.Fatalf("local proxy did not reject allowed sentinel: %v", err)
	}
}

func TestApexSyntheticBrokerAndDenyProxy(t *testing.T) {
	adapter, manager, log := syntheticBroker(t)
	proxy := syntheticRejectingProxy(t)
	req, reqChild, err := adapterprotocol.NewPrivateSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	cred, credChild, err := adapterprotocol.NewPrivateSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	control, controlChild, err := adapterprotocol.NewPrivateSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer reqChild.Close()
	defer credChild.Close()
	defer controlChild.Close()
	peerReq, err := net.FileConn(reqChild)
	if err != nil {
		t.Fatal(err)
	}
	peerCred, err := net.FileConn(credChild)
	if err != nil {
		t.Fatal(err)
	}
	peerControl, err := net.FileConn(controlChild)
	if err != nil {
		t.Fatal(err)
	}
	_ = reqChild.Close()
	_ = credChild.Close()
	_ = controlChild.Close()
	defer peerControl.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server := make(chan error, 1)
	denied := make(chan struct{})
	go func() {
		server <- adapterprotocol.ServeOne(ctx, peerReq, func(ctx context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			c, err := adapterprotocol.NewCredentialClient(ctx, peerCred, req)
			if err != nil {
				return adapterprotocol.Response{}, err
			}
			if token, _, err := c.Get("github.com", "initial"); err != nil || token != adapterprotocol.SyntheticCredential {
				return adapterprotocol.Response{}, errors.New("synthetic credential unavailable")
			}
			_ = c.Close()
			ticker := time.NewTicker(time.Millisecond)
			defer ticker.Stop()
			for {
				released := false
				for _, record := range log.List(100) {
					released = released || record.Kind == "model.credential.outcome" && record.Outcome == "released"
				}
				if released {
					break
				}
				select {
				case <-ctx.Done():
					return adapterprotocol.Response{}, errors.New("synthetic credential audit unavailable")
				case <-ticker.C:
				}
			}
			p, err := providerproxy.NewControlClient(peerControl.(*net.UnixConn))
			if err != nil {
				return adapterprotocol.Response{}, err
			}
			stream, err := p.Dial(ctx, "api.github.com:443")
			if stream != nil {
				_ = stream.Close()
				return adapterprotocol.Response{}, errors.New("unexpected synthetic tunnel")
			}
			if err == nil {
				return adapterprotocol.Response{}, errors.New("synthetic egress denial missing")
			}
			close(denied)
			return adapterprotocol.Response{}, errors.New("intentional disconnected outcome")
		})
	}()
	_, err = adapter.ExchangeWithManagedEgress(ctx, syntheticPrompt, req, cred, control, manager, proxy)
	if !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
		t.Fatalf("denied managed exchange: %v", err)
	}
	select {
	case <-denied:
	case <-ctx.Done():
		t.Fatal("synthetic peer did not observe broker egress denial")
	}
	if err := <-server; err == nil {
		t.Fatal("denied synthetic peer unexpectedly completed")
	}
	checkSyntheticAudit(t, log)
}

func checkSyntheticAudit(t *testing.T, log *audit.Log) {
	t.Helper()
	records := log.List(100)
	var transfer, credential, outcome *audit.Record
	for i := range records {
		r := &records[i]
		if strings.Contains(fmt.Sprintf("%+v", *r), adapterprotocol.SyntheticCredential) ||
			strings.Contains(fmt.Sprintf("%+v", *r), syntheticPrompt) {
			t.Fatal("synthetic credential or payload leaked to audit")
		}
		switch r.Kind {
		case "model.transfer":
			transfer = r
		case "model.credential.outcome":
			credential = r
		case "model.adapter.outcome":
			outcome = r
		}
	}
	if transfer == nil || credential == nil || outcome == nil || credential.Outcome != "released" ||
		outcome.Outcome != "unknown" || transfer.AdapterRequestID == "" ||
		transfer.AdapterRequestID != credential.AdapterRequestID || transfer.AdapterRequestID != outcome.AdapterRequestID ||
		transfer.CredentialGeneration != credential.CredentialGeneration ||
		transfer.AdapterProfileID != credential.AdapterProfileID ||
		!transfer.AdapterOutcomeUnconfirmed || transfer.PayloadDigest == "" ||
		transfer.PayloadDigest != credential.PayloadDigest ||
		transfer.Seq >= credential.Seq || credential.Seq >= outcome.Seq {
		t.Fatal("missing or uncorrelated broker transfer, credential or unknown-outcome evidence")
	}
	if err := log.Verify(); err != nil {
		t.Fatal(err)
	}
}

func logSyntheticSupervisorStatus(t *testing.T, control *net.UnixConn) {
	t.Helper()
	if err := control.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Log("synthetic supervisor status unavailable")
		return
	}
	var status [1]byte
	if _, err := io.ReadFull(control, status[:]); err != nil {
		t.Log("synthetic supervisor status unavailable")
		return
	}
	labels := map[byte]string{
		adapterprotocol.SupervisorStatusHandshake:    "capability-handshake",
		adapterprotocol.SupervisorStatusSpawn:        "adapter-spawn",
		adapterprotocol.SupervisorStatusChannels:     "adapter-channels",
		adapterprotocol.SupervisorStatusProxy:        "adapter-proxy-setup",
		adapterprotocol.SupervisorStatusExchange:     "adapter-exchange",
		adapterprotocol.SupervisorStatusRuntime:      "runtime-start",
		adapterprotocol.SupervisorStatusSession:      "session-create",
		adapterprotocol.AdapterExitGuardOpen:         "guard-open",
		adapterprotocol.AdapterExitGuardClose:        "guard-close",
		adapterprotocol.AdapterExitGuardLimit:        "guard-limit",
		adapterprotocol.AdapterExitGuardFilter:       "guard-filter",
		adapterprotocol.AdapterExitGuardExec:         "guard-exec",
		adapterprotocol.AdapterExitRuntimePath:       "runtime-path",
		adapterprotocol.AdapterExitRuntimePermission: "runtime-permission",
		adapterprotocol.AdapterExitRuntimeCancelled:  "runtime-cancelled",
		adapterprotocol.AdapterExitRuntimeProtocol:   "runtime-protocol",
		adapterprotocol.AdapterExitRuntimeOption:     "runtime-option",
		adapterprotocol.AdapterExitRuntimeProcess:    "runtime-process",
		adapterprotocol.SupervisorStatusOther:        "adapter-other",
		adapterprotocol.SupervisorStatusExited:       "adapter-exited",
	}
	label, ok := labels[status[0]]
	if !ok {
		label = "invalid"
	}
	t.Logf("synthetic supervisor advisory status: %s", label)
}

func TestApexSystemdManagedSyntheticRuntime(t *testing.T) {
	if os.Getenv("CAD_APEX_MANAGED_SYNTHETIC_RUNTIME") != "1" {
		t.Skip("requires separately approved disconnected Apex target")
	}
	if runtime.GOARCH != "amd64" || os.Geteuid() == 0 {
		t.Fatal("an unprivileged Linux AMD64 operator is required")
	}
	manifest, err := readManagedManifest(os.Getenv("CAD_APEX_MANIFEST"), os.Getenv("CAD_APEX_MANIFEST_SHA256"))
	if err != nil {
		t.Fatal(err)
	}
	if err := validateManagedManifest(manifest, os.Getenv("CAD_APEX_BOOTSTRAP_SHA256"),
		os.Getenv("CAD_APEX_SUPERVISOR_SHA256"), os.Getenv("CAD_APEX_ADAPTER_SHA256")); err != nil {
		t.Fatal(err)
	}
	if err := validateSyntheticGuard(manifest); err != nil {
		t.Fatal(err)
	}
	limits := Limits{MemoryBytes: 2 << 30, CPUQuotaUS: 100000, CPUPeriodUS: 100000, PIDs: 128}
	cfg := ApexSystemdConfig{SystemdRun: os.Getenv("CAD_APEX_SYSTEMD_RUN"), Systemctl: os.Getenv("CAD_APEX_SYSTEMCTL"),
		SocketDir: os.Getenv("CAD_APEX_SOCKET_DIR"), Root: os.Getenv("CAD_APEX_ROOT"),
		Manifest: manifest, Limits: limits, Runtime: 55 * time.Second, syntheticLoopback: true}
	unit, err := NewApexSystemdUnit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer unit.Close()
	closeSudo, err := configureApexSyntheticSudo(unit, os.Getenv("CAD_APEX_MANAGED_SUDO"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeSudo()
	t.Logf("reserved unit: %s; retain this name for investigation on unknown outcome", unit.Name())
	adapter, manager, log := syntheticBroker(t)
	proxy := syntheticRejectingProxy(t)
	ctx, cancel := context.WithTimeout(t.Context(), 65*time.Second)
	defer cancel()
	checks := defaultApexChecks()
	if enabled := os.Getenv("CAD_APEX_INSPECTION_SUDO"); enabled != "" {
		inspector, err := configureSyntheticSudoInspection(unit, enabled,
			os.Getenv("CAD_APEX_INSPECTOR"), os.Getenv("CAD_APEX_INSPECTOR_SHA256"),
			os.Getenv("CAD_APEX_MANIFEST"), os.Getenv("CAD_APEX_MANIFEST_SHA256"))
		if err != nil {
			t.Fatal(err)
		}
		defer inspector.Close()
		checks = inspector.checks(ctx)
		unit.ops.check = func(ctx context.Context, process ApexUnitProcess, config ApexSystemdConfig) error {
			return runApexChecks(ctx, process, ApexLifecycleConfig{
				Root: config.Root, Manifest: config.Manifest, Limits: config.Limits,
			}, inspector.checks(ctx))
		}
	}
	lifecycleConfig := ApexLifecycleConfig{
		Root: cfg.Root, Manifest: manifest, Limits: limits, StartupTimeout: 50 * time.Second, CleanupTimeout: 10 * time.Second,
	}
	err = runApexLifecycleAction(ctx, unit, lifecycleConfig, checks, func(ctx context.Context, process ApexUnitProcess) error {
		ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		var peers [3]net.Conn
		var files [3]*os.File
		for i := range peers {
			var err error
			peers[i], files[i], err = adapterprotocol.NewPrivateSocketPair()
			if err != nil {
				return err
			}
			defer peers[i].Close()
			defer files[i].Close()
		}
		inspection, err := checks.inspect(process, lifecycleConfig)
		if err != nil {
			return err
		}
		if inspection == nil {
			return errors.New("supervisor inspection unavailable")
		}
		defer inspection.Close()
		if err := checks.peer(process.Control, inspection); err != nil {
			return err
		}
		if err := inspection.Check(); err != nil {
			return err
		}
		if err := checks.peer(process.Control, inspection); err != nil {
			return err
		}
		if err := adapterprotocol.SendCapabilities(ctx, process.Control, files); err != nil {
			return err
		}
		for _, file := range files {
			_ = file.Close()
		}
		resp, err := adapter.ExchangeWithManagedEgress(ctx, syntheticPrompt, peers[0], peers[1], peers[2], manager, proxy)
		logSyntheticSupervisorStatus(t, process.Control)
		if err == nil && resp.Outcome == adapterprotocol.OutcomeCompleted {
			return errors.New("unexpected completed provider turn")
		}
		if err != nil && !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
			return fmt.Errorf("synthetic broker exchange: %w", err)
		}
		return nil
	})
	var transfer, credentialHandoff, credentialReleased, credentialUnknown, outcomeUnknown bool
	for _, record := range log.List(100) {
		transfer = transfer || record.Kind == "model.transfer"
		credentialHandoff = credentialHandoff || record.Kind == "model.credential.handoff"
		credentialReleased = credentialReleased || (record.Kind == "model.credential.outcome" && record.Outcome == "released")
		credentialUnknown = credentialUnknown || (record.Kind == "model.credential.outcome" && record.Outcome == "unknown")
		outcomeUnknown = outcomeUnknown || (record.Kind == "model.adapter.outcome" && record.Outcome == "unknown")
	}
	t.Logf("synthetic audit indicators (not correlation proof): transfer=%t credential-handoff=%t credential-released=%t credential-unknown=%t adapter-unknown=%t",
		transfer, credentialHandoff, credentialReleased, credentialUnknown, outcomeUnknown)
	if err != nil {
		t.Fatalf("synthetic runtime or cleanup failed: %v", err)
	}
	checkSyntheticAudit(t, log)
	t.Log("synthetic disconnected broker/runtime lifecycle only; no provider inference")
}
