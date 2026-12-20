//go:build linux && cad_synthetic_apex

package apexruntime

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

type emptyItems struct{}

func (emptyItems) Item(string, string) (source.Item, bool) { return source.Item{}, false }
func (emptyItems) Descriptor(string) (source.Descriptor, bool) {
	return source.Descriptor{}, false
}
func (emptyItems) Snapshot() ([]source.Descriptor, []source.State, map[string][]source.Item) {
	return nil, nil, nil
}

type syntheticBrokerLifecycle struct {
	cleaned bool
	denied  chan struct{}
}

func (l *syntheticBrokerLifecycle) RunWithSupervisor(ctx context.Context, action func(context.Context, *net.UnixConn) error) error {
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
		done <- adapterprotocol.ServeOne(ctx, channels[0], func(ctx context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			client, err := adapterprotocol.NewCredentialClient(ctx, channels[1], req)
			if err != nil {
				return adapterprotocol.Response{}, err
			}
			token, _, err := client.Get("github.com", "initial")
			_ = client.Close()
			if err != nil || token != adapterprotocol.SyntheticCredential {
				return adapterprotocol.Response{}, errors.New("synthetic credential unavailable")
			}
			proxy, err := providerproxy.NewControlClient(channels[2].(*net.UnixConn))
			if err != nil {
				return adapterprotocol.Response{}, err
			}
			stream, err := proxy.Dial(ctx, "api.github.com:443")
			if stream != nil {
				_ = stream.Close()
				return adapterprotocol.Response{}, errors.New("unexpected synthetic tunnel")
			}
			if err == nil {
				return adapterprotocol.Response{}, errors.New("egress denial unavailable")
			}
			close(l.denied)
			return adapterprotocol.Response{}, errors.New("disconnected synthetic outcome")
		})
	}()
	err = action(ctx, parent.(*net.UnixConn))
	_ = parent.Close()
	peerErr := <-done
	l.cleaned = true
	if peerErr == nil {
		return errors.New("synthetic peer unexpectedly completed")
	}
	return err
}

func TestRuntimeUsesProductBrokerAndSyntheticDenyProxy(t *testing.T) {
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
	b, err := broker.New(broker.Config{
		Org:   broker.OrgPolicy{Version: 1, Processors: map[string]source.Classification{"synthetic-copilot": source.Internal}},
		Hooks: hooks.NewRegistry(), Items: emptyItems{}, Persist: storage, Audit: log,
		LiveTransfer: &broker.LiveTransferConfig{
			Installation: "apex-synthetic-install", ControlClient: "synthetic-control",
			ProfileID: "apex-synthetic-profile", CredentialGeneration: generation,
			Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto,
			Processor: broker.LiveProcessorIdentity{Registration: "synthetic-copilot", Provider: broker.CopilotProvider,
				Host: "synthetic-host", Client: "synthetic-client", Principal: "synthetic-operator",
				Account: "synthetic-account", Workspace: "synthetic-workspace", TrustProfile: "synthetic-trust",
				HandlingPolicy: "synthetic-only", Evidence: "operator-asserted"},
			Scope: broker.TransferScope{ID: "synthetic-apex-grant", Operation: broker.ModelRequestOp,
				Workspaces: []string{"synthetic-workspace"}, Ceiling: source.Internal, TTL: time.Hour,
				MaxItems: 100, MaxFields: 2048,
				Fields: []string{"protocolVersion", "provider", "modelPolicy", "parameters", "parameters.maxOutputBytes",
					"prompt", "responseFormat", "workspaceId", "sources", "items", "count"}},
			Consent: broker.LiveTransferConsent{ID: "synthetic-apex-consent", ApprovedBy: string(profile.LocalOperator),
				Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto, Purpose: "disconnected synthetic test",
				ApprovedAt: time.Now().UTC(), AllowUnknownDownstream: true, AcceptOpaqueNativeTraffic: true,
				AllowCredentialHandoff: true},
			MaxOutputBytes: 1024, MaxReleases: 1,
		},
	})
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
	lifecycle := &syntheticBrokerLifecycle{denied: make(chan struct{})}
	r := New(lifecycle, adapter, manager, proxy)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	const prompt = "Disconnected synthetic lifecycle test."
	if _, err := r.run(ctx, prompt); !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
		t.Fatalf("synthetic outcome should remain unknown: %v", err)
	}
	select {
	case <-lifecycle.denied:
	case <-ctx.Done():
		t.Fatal("synthetic peer did not observe egress denial")
	}
	if !lifecycle.cleaned {
		t.Fatal("lifecycle did not finish")
	}
	var transfer, credential, outcome *audit.Record
	records := log.List(100)
	for i := range records {
		r := &records[i]
		if strings.Contains(fmt.Sprintf("%+v", *r), adapterprotocol.SyntheticCredential) ||
			strings.Contains(fmt.Sprintf("%+v", *r), prompt) {
			t.Fatal("synthetic data leaked to audit")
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
		transfer.AdapterRequestID != credential.AdapterRequestID || transfer.AdapterRequestID != outcome.AdapterRequestID {
		t.Fatal("broker transfer, credential and outcome evidence is missing or uncorrelated")
	}
	if err := log.Verify(); err != nil {
		t.Fatal(err)
	}
}
