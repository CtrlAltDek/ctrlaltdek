//go:build linux && amd64 && !cad_apex_experimental_trial

package apexruntime

import (
	"context"
	"net"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
)

func TestNormalBuildRunsConfiguredInference(t *testing.T) {
	lifecycle := &fakeLifecycle{}
	exchanges := 0
	r := &Runner{lifecycle: lifecycle, credentials: &copilotauth.Manager{}, proxy: &providerproxy.Broker{},
		exchange: func(_ context.Context, prompt string, request, credentials, control net.Conn,
			_ *copilotauth.Manager, _ *providerproxy.Broker) (adapterprotocol.Response, error) {
			exchanges++
			if prompt != "synthetic" || request == nil || credentials == nil || control == nil {
				t.Fatal("normal build lost its bounded capability channels")
			}
			return adapterprotocol.Response{Outcome: adapterprotocol.OutcomeCompleted}, nil
		}}
	result, err := r.Run(t.Context(), "synthetic")
	if err != nil || result.Outcome != adapterprotocol.OutcomeCompleted || exchanges != 1 || !lifecycle.cleaned {
		t.Fatalf("normal build did not run and clean up configured inference: %v exchanges=%d", err, exchanges)
	}
}
