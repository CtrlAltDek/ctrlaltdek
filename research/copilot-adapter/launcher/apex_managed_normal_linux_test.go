//go:build linux && amd64 && !cad_apex_experimental_trial

package launcher

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestNormalBuildManagedHandoffEnforcesConfiguration(t *testing.T) {
	lifecycle := &ApexManagedLifecycle{}
	called := false
	err := lifecycle.RunWithSupervisor(t.Context(), func(context.Context, *net.UnixConn) error {
		called = true
		return nil
	})
	if err == nil || errors.Is(err, ErrApexLiveDisabled) || called {
		t.Fatalf("normal managed path must validate configuration, not require an experimental build: %v", err)
	}
}
