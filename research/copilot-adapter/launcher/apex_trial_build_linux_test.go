//go:build linux && cad_apex_experimental_trial

package launcher

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestExperimentalTrialBuildRequiresManagedLifecycle(t *testing.T) {
	var lifecycle *ApexManagedLifecycle
	err := lifecycle.RunWithSupervisor(t.Context(), func(context.Context, *net.UnixConn) error { return nil })
	if err == nil || errors.Is(err, ErrApexLiveDisabled) {
		t.Fatalf("missing managed lifecycle was not rejected by trial path: %v", err)
	}
}
