//go:build linux && !cad_synthetic_apex

package launcher

import (
	"os"
	"testing"
)

func TestApexSystemdManagedSyntheticRuntime(t *testing.T) {
	if os.Getenv("CAD_APEX_MANAGED_SYNTHETIC_RUNTIME") != "1" {
		t.Skip("disconnected actual-runtime integration is blocked")
	}
	t.Fatal("rebuild with -tags cad_synthetic_apex for the disconnected synthetic-only test")
}
