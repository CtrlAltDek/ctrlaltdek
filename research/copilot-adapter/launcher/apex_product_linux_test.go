//go:build linux

package launcher

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/apexruntime"
)

var _ apexruntime.Lifecycle = (*ApexSystemdUnit)(nil)

func TestApexProductHandoffRemainsDisabled(t *testing.T) {
	u := testApexSystemdUnit()
	u.ops.run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("disabled product path called the manager")
		return "", nil
	}
	err := u.RunWithSupervisor(t.Context(), func(context.Context, *net.UnixConn) error {
		t.Fatal("disabled product path handed off capabilities")
		return nil
	})
	if !errors.Is(err, ErrApexLiveDisabled) || u.attempted {
		t.Fatalf("disabled Apex product path started: %v", err)
	}
}
