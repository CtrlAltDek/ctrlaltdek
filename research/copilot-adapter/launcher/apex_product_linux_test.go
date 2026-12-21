//go:build linux

package launcher

import (
	"context"
	"errors"
	"net"
	"strings"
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

type handoffInspection struct {
	calls *[]string
	err   error
}

func (i *handoffInspection) Check() error {
	*i.calls = append(*i.calls, "check")
	return i.err
}

func (i *handoffInspection) Close() error {
	*i.calls = append(*i.calls, "close")
	return nil
}

func TestApexProductRechecksBeforeHandoff(t *testing.T) {
	for _, fail := range []bool{false, true} {
		var calls []string
		var checkErr error
		if fail {
			checkErr = errors.New("inspection failed")
		}
		checks := apexLifecycleChecks{
			inspect: func(ApexUnitProcess, ApexLifecycleConfig) (apexInspection, error) {
				calls = append(calls, "inspect")
				return &handoffInspection{calls: &calls, err: checkErr}, nil
			},
			peer: func(*net.UnixConn, apexInspection) error {
				calls = append(calls, "peer")
				return nil
			},
		}
		err := runApexVerifiedAction(t.Context(), ApexUnitProcess{}, ApexLifecycleConfig{}, checks,
			func(context.Context, *net.UnixConn) error {
				calls = append(calls, "handoff")
				return nil
			})
		want := "inspect,peer,check,peer,handoff,close"
		if fail {
			want = "inspect,peer,check,close"
		}
		if (err != nil) != fail || strings.Join(calls, ",") != want {
			t.Fatalf("handoff order %v: %v", calls, err)
		}
	}
}
