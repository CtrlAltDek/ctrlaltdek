//go:build linux

package apexruntime

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
)

type fakeLifecycle struct {
	called, cleaned bool
	cleanupErr      error
	repeat          bool
	actionContext   context.Context
}

type lifecycleFunc func(context.Context, func(context.Context, *net.UnixConn) error) error

func (f lifecycleFunc) RunWithSupervisor(ctx context.Context, action func(context.Context, *net.UnixConn) error) error {
	return f(ctx, action)
}

func (l *fakeLifecycle) RunWithSupervisor(ctx context.Context, action func(context.Context, *net.UnixConn) error) error {
	l.called = true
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
	received := make(chan error, 1)
	go func() {
		files, err := adapterprotocol.ReceiveCapabilities(ctx, childConn.(*net.UnixConn))
		for _, file := range files {
			if file != nil {
				_ = file.Close()
			}
		}
		received <- err
	}()
	actionCtx := ctx
	if l.actionContext != nil {
		actionCtx = l.actionContext
	}
	err = action(actionCtx, parent.(*net.UnixConn))
	if l.repeat {
		_ = action(ctx, parent.(*net.UnixConn))
	}
	_ = parent.Close()
	receiveErr := <-received
	l.cleaned = true
	return errors.Join(err, receiveErr, l.cleanupErr)
}

func TestRuntimeDisabledWithoutSideEffects(t *testing.T) {
	lifecycle := &fakeLifecycle{}
	r := &Runner{lifecycle: lifecycle, exchange: func(context.Context, string, net.Conn, net.Conn, net.Conn, *copilotauth.Manager, *providerproxy.Broker) (adapterprotocol.Response, error) {
		t.Fatal("disabled runtime released data")
		return adapterprotocol.Response{}, nil
	}}
	_, err := r.Run(t.Context(), "synthetic")
	wantErr := ErrDisabled
	if Enabled() {
		wantErr = broker.ErrTransferDenied
	}
	if !errors.Is(err, wantErr) || lifecycle.called {
		t.Fatalf("disabled runtime was started: %v", err)
	}
}

func TestRuntimeHandoffAndCleanupFailures(t *testing.T) {
	failure := errors.New("synthetic failure")
	for _, tc := range []struct {
		name                string
		exchangeErr, endErr error
		repeat              bool
		wantErr             bool
	}{
		{"success", nil, nil, false, false},
		{"exchange", failure, nil, false, true},
		{"cleanup", nil, failure, false, true},
		{"duplicate handoff", nil, nil, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lifecycle := &fakeLifecycle{cleanupErr: tc.endErr, repeat: tc.repeat}
			exchanges := 0
			r := &Runner{lifecycle: lifecycle, credentials: &copilotauth.Manager{}, proxy: &providerproxy.Broker{},
				exchange: func(_ context.Context, prompt string, request, credentials, control net.Conn, _ *copilotauth.Manager, _ *providerproxy.Broker) (adapterprotocol.Response, error) {
					exchanges++
					if prompt != "synthetic" || request == nil || credentials == nil || control == nil ||
						request == credentials || request == control || credentials == control {
						t.Fatal("invalid capability channels")
					}
					return adapterprotocol.Response{Outcome: adapterprotocol.OutcomeCompleted}, tc.exchangeErr
				}}
			resp, err := r.run(t.Context(), "synthetic")
			if (err != nil) != tc.wantErr || exchanges != 1 || !lifecycle.cleaned {
				t.Fatalf("unexpected outcome or teardown: exchanges=%d, error=%v", exchanges, err)
			}
			if tc.wantErr && resp != (adapterprotocol.Response{}) {
				t.Fatal("response returned despite failed handoff or cleanup")
			}
			if !tc.wantErr && resp.Outcome != adapterprotocol.OutcomeCompleted {
				t.Fatal("completed response lost")
			}
		})
	}
}

func TestRuntimeRejectsCanceledAndMissingDependencies(t *testing.T) {
	lifecycle := &fakeLifecycle{}
	r := &Runner{lifecycle: lifecycle, credentials: &copilotauth.Manager{}, proxy: &providerproxy.Broker{},
		exchange: func(context.Context, string, net.Conn, net.Conn, net.Conn, *copilotauth.Manager, *providerproxy.Broker) (adapterprotocol.Response, error) {
			t.Fatal("canceled runtime exchanged")
			return adapterprotocol.Response{}, nil
		}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.run(ctx, "synthetic"); !errors.Is(err, context.Canceled) || lifecycle.called {
		t.Fatalf("canceled runtime started: %v", err)
	}

	var missing *fakeLifecycle
	r.lifecycle = missing
	if _, err := r.run(t.Context(), "synthetic"); err == nil {
		t.Fatal("typed nil lifecycle accepted")
	}
}

func TestRuntimeBoundsLifecycleActionContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	lifecycle := &fakeLifecycle{actionContext: context.Background()}
	canceled := false
	r := &Runner{lifecycle: lifecycle, credentials: &copilotauth.Manager{}, proxy: &providerproxy.Broker{},
		exchange: func(ctx context.Context, _ string, _, _, _ net.Conn, _ *copilotauth.Manager, _ *providerproxy.Broker) (adapterprotocol.Response, error) {
			cancel()
			select {
			case <-ctx.Done():
				canceled = true
			case <-time.After(time.Second):
			}
			return adapterprotocol.Response{}, context.Canceled
		}}
	if _, err := r.run(ctx, "synthetic"); err == nil || !canceled {
		t.Fatal("lifecycle expanded the exchange deadline")
	}
}

func TestRuntimeRejectsLateLifecycleCallback(t *testing.T) {
	var late func(context.Context, *net.UnixConn) error
	lifecycle := lifecycleFunc(func(_ context.Context, action func(context.Context, *net.UnixConn) error) error {
		late = action
		return nil
	})
	r := &Runner{lifecycle: lifecycle, credentials: &copilotauth.Manager{}, proxy: &providerproxy.Broker{},
		exchange: func(context.Context, string, net.Conn, net.Conn, net.Conn, *copilotauth.Manager, *providerproxy.Broker) (adapterprotocol.Response, error) {
			t.Fatal("late lifecycle callback exchanged data")
			return adapterprotocol.Response{}, nil
		}}
	if _, err := r.run(t.Context(), "synthetic"); err == nil || late == nil {
		t.Fatal("incomplete lifecycle accepted")
	}
	if err := late(t.Context(), nil); err == nil {
		t.Fatal("late lifecycle callback accepted")
	}
}

func TestSelectedRuntimeForwardsExactSelectionAndRejectsInvalid(t *testing.T) {
	lifecycle := &fakeLifecycle{}
	calls := 0
	r := &Runner{lifecycle: lifecycle, credentials: &copilotauth.Manager{}, proxy: &providerproxy.Broker{},
		selected: func(_ context.Context, prompt, workspace, viewID string, revision int64, request, credentials, control net.Conn,
			_ *copilotauth.Manager, _ *providerproxy.Broker) (adapterprotocol.Response, error) {
			calls++
			if prompt != "synthetic" || workspace != "personal" || viewID != "selected" || revision != 7 ||
				request == nil || credentials == nil || control == nil {
				t.Fatal("selected exchange did not receive exact inputs")
			}
			return adapterprotocol.Response{Outcome: adapterprotocol.OutcomeCompleted}, nil
		}}
	if Enabled() {
		probe := *r
		probe.lifecycle = &fakeLifecycle{}
		if _, err := probe.RunSelected(t.Context(), "synthetic", "personal", "selected", 7); err != nil {
			t.Fatalf("enabled runtime rejected a valid selected request: %v", err)
		}
		calls = 0
	} else if _, err := r.RunSelected(t.Context(), "synthetic", "personal", "selected", 7); !errors.Is(err, ErrDisabled) || lifecycle.called {
		t.Fatal("selected runtime bypassed the disabled gate")
	}
	for _, selection := range []struct {
		workspace, view string
		revision        int64
	}{{"", "selected", 7}, {"personal", "", 7}, {"personal", "selected", 0}, {"personal", "../bad", 7}} {
		if _, err := r.runSelected(t.Context(), "synthetic", selection.workspace, selection.view, selection.revision); err == nil || lifecycle.called {
			t.Fatal("invalid selection started the lifecycle")
		}
	}
	response, err := r.runSelected(t.Context(), "synthetic", "personal", "selected", 7)
	if err != nil || response.Outcome != adapterprotocol.OutcomeCompleted || calls != 1 || !lifecycle.cleaned {
		t.Fatalf("selected exchange failed: %v", err)
	}
	cleanupErr := errors.New("synthetic cleanup failed")
	failingLifecycle := &fakeLifecycle{cleanupErr: cleanupErr}
	r.lifecycle = failingLifecycle
	response, err = r.runSelected(t.Context(), "synthetic", "personal", "selected", 7)
	if !errors.Is(err, cleanupErr) || response != (adapterprotocol.Response{}) || !failingLifecycle.cleaned {
		t.Fatal("selected response escaped a failed cleanup")
	}
}
