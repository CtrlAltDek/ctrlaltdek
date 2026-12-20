package broker_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
)

func TestFailedDurableProcessorRevocationCancelsAdapterWait(t *testing.T) {
	cfg := adapterConfig()
	cfg.LiveTransfer.MaxReleases = 2
	cfg.Persist.(*memPolicy).fail = func(r audit.Record) error {
		if r.Kind == "processor.revoked" {
			return errUnavailable
		}
		return nil
	}
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	client, peer := net.Pipe()
	received, finish := make(chan struct{}), make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		serverDone <- adapterprotocol.ServeOne(ctx, peer, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			close(received)
			<-finish
			return correlated(req), nil
		})
	}()
	result := make(chan error, 1)
	go func() {
		_, err := a.Exchange(ctx, "Synthetic failed revocation.", client)
		result <- err
	}()
	<-received
	if err := b.RevokeProcessor(cfg.LiveTransfer.Scope.ID); !errors.Is(err, errUnavailable) {
		t.Errorf("durable revocation failure lost: %v", err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
			t.Errorf("faulted adapter returned a definite outcome: %v", err)
		}
	case <-time.After(300 * time.Millisecond):
		t.Error("failed durable revocation did not cancel in-flight adapter wait")
		cancel()
		<-result
	}
	close(finish)
	<-serverDone
	if _, ok := b.CopilotAutoTransfer(); ok {
		t.Fatal("faulted broker retained further transfer authority")
	}
}
