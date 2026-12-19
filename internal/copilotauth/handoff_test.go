package copilotauth

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
)

func TestSyntheticHandoffUsesTrustedBrokerGeneration(t *testing.T) {
	req := adapterprotocol.Request{Version: adapterprotocol.Version, RequestID: "request-12345678",
		ProfileID: "profile-123", ProcessorID: "processor-123", CredentialGeneration: "generation-123",
		DeadlineUnixMS: time.Now().Add(time.Minute).UnixMilli(), ModelPolicy: adapterprotocol.ModelFixed,
		ModelID: "synthetic", UnknownProcessorPolicy: adapterprotocol.DenyUnknownProcessor,
		PayloadJSON: `{}`, MaxOutputBytes: 16}
	broker, peer := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeSyntheticHandoff(t.Context(), broker, req, "generation-other", func(context.Context, adapterprotocol.CredentialAttempt) error {
			t.Error("authorization called for a stale generation")
			return nil
		})
	}()
	defer peer.Close()
	if err := <-done; err == nil {
		t.Fatal("mismatched generation accepted")
	}
}
