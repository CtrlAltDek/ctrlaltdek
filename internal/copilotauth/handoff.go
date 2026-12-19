package copilotauth

import (
	"context"
	"net"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
)

// ServeSyntheticHandoff is an experimental broker-side fixture, not a vault
// integration. The broker supplies the trusted request, current generation,
// and a policy check that is called again for every delivery.
func ServeSyntheticHandoff(ctx context.Context, conn net.Conn, request adapterprotocol.Request, generation string, authorize func(context.Context, adapterprotocol.CredentialAttempt) error) error {
	return adapterprotocol.ServeSyntheticCredentials(ctx, conn, request, generation, authorize)
}
