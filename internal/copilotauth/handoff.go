package copilotauth

import (
	"context"
	"net"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
)

// ServeSyntheticHandoff is an experimental broker-side fixture, not a vault
// integration. The broker supplies the trusted request, current generation,
// and a policy check that is called again for every delivery.
func ServeSyntheticHandoff(ctx context.Context, conn net.Conn, request adapterprotocol.Request, generation string, authorize func(context.Context, adapterprotocol.CredentialAttempt) error) error {
	return adapterprotocol.ServeSyntheticCredentials(ctx, conn, request, generation, authorize)
}

// ServeBoundHandoff releases a current vault generation through a dedicated
// channel. authorize must recheck current broker authority and serialize
// revocation with release; neither the channel nor this manager grants it.
func ServeBoundHandoff(ctx context.Context, conn net.Conn, request adapterprotocol.Request, manager *Manager, authorize func(context.Context, adapterprotocol.CredentialAttempt, func() error) error) error {
	if manager == nil || authorize == nil || request.ProfileID != manager.binding.Profile {
		if conn != nil {
			_ = conn.Close()
		}
		return ErrInvalid
	}
	return adapterprotocol.ServeCredentials(ctx, conn, request, request.CredentialGeneration,
		func(ctx context.Context, attempt adapterprotocol.CredentialAttempt, send func([]byte, time.Time) error) error {
			return manager.WithBoundAccess(ctx, attempt.CredentialGeneration, func(secret Secret, expires time.Time) error {
				attempt.ExpiresUnixMS = expires.UnixMilli()
				return authorize(ctx, attempt, func() error { return send(secret, expires) })
			})
		})
}
