package copilotauth

import (
	"context"
	"net"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
)

type CredentialSendGuard func(context.Context, adapterprotocol.CredentialAttempt, func() error) error
type CredentialPrepare func(context.Context, adapterprotocol.CredentialAttempt) (CredentialSendGuard, error)

// ServeSyntheticHandoff is an experimental broker-side fixture, not a vault
// integration. The broker supplies the trusted request, current generation,
// and a policy check that is called again for every delivery.
func ServeSyntheticHandoff(ctx context.Context, conn net.Conn, request adapterprotocol.Request, generation string, authorize func(context.Context, adapterprotocol.CredentialAttempt) error) error {
	return adapterprotocol.ServeSyntheticCredentials(ctx, conn, request, generation, authorize)
}

// ServeBoundHandoff releases a current vault generation through a dedicated
// channel. prepare runs external checks outside manager locks and returns a
// narrow send guard. The guard runs under same-binding manager serialization;
// it must recheck authority and hook registration, and never invoke external
// hooks, manager methods or callbacks other than the synchronous send.
func ServeBoundHandoff(ctx context.Context, conn net.Conn, request adapterprotocol.Request, manager *Manager, prepare CredentialPrepare) error {
	if manager == nil || prepare == nil || request.ProfileID != manager.binding.Profile {
		if conn != nil {
			_ = conn.Close()
		}
		return ErrInvalid
	}
	return adapterprotocol.ServeCredentials(ctx, conn, request, request.CredentialGeneration,
		func(ctx context.Context, attempt adapterprotocol.CredentialAttempt, send func([]byte, time.Time) error) error {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			guard, err := prepare(ctx, attempt)
			if err != nil || guard == nil || ctx.Err() != nil {
				return ErrUnavailable
			}
			err = manager.WithBoundAccess(ctx, attempt.CredentialGeneration, func(secret Secret, expires time.Time) error {
				if limit := time.Now().Add(23 * time.Hour); expires.After(limit) {
					expires = limit
				}
				attempt.ExpiresUnixMS = expires.UnixMilli()
				return guard(ctx, attempt, func() error { return send(secret, expires) })
			})
			if ctx.Err() != nil {
				return ErrUnavailable
			}
			return err
		})
}
