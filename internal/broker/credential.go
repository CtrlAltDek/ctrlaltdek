package broker

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
)

const ModelCredentialOp = "model.credential"

func lockCredentialAuthority(ctx context.Context, tryLock func() bool) error {
	for !tryLock() {
		select {
		case <-ctx.Done():
			return ErrTransferDenied
		case <-time.After(time.Millisecond):
		}
	}
	return nil
}

func (b *Broker) credentialHooks() []string {
	return b.hooks.RequiredFor(ModelCredentialOp, append(b.transferHooks(ModelRequestOp), b.org.RequireHooks[ModelCredentialOp]...))
}

func (a CopilotAutoAdapter) serveCredentials(ctx context.Context, conn net.Conn, req adapterprotocol.Request, manager *copilotauth.Manager) error {
	b := a.transfer.b
	var notifications []func()
	err := copilotauth.ServeBoundHandoff(ctx, conn, req, manager,
		func(ctx context.Context, attempt adapterprotocol.CredentialAttempt) (copilotauth.CredentialSendGuard, error) {
			required := b.credentialHooks()
			hookRequest := hooks.Request{Operation: ModelCredentialOp, Family: string(FamilyInference),
				Destination: b.liveTransfer.Provider, Payload: req.PayloadJSON,
				TargetRevision: fmt.Sprintf("%s:%s:%d", req.RequestID, attempt.Reason, attempt.Sequence)}
			snapshot, err := b.hooks.CheckSnapshot(ctx, required, hookRequest)
			if err != nil {
				return nil, ErrTransferDenied
			}
			return func(ctx context.Context, current adapterprotocol.CredentialAttempt, send func() error) error {
				// Lock order: manager -> dispatch -> broker -> registry -> audit.
				// No external hooks or manager operations run in this guard.
				if err := lockCredentialAuthority(ctx, b.dispatch.TryRLock); err != nil {
					return err
				}
				defer b.dispatch.RUnlock()
				if err := lockCredentialAuthority(ctx, b.mu.TryLock); err != nil {
					return err
				}
				defer b.mu.Unlock()
				g := b.transfers[a.transfer.id]
				cfg := b.liveTransfer
				wait, waiting := b.adapterWaits[req.RequestID]
				if ctx.Err() != nil || b.fault != nil || g == nil || g.Revoked || !g.Terms.Live ||
					g.Releases < 1 || !g.Terms.AllowCredentialHandoff || cfg == nil || !cfg.Consent.AllowCredentialHandoff ||
					!b.permitsLive(g.Terms.Scope) || contains(b.org.DenyOperations, ModelCredentialOp) ||
					digest("processor-terms", g.Terms) != digest("processor-terms", b.liveTerms()) ||
					b.now().Before(g.Terms.IssuedAt) || !b.now().Before(g.Terms.ExpiresAt) ||
					!waiting || wait.grant != g.Terms.Scope.ID ||
					current.RequestID != req.RequestID || current.ProfileID != cfg.ProfileID ||
					current.ProcessorID != g.Terms.Binding.Registration || current.CredentialGeneration != cfg.CredentialGeneration ||
					current.DeadlineUnixMS != req.DeadlineUnixMS ||
					!time.Now().Before(time.UnixMilli(req.DeadlineUnixMS)) ||
					!slices.Equal(required, b.credentialHooks()) {
					return ErrTransferDenied
				}
				return snapshot.GuardSend(ctx, hookRequest, func() error {
					sum := sha256.Sum256([]byte(req.PayloadJSON))
					r := audit.Record{Kind: "model.credential.handoff", Actor: "broker", GrantID: g.Terms.Scope.ID,
						Operation: ModelCredentialOp, Destination: cfg.Provider, Registration: req.ProcessorID,
						AdapterRequestID: req.RequestID, AdapterProfileID: req.ProfileID,
						CredentialGeneration: req.CredentialGeneration, AdapterDeadlineMS: req.DeadlineUnixMS,
						AdapterCredentialSequence: current.Sequence, CredentialExpiresMS: current.ExpiresUnixMS,
						PayloadDigest: fmt.Sprintf("%x", sum), PolicyVersion: b.org.Version,
						Outcome: "unknown", AdapterOutcomeUnconfirmed: true}
					check := write{slot{processorSlot, g.Terms.Scope.ID}, nil}
					notify, err := b.commitLocked(r, check)
					if err != nil {
						return ErrTransferDenied
					}
					notifications = append(notifications, notify)
					sendErr := send()
					if sendErr == nil && ctx.Err() != nil {
						sendErr = ErrTransferDenied
					}
					r.Kind, r.AdapterOutcomeUnconfirmed = "model.credential.outcome", false
					if sendErr == nil {
						r.Outcome = "released"
					}
					notify, err = b.commitLocked(r, check)
					notifications = append(notifications, notify)
					if sendErr != nil || err != nil {
						return ErrTransferDenied
					}
					return nil
				})
			}, nil
		})
	// Manager and authority locks are no longer held when listeners run.
	for _, notify := range notifications {
		notifyAudit(notify)
	}
	return err
}
