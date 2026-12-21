//go:build linux

package copilotauth

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

// OperatorCredentials manages an explicitly selected trial token in the
// native Linux credential store. It does not enable provider inference.
type OperatorCredentials struct {
	mu        managerMutex
	id        profile.Identity
	vault     *vault.OS
	selection *TrialSelection
	audit     *audit.Log
	route     func(context.Context) (http.RoundTripper, error)
}

func NewOperatorCredentials(id profile.Identity, storage *store.Store, log *audit.Log) (*OperatorCredentials, error) {
	if storage == nil || storage.Mode != store.Disk || storage.Dir == "" {
		return nil, ErrInvalid
	}
	selection, err := NewTrialSelection(id, storage, log)
	if err != nil {
		return nil, err
	}
	native, err := vault.NewLinuxCopilotOS(storage.Dir, string(id.Installation), string(id.Profile))
	if err != nil {
		return nil, err
	}
	return &OperatorCredentials{id: id, vault: native, selection: selection, audit: log, route: DirectIdentityRoute}, nil
}

type unavailableIdentityRoute struct{}

func (unavailableIdentityRoute) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, ErrUnavailable
}

func (o *OperatorCredentials) manager(subject string, route http.RoundTripper, read func(context.Context) (Secret, time.Time, error)) (*Manager, error) {
	provider, err := NewGitHubFineGrainedProvider(subject, route, true, read)
	if err != nil {
		return nil, err
	}
	return New(o.vault, provider, Binding{
		Installation: string(o.id.Installation), Profile: string(o.id.Profile),
		ClientID: FineGrainedClientID, Subject: subject,
	})
}

func noToken(context.Context) (Secret, time.Time, error) {
	return nil, time.Time{}, ErrUnavailable
}

// Provision consumes token and clears its buffer. GitHub provides identity
// and expiration; permissions remain an explicit operator assertion.
func (o *OperatorCredentials) Provision(ctx context.Context, token []byte, accepted bool) error {
	defer clear(token)
	if o == nil || ctx == nil || ctx.Err() != nil || !accepted ||
		!strings.HasPrefix(string(token), "github_pat_") || !opaque(string(token), 8192) {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := o.mu.Lock(ctx); err != nil {
		return err
	}
	defer o.mu.Unlock()
	route, err := o.route(ctx)
	if err != nil {
		return &ProvisionError{Stage: ProvisionRoute, Cause: err}
	}
	subject, headers, err := githubIdentityDetails(ctx, route, Secret(token))
	if err != nil {
		return &ProvisionError{Stage: ProvisionIdentity, Cause: err}
	}
	expires, err := githubTokenExpiry(headers)
	if err != nil || !expires.After(time.Now().Add(time.Hour)) {
		return ErrTokenExpiry
	}
	if selected := o.selection.Subject(); selected != "" && selected != subject {
		return &ProvisionError{Stage: ProvisionSelection, Cause: ErrInvalid}
	}
	if err := o.vault.InitializeCredentialLifecycle(ctx); err != nil && !errors.Is(err, vault.ErrLocalExists) {
		return &ProvisionError{Stage: ProvisionCustody, Cause: err}
	}

	if err := o.selection.Select(subject, accepted); err != nil {
		return &ProvisionError{Stage: ProvisionSelection, Cause: err}
	}
	m, err := o.manager(subject, route, func(context.Context) (Secret, time.Time, error) {
		return Secret(token), expires, nil
	})
	if err != nil {
		return &ProvisionError{Stage: ProvisionCustody, Cause: err}
	}
	state, err := m.State(ctx)
	if err != nil {
		return &ProvisionError{Stage: ProvisionCustody, Cause: err}
	}
	if state != "missing" && state != "revoked" {
		return &ProvisionError{Stage: ProvisionCustody, Cause: ErrState}
	}
	if _, err := o.audit.Append(audit.Record{Kind: "copilot.credential.attempt", Actor: string(o.id.Operator)}); err != nil {
		return &ProvisionError{Stage: ProvisionAudit, Cause: err}
	}
	if err := m.Acquire(ctx); err != nil {
		_, auditErr := o.audit.Append(audit.Record{Kind: "copilot.credential.uncertain", Actor: string(o.id.Operator), Outcome: "unknown"})
		return &ProvisionError{Stage: ProvisionAcquire, Cause: errors.Join(err, auditErr)}
	}
	generation, expiry, err := m.Prepare(ctx)
	if err != nil {
		return &ProvisionError{Stage: ProvisionCustody, Cause: err}
	}
	_, err = o.audit.Append(audit.Record{Kind: "copilot.credential.active", Actor: string(o.id.Operator),
		Outcome: "stored", CredentialGeneration: generation, CredentialExpiresMS: expiry.UnixMilli()})
	if err != nil {
		return &ProvisionError{Stage: ProvisionAudit, Cause: err}
	}
	return nil
}

func githubTokenExpiry(headers http.Header) (time.Time, error) {
	values := headers.Values("Github-Authentication-Token-Expiration")
	if len(values) != 1 {
		return time.Time{}, ErrInvalid
	}
	value := values[0]
	if strings.HasSuffix(value, " UTC") {
		return time.Parse("2006-01-02 15:04:05 MST", value)
	}
	return time.Parse(time.RFC3339, value)
}

// ReadyManager returns only a credential generation with matching durable audit.
func (o *OperatorCredentials) ReadyManager(ctx context.Context) (*Manager, string, error) {
	if o == nil || ctx == nil || ctx.Err() != nil {
		return nil, "", ErrInvalid
	}
	if err := o.mu.Lock(ctx); err != nil {
		return nil, "", err
	}
	defer o.mu.Unlock()
	subject := o.selection.Subject()
	if subject == "" {
		return nil, "", ErrUnavailable
	}
	m, err := o.manager(subject, unavailableIdentityRoute{}, noToken)
	if err != nil {
		return nil, "", err
	}
	generation, expiry, err := m.Prepare(ctx)
	if err != nil {
		return nil, "", err
	}
	for _, entry := range o.audit.List(math.MaxInt) {
		switch entry.Kind {
		case "copilot.credential.active":
			if entry.Actor == string(o.id.Operator) && !entry.Simulated &&
				entry.CredentialGeneration == generation && entry.CredentialExpiresMS == expiry.UnixMilli() {
				return m, generation, nil
			}
			return nil, "", ErrUnavailable
		case "copilot.credential.attempt", "copilot.credential.uncertain", "copilot.credential.revoked":
			return nil, "", ErrUnavailable
		}
	}
	return nil, "", ErrUnavailable
}

// ReadySelection returns the audited credential and the operator's recorded
// trial selection. Neither selection nor readiness enables inference.
func (o *OperatorCredentials) ReadySelection(ctx context.Context) (*Manager, string, string, time.Time, error) {
	manager, generation, err := o.ReadyManager(ctx)
	if err != nil {
		return nil, "", "", time.Time{}, err
	}
	subject, approvedAt := o.selection.Subject(), o.selection.ApprovalTime()
	if subject == "" || approvedAt.IsZero() {
		return nil, "", "", time.Time{}, ErrUnavailable
	}
	return manager, generation, subject, approvedAt, nil
}

// AcknowledgeRevocation records the operator's explicit confirmation that the
// token has already been revoked at GitHub; it does not revoke it remotely.
func (o *OperatorCredentials) AcknowledgeRevocation(ctx context.Context, confirmed bool) error {
	if o == nil || ctx == nil || ctx.Err() != nil || !confirmed {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := o.mu.Lock(ctx); err != nil {
		return err
	}
	defer o.mu.Unlock()
	subject := o.selection.Subject()
	if subject == "" {
		return ErrState
	}
	m, err := o.manager(subject, unavailableIdentityRoute{}, noToken)
	if err != nil {
		return err
	}
	state, stateErr := m.State(ctx)
	if stateErr == nil {
		switch state {
		case "active":
			if err := m.Revoke(ctx); !errors.Is(err, ErrProvider) {
				return ErrUnavailable
			}
		case "uncertain", "revoking":
		case "revoked":
			return nil
		default:
			return ErrState
		}
	}
	if err := m.AcknowledgeExternalRevocation(ctx); err != nil {
		return err
	}
	_, err = o.audit.Append(audit.Record{Kind: "copilot.credential.revoked", Actor: string(o.id.Operator), Outcome: "acknowledged"})
	return err
}
