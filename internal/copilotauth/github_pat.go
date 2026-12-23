package copilotauth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

// FineGrainedClientID distinguishes this operator-provisioned credential
// from an OAuth application's client ID in the manager's binding.
const FineGrainedClientID = "fine-grained-pat"

// ErrTokenExpiry means GitHub did not supply a usable token expiration.
// Browser provisioning returns this before changing custody or trial selection.
var ErrTokenExpiry = errors.New("copilotauth: GitHub token expiration unavailable or too close")

type ProvisionStage string

const (
	ProvisionRoute     ProvisionStage = "route"
	ProvisionIdentity  ProvisionStage = "identity"
	ProvisionSelection ProvisionStage = "selection"
	ProvisionCustody   ProvisionStage = "custody"
	ProvisionAcquire   ProvisionStage = "acquire"
	ProvisionAudit     ProvisionStage = "audit"
)

// ProvisionError identifies a safe diagnostic stage without exposing its cause.
type ProvisionError struct {
	Stage ProvisionStage
	Cause error
}

func (*ProvisionError) Error() string   { return "copilotauth: credential setup failed" }
func (e *ProvisionError) Unwrap() error { return e.Cause }

// GitHubFineGrainedProvider accepts an explicitly provisioned token. GitHub's
// identity endpoint does not verify its permissions or its asserted expiry.
// The operator must select a token without operational write permissions;
// Copilot Requests is permitted for inference.
type GitHubFineGrainedProvider struct {
	subject  string
	identity http.RoundTripper
	read     func(context.Context) (Secret, time.Time, error)
	now      func() time.Time
}

// NewGitHubFineGrainedProvider accepts only trusted operator input and a
// broker-controlled route to the fixed GitHub identity endpoint. The callback
// must honor cancellation and transfers ownership of its secret buffer to the
// provider.
func NewGitHubFineGrainedProvider(subject string, identity http.RoundTripper, acceptUnverifiedPermissions bool, read func(context.Context) (Secret, time.Time, error)) (*GitHubFineGrainedProvider, error) {
	if !validSubject(subject) || isNil(identity) || !acceptUnverifiedPermissions || read == nil {
		return nil, ErrInvalid
	}
	return &GitHubFineGrainedProvider{subject: subject, identity: identity, read: read, now: time.Now}, nil
}

func (*GitHubFineGrainedProvider) credentialKind() string { return "github.com/fine-grained-pat/v1" }
func (*GitHubFineGrainedProvider) nonRefreshable()        {}

func (p *GitHubFineGrainedProvider) Acquire(ctx context.Context) (Tokens, error) {
	if p == nil || ctx == nil || ctx.Err() != nil {
		return Tokens{}, ErrUnavailable
	}
	access, expires, err := p.read(ctx)
	if err != nil || !strings.HasPrefix(string(access), "github_pat_") ||
		!opaque(string(access), 8192) || !expires.After(p.now().Add(time.Hour)) {
		clear(access)
		return Tokens{}, ErrInvalid
	}
	subject, err := githubIdentity(ctx, p.identity, access)
	if err != nil || subject != p.subject || ctx.Err() != nil || !expires.After(p.now().Add(time.Hour)) {
		clear(access)
		return Tokens{}, ErrProvider
	}
	return Tokens{Access: access, Subject: subject, Expires: expires}, nil
}

func (*GitHubFineGrainedProvider) Refresh(context.Context, Secret) (Tokens, error) {
	return Tokens{}, ErrUnavailable
}

// Revoke is deliberately not automatic: the operator must revoke the token in
// GitHub and acknowledge that action through the existing manager interface.
func (*GitHubFineGrainedProvider) Revoke(context.Context, Secret) error {
	return ErrUnavailable
}
