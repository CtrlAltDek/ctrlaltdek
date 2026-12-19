// Package copilotauth is an unwired, experimental broker-side OAuth lifecycle.
// It does not authorize or enable Copilot use.
package copilotauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sync"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

var (
	ErrUnavailable = errors.New("copilotauth: credential unavailable")
	ErrState       = errors.New("copilotauth: operation not permitted in current state")
	ErrInvalid     = errors.New("copilotauth: invalid credential or binding")
	ErrProvider    = errors.New("copilotauth: provider operation failed")
)

// Secret redacts common formatting and JSON output, not deliberate conversion,
// copies, memory dumps, or disclosure by callers.
type Secret []byte

func (Secret) String() string               { return "[REDACTED]" }
func (Secret) GoString() string             { return "[REDACTED]" }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }
func (Secret) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, "[REDACTED]") }

// Tokens are issued by trusted broker code. Subject is the stable GitHub user
// ID verified using the issued access token; Scopes are actually granted.
type Tokens struct {
	Access, Refresh Secret
	Subject         string
	Scopes          []string
	Expires         time.Time
	RefreshExpires  time.Time
}

func (Tokens) String() string   { return "[REDACTED token response]" }
func (Tokens) GoString() string { return "[REDACTED token response]" }
func (Tokens) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED token response]"`), nil
}
func (Tokens) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "[REDACTED token response]") }

// Provider is trusted broker code, not an agent or request-supplied plugin.
// Refresh consumes the old pair even when the outcome is uncertain.
type Provider interface {
	Acquire(context.Context) (Tokens, error)
	Refresh(context.Context, Secret) (Tokens, error)
	Revoke(context.Context, Secret) error
}

// fixtureProvider is implemented only by in-package synthetic test providers.
type fixtureProvider interface {
	Provider
	fixtureOnly()
}

// Binding is trusted configuration, never taken from an agent or view.
// Exactly one manager may operate on a binding across all processes.
type Binding struct {
	Profile, ClientID, Subject string
}

type record struct {
	Version        int       `json:"version"`
	Binding        Binding   `json:"binding"`
	Kind           string    `json:"kind"`
	State          string    `json:"state"`
	Access         []byte    `json:"access,omitempty"`
	Refresh        []byte    `json:"refresh,omitempty"`
	Expires        time.Time `json:"expires,omitempty"`
	RefreshExpires time.Time `json:"refreshExpires,omitempty"`
}

func (record) String() string   { return "[REDACTED credential record]" }
func (record) GoString() string { return "[REDACTED credential record]" }
func (record) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "[REDACTED credential record]")
}

// Manager is broker-owned. Managers with the same binding serialize operations
// in this process; vault.Vault does not provide cross-process CAS.
type Manager struct {
	mu       *sync.Mutex
	v        vault.Vault
	provider Provider
	binding  Binding
	kind     string
	account  string
	ref      vault.Ref
	now      func() time.Time
}

func (*Manager) String() string   { return "[REDACTED credential manager]" }
func (*Manager) GoString() string { return "[REDACTED credential manager]" }
func (*Manager) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "[REDACTED credential manager]")
}
func (*Manager) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED credential manager]"`), nil
}

var managerLocks [64]sync.Mutex

// New requires an explicitly selected existing vault. Local uses its scoped
// connector namespace; fixture uses a Copilot-only account name. OS custody is
// disabled because timed-out vault writes can still complete asynchronously.
// This is not a production enablement or a policy/consent boundary.
func New(v vault.Vault, p Provider, b Binding) (*Manager, error) {
	if isNil(v) || isNil(p) ||
		!validPart(b.Profile) || !validPart(b.ClientID) || !validPart(b.Subject) {
		return nil, ErrInvalid
	}
	if gh, ok := p.(*GitHubDeviceProvider); ok {
		local, isLocal := v.(*vault.Local)
		if !isLocal || gh.secrets != local || gh.clientID != b.ClientID || gh.subject != b.Subject {
			return nil, ErrInvalid
		}
	}
	switch x := v.(type) {
	case *vault.Local:
		if x == nil {
			return nil, ErrInvalid
		}
	case *vault.Fixture:
		if x == nil {
			return nil, ErrInvalid
		}
		if _, ok := p.(fixtureProvider); !ok {
			return nil, ErrInvalid
		}
	default:
		return nil, ErrInvalid
	}
	raw, _ := json.Marshal(b)
	sum := sha256.Sum256(raw)
	key := hex.EncodeToString(sum[:])
	kind := ""
	if identified, ok := p.(interface{ credentialKind() string }); ok {
		kind = identified.credentialKind()
	}
	return &Manager{mu: &managerLocks[sum[0]%byte(len(managerLocks))], v: v, provider: p, binding: b, kind: kind, account: "copilot-oauth/" + key,
		ref: vault.Ref{Purpose: vault.PurposeConnector, Identity: "github-copilot", ID: key}, now: time.Now}, nil
}

func isNil(v any) bool {
	if v == nil {
		return true
	}
	x := reflect.ValueOf(v)
	switch x.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return x.IsNil()
	default:
		return false
	}
}

func validPart(s string) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}

func (m *Manager) get(ctx context.Context) (record, error) {
	if ctx.Err() != nil {
		return record{}, ErrUnavailable
	}
	var data []byte
	var err error
	if scoped, ok := m.v.(vault.Scoped); ok {
		data, err = scoped.GetScoped(ctx, m.ref)
	} else {
		data, err = m.v.Get(ctx, m.account)
	}
	if err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			return record{}, vault.ErrNotFound
		}
		return record{}, ErrUnavailable
	}
	defer clear(data)
	var r record
	if len(data) > 65536 || json.Unmarshal(data, &r) != nil || r.Version != 1 || r.Binding != m.binding || r.Kind != m.kind ||
		(r.State != "active" && r.State != "uncertain" && r.State != "revoking" && r.State != "revoked") {
		return record{}, ErrUnavailable
	}
	return r, nil
}

func (m *Manager) put(ctx context.Context, r record) error {
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	r.Version, r.Binding, r.Kind = 1, m.binding, m.kind
	data, err := json.Marshal(r)
	if err != nil {
		return ErrUnavailable
	}
	defer clear(data)
	if scoped, ok := m.v.(vault.Scoped); ok {
		err = scoped.SetScoped(ctx, m.ref, data)
	} else {
		err = m.v.Set(ctx, m.account, data)
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (m *Manager) valid(t Tokens) bool {
	now := m.now()
	return t.Subject == m.binding.Subject && t.Scopes != nil && len(t.Scopes) == 0 &&
		len(t.Access) > 0 && len(t.Access) <= 8192 && len(t.Refresh) > 0 && len(t.Refresh) <= 8192 &&
		!t.Expires.IsZero() && t.Expires.After(now.Add(time.Hour)) &&
		!t.RefreshExpires.IsZero() && t.RefreshExpires.After(now)
}

func zero(t *Tokens)        { clear(t.Access); clear(t.Refresh) }
func clearRecord(r *record) { clear(r.Access); clear(r.Refresh) }

func (m *Manager) saveTokens(ctx context.Context, t Tokens) error {
	if !m.valid(t) {
		return ErrInvalid
	}
	return m.put(ctx, record{State: "active", Access: t.Access, Refresh: t.Refresh,
		Expires: t.Expires, RefreshExpires: t.RefreshExpires})
}

// Acquire starts fresh explicit authorization only when no active or
// unresolved authorization exists. The provider verifies the user identity.
func (m *Manager) Acquire(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, err := m.get(ctx)
	defer clearRecord(&r)
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return err
	}
	if err == nil && r.State != "revoked" {
		return ErrState
	}
	// A crash or failed save must not silently permit another authorization.
	if err := m.put(ctx, record{State: "uncertain"}); err != nil {
		return err
	}
	t, err := m.provider.Acquire(ctx)
	defer zero(&t)
	if err != nil {
		return ErrProvider
	}
	return m.saveTokens(ctx, t)
}

// WithAccess resolves a token only for trusted, already-authorized broker code.
// The callback must not retain or log the secret; no policy checks occur here.
// Less than or equal to one hour remaining triggers single-use refresh.
func (m *Manager) WithAccess(ctx context.Context, use func(Secret, time.Time) error) error {
	if use == nil {
		return ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r, err := m.get(ctx)
	defer clearRecord(&r)
	if err != nil {
		return ErrUnavailable
	}
	if r.State != "active" || len(r.Access) == 0 || len(r.Refresh) == 0 {
		return ErrUnavailable
	}
	if !r.Expires.After(m.now().Add(time.Hour)) {
		if !r.RefreshExpires.After(m.now()) {
			return ErrUnavailable
		}
		// Invalidate locally before a potentially single-use upstream call.
		r.State = "uncertain"
		if err := m.put(ctx, r); err != nil {
			return err
		}
		t, err := m.provider.Refresh(ctx, Secret(r.Refresh))
		defer zero(&t)
		if err != nil {
			return ErrProvider
		}
		if err := m.saveTokens(ctx, t); err != nil {
			return err
		}
		clearRecord(&r)
		r.Access, r.Expires = t.Access, t.Expires
	}
	if ctx.Err() != nil || !r.Expires.After(m.now().Add(time.Hour)) {
		return ErrUnavailable
	}
	if err := use(Secret(r.Access), r.Expires); err != nil {
		return ErrProvider
	}
	return nil
}

// Revoke denies local use before attempting upstream revocation. A failed
// remote call leaves a persistent retryable revoking state, not a success.
// An uncertain refresh may require independent operator-side revocation.
func (m *Manager) Revoke(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, err := m.get(ctx)
	defer clearRecord(&r)
	if err != nil {
		return ErrUnavailable
	}
	if r.State == "revoked" {
		return nil
	}
	if r.State == "uncertain" || len(r.Access) == 0 {
		return ErrState
	}
	if r.State != "revoking" {
		r.State = "revoking"
		if err := m.put(ctx, r); err != nil {
			return err
		}
	}
	if err := m.provider.Revoke(ctx, Secret(r.Access)); err != nil {
		return ErrProvider
	}
	return m.put(ctx, record{State: "revoked"})
}

// AcknowledgeExternalRevocation records a trusted operator's confirmation that
// the entire upstream grant was independently revoked. This method does not
// contact GitHub or verify that confirmation.
func (m *Manager) AcknowledgeExternalRevocation(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, err := m.get(ctx)
	defer clearRecord(&r)
	if err != nil {
		return ErrUnavailable
	}
	if r.State != "uncertain" && r.State != "revoking" {
		return ErrState
	}
	return m.put(ctx, record{State: "revoked"})
}

// State reports no credential, provider response, identity or vault details.
func (m *Manager) State(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, err := m.get(ctx)
	defer clearRecord(&r)
	if errors.Is(err, vault.ErrNotFound) {
		return "missing", nil
	}
	if err != nil {
		return "", ErrUnavailable
	}
	return r.State, nil
}
