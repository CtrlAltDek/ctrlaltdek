// Package copilotauth is an unwired, experimental broker-side OAuth lifecycle.
// It does not authorize or enable Copilot use.
package copilotauth

import (
	"context"
	"crypto/rand"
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
// ID verified using the access token. Scopes are verified for OAuth; nil means
// the fine-grained token's permissions are not independently verified.
type Tokens struct {
	Access, Refresh Secret
	Subject         string
	Scopes          []string
	Expires         time.Time
	RefreshExpires  time.Time
}

func sameInstance(a, b any) bool {
	if isNil(a) || isNil(b) {
		return false
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if va.Type() != vb.Type() {
		return false
	}
	switch va.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return va.Pointer() == vb.Pointer()
	default:
		return false
	}
}

func (m *Manager) lock(ctx context.Context) error {
	if err := m.mu.Lock(ctx); err != nil {
		return err
	}
	if osVault, ok := m.v.(*vault.OS); ok {
		tx, release, err := osVault.BeginCredentialLifecycle(ctx, m.binding.Profile)
		if err != nil {
			m.mu.Unlock()
			return ErrUnavailable
		}
		m.tx, m.release = tx, release
	}
	return nil
}

func (m *Manager) unlock() {
	if m.release != nil {
		m.release()
		m.release = nil
	}
	m.tx = nil
	m.mu.Unlock()
}

func (m *Manager) scopedVault() vault.Scoped {
	if m.tx != nil {
		return m.tx
	}
	if scoped, ok := m.v.(vault.Scoped); ok {
		return scoped
	}
	return nil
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
	Installation               string `json:",omitempty"`
	Profile, ClientID, Subject string
}

type record struct {
	Version        int       `json:"version"`
	Binding        Binding   `json:"binding"`
	Kind           string    `json:"kind"`
	State          string    `json:"state"`
	Generation     string    `json:"generation,omitempty"`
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
// in this process. Native Linux custody additionally acquires its durable
// profile lock before any lifecycle read, provider call, or write.
type Manager struct {
	mu       *managerMutex
	v        vault.Vault
	tx       vault.CopilotScoped
	release  func()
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

type managerMutex struct {
	once  sync.Once
	token chan struct{}
}

func (m *managerMutex) Lock(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	m.once.Do(func() {
		m.token = make(chan struct{}, 1)
		m.token <- struct{}{}
	})
	select {
	case <-ctx.Done():
		return ErrUnavailable
	case <-m.token:
		if ctx.Err() != nil {
			m.Unlock()
			return ErrUnavailable
		}
		return nil
	}
}

func (m *managerMutex) Unlock() { m.token <- struct{}{} }

var managerLocks [64]managerMutex

// New requires an explicitly selected existing vault. Native Linux custody
// must be configured for this exact profile and explicitly initialized.
func New(v vault.Vault, p Provider, b Binding) (*Manager, error) {
	if isNil(v) || isNil(p) ||
		!validPart(b.Profile) || !validPart(b.ClientID) || !validPart(b.Subject) {
		return nil, ErrInvalid
	}
	if b.Installation != "" && !validPart(b.Installation) {
		return nil, ErrInvalid
	}
	if gh, ok := p.(*GitHubDeviceProvider); ok {
		if !sameInstance(gh.secrets, v) || gh.clientID != b.ClientID || gh.subject != b.Subject {
			return nil, ErrInvalid
		}
	}
	if gh, ok := p.(*GitHubFineGrainedProvider); ok {
		if b.ClientID != FineGrainedClientID || gh.subject != b.Subject {
			return nil, ErrInvalid
		}
	}
	switch x := v.(type) {
	case *vault.Local:
		if _, nonRefreshable := p.(interface{ nonRefreshable() }); nonRefreshable ||
			x == nil || string(x.ProfileID()) != b.Profile {
			return nil, ErrInvalid
		}
	case *vault.Fixture:
		if x == nil {
			return nil, ErrInvalid
		}
		if _, ok := p.(fixtureProvider); !ok {
			return nil, ErrInvalid
		}
	case *vault.OS:
		if x == nil || !validPart(b.Installation) ||
			x.CredentialLifecycleInstallation() != b.Installation ||
			x.CredentialLifecycleProfile() != b.Profile {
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
	if scoped := m.scopedVault(); scoped != nil {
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
	if len(data) > 65536 || json.Unmarshal(data, &r) != nil || r.Version != 2 || r.Binding != m.binding || r.Kind != m.kind ||
		(r.State != "active" && r.State != "uncertain" && r.State != "revoking" && r.State != "revoked") ||
		(r.State == "active" && !validGeneration(r.Generation)) {
		clearRecord(&r)
		return record{}, ErrUnavailable
	}
	return r, nil
}

func (m *Manager) put(ctx context.Context, r record) error {
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	r.Version, r.Binding, r.Kind = 2, m.binding, m.kind
	data, err := json.Marshal(r)
	if err != nil {
		return ErrUnavailable
	}
	defer clear(data)
	if scoped := m.scopedVault(); scoped != nil {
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
	if t.Subject != m.binding.Subject || len(t.Access) == 0 || len(t.Access) > 8192 ||
		t.Expires.IsZero() || !t.Expires.After(now.Add(time.Hour)) {
		return false
	}
	if m.nonRefreshable() {
		return t.Scopes == nil && len(t.Refresh) == 0 && t.RefreshExpires.IsZero()
	}
	return t.Scopes != nil && len(t.Scopes) == 0 && len(t.Refresh) > 0 &&
		len(t.Refresh) <= 8192 && !t.RefreshExpires.IsZero() && t.RefreshExpires.After(now)
}

func (m *Manager) nonRefreshable() bool {
	_, ok := m.provider.(interface{ nonRefreshable() })
	return ok
}

func zero(t *Tokens)        { clear(t.Access); clear(t.Refresh) }
func clearRecord(r *record) { clear(r.Access); clear(r.Refresh) }

func validGeneration(generation string) bool {
	if len(generation) != 32 {
		return false
	}
	for _, c := range generation {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (m *Manager) saveTokens(ctx context.Context, t Tokens) (string, error) {
	if !m.valid(t) {
		return "", ErrInvalid
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", ErrUnavailable
	}
	generation := hex.EncodeToString(nonce[:])
	if err := m.put(ctx, record{State: "active", Generation: generation, Access: t.Access, Refresh: t.Refresh,
		Expires: t.Expires, RefreshExpires: t.RefreshExpires}); err != nil {
		return "", err
	}
	return generation, nil
}

// Acquire starts fresh explicit authorization only when no active or
// unresolved authorization exists. The provider verifies the user identity.
func (m *Manager) Acquire(ctx context.Context) error {
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.unlock()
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
	_, err = m.saveTokens(ctx, t)
	return err
}

// WithAccess resolves a token only for trusted, already-authorized broker code.
// The callback must not retain or log the secret; no policy checks occur here.
// Less than or equal to one hour remaining triggers single-use refresh.
func (m *Manager) WithAccess(ctx context.Context, use func(Secret, time.Time) error) error {
	if ctx == nil || use == nil {
		return ErrInvalid
	}
	return m.withCurrent(ctx, func(r record) error { return use(Secret(r.Access), r.Expires) })
}

// Prepare returns the current durable generation after any necessary refresh.
// The broker must bind subsequent authorization to the returned generation.
func (m *Manager) Prepare(ctx context.Context) (string, time.Time, error) {
	if ctx == nil {
		return "", time.Time{}, ErrInvalid
	}
	var generation string
	var expires time.Time
	err := m.withCurrent(ctx, func(r record) error {
		generation, expires = r.Generation, r.Expires
		return nil
	})
	return generation, expires, err
}

func (m *Manager) withCurrent(ctx context.Context, use func(record) error) error {
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.unlock()
	r, err := m.get(ctx)
	defer clearRecord(&r)
	if err != nil {
		return ErrUnavailable
	}
	if r.State != "active" || len(r.Access) == 0 {
		return ErrUnavailable
	}
	if m.nonRefreshable() {
		if len(r.Refresh) != 0 || !r.RefreshExpires.IsZero() || !r.Expires.After(m.now().Add(time.Hour)) {
			return ErrUnavailable
		}
		if ctx.Err() != nil {
			return ErrUnavailable
		}
		if err := use(r); err != nil {
			return ErrProvider
		}
		return nil
	}
	if len(r.Refresh) == 0 || !r.RefreshExpires.After(m.now()) {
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
		generation, err := m.saveTokens(ctx, t)
		if err != nil {
			return err
		}
		clearRecord(&r)
		r.Access, r.Expires, r.Generation = t.Access, t.Expires, generation
	}
	if ctx.Err() != nil || !r.Expires.After(m.now().Add(time.Hour)) {
		return ErrUnavailable
	}
	if err := use(r); err != nil {
		return ErrProvider
	}
	return nil
}

// WithBoundAccess resolves only the already-authorized generation. It never
// refreshes: a changed or near-expiry credential requires new authorization.
// The broker must serialize this callback with current policy and revocation.
func (m *Manager) WithBoundAccess(ctx context.Context, generation string, use func(Secret, time.Time) error) error {
	if ctx == nil || !validGeneration(generation) || use == nil {
		return ErrInvalid
	}
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.unlock()
	r, err := m.get(ctx)
	defer clearRecord(&r)
	if err != nil || r.State != "active" || r.Generation != generation ||
		len(r.Access) == 0 || ctx.Err() != nil || !r.Expires.After(m.now().Add(time.Hour)) {
		return ErrUnavailable
	}
	if m.nonRefreshable() && (len(r.Refresh) != 0 || !r.RefreshExpires.IsZero()) ||
		!m.nonRefreshable() && (len(r.Refresh) == 0 || !r.RefreshExpires.After(m.now())) {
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
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.unlock()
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
	var revokeErr error
	if github, ok := m.provider.(*GitHubDeviceProvider); ok {
		revokeErr = github.revokeWithVault(ctx, Secret(r.Access), m.scopedVault())
	} else {
		revokeErr = m.provider.Revoke(ctx, Secret(r.Access))
	}
	if revokeErr != nil {
		return ErrProvider
	}
	return m.put(ctx, record{State: "revoked"})
}

// AcknowledgeExternalRevocation records a trusted operator's confirmation that
// the entire upstream grant was independently revoked. This method does not
// contact GitHub or verify that confirmation.
func (m *Manager) AcknowledgeExternalRevocation(ctx context.Context) error {
	if err := m.lock(ctx); err != nil {
		return err
	}
	defer m.unlock()
	r, err := m.get(ctx)
	defer clearRecord(&r)
	if err != nil {
		if recovery, ok := m.tx.(interface {
			RecoverScoped(context.Context, vault.Ref, []byte) error
		}); ok {
			data, marshalErr := json.Marshal(record{State: "revoked"})
			if marshalErr != nil {
				return ErrUnavailable
			}
			defer clear(data)
			if recoverErr := recovery.RecoverScoped(ctx, m.ref, data); recoverErr != nil {
				return ErrUnavailable
			}
			return nil
		}
		return ErrUnavailable
	}
	if r.State != "uncertain" && r.State != "revoking" {
		return ErrState
	}
	return m.put(ctx, record{State: "revoked"})
}

// State reports no credential, provider response, identity or vault details.
func (m *Manager) State(ctx context.Context) (string, error) {
	if err := m.lock(ctx); err != nil {
		return "", err
	}
	defer m.unlock()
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
