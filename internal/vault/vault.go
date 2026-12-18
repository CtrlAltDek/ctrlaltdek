// Package vault abstracts explicit storage-key and credential custody
// backends. The broker resolves secrets only through a Vault. The encrypted
// local backend is operator-selected and never an automatic fallback; there is
// no plaintext, environment-variable or browser-storage implementation.
package vault

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Errors.
var (
	ErrUnavailable = errors.New("vault: credential store unavailable")
	ErrLocked      = errors.New("vault: credential store locked")
	ErrNotFound    = errors.New("vault: secret not found")
)

// State values.
const (
	StateAvailable = "available"
	StateLocked    = "locked"
	StateMissing   = "missing"
	StateError     = "error"
)

// Status is reported to the trusted UI and doctor command.
type Status struct {
	Backend        string    `json:"backend"`
	State          string    `json:"state"`
	Simulated      bool      `json:"simulated"`
	Persistent     bool      `json:"persistent,omitempty"`
	Initialized    bool      `json:"initialized,omitempty"`
	UnlockRequired bool      `json:"unlockRequired,omitempty"`
	Recovery       string    `json:"recovery,omitempty"`
	Detail         string    `json:"detail,omitempty"`
	CheckedAt      time.Time `json:"checkedAt"`
}

// Vault stores opaque secrets by account name under the "ctrlaltdek" service.
type Vault interface {
	Status(ctx context.Context) Status
	Get(ctx context.Context, account string) ([]byte, error)
	Set(ctx context.Context, account string, secret []byte) error
	Delete(ctx context.Context, account string) error
}

// Fixture is a clearly simulated in-memory vault for fixture mode and tests.
// Its state can be switched to demonstrate fail-closed behaviour.
type Fixture struct {
	mu      sync.Mutex
	state   string
	secrets map[string][]byte
}

// NewFixture returns an available simulated vault.
func NewFixture() *Fixture {
	return &Fixture{state: StateAvailable, secrets: map[string][]byte{}}
}

// SetState switches the simulated store state.
func (f *Fixture) SetState(state string) error {
	switch state {
	case StateAvailable, StateLocked, StateMissing:
	default:
		return errors.New("vault: unknown fixture state")
	}
	f.mu.Lock()
	f.state = state
	f.mu.Unlock()
	return nil
}

func (f *Fixture) check() error {
	switch f.state {
	case StateLocked:
		return ErrLocked
	case StateMissing:
		return ErrUnavailable
	}
	return nil
}

// Status implements Vault.
func (f *Fixture) Status(context.Context) Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := "Simulated in-memory vault for fixture mode. Not an OS credential store."
	return Status{Backend: "fixture-simulated", State: f.state, Simulated: true, Detail: d, CheckedAt: time.Now().UTC()}
}

// Get implements Vault.
func (f *Fixture) Get(_ context.Context, account string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.check(); err != nil {
		return nil, err
	}
	v, ok := f.secrets[account]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

// Set implements Vault.
func (f *Fixture) Set(_ context.Context, account string, secret []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.check(); err != nil {
		return err
	}
	f.secrets[account] = append([]byte(nil), secret...)
	return nil
}

// Delete implements Vault.
func (f *Fixture) Delete(_ context.Context, account string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.check(); err != nil {
		return err
	}
	delete(f.secrets, account)
	return nil
}
