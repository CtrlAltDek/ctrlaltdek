package vault

import (
	"context"
	"sync"
	"time"
)

// Ephemeral holds secrets only in this process's memory. It is real (not
// simulated) custody for keys that protect data which itself never leaves
// memory, such as a live profile's process-memory store. It must never back
// persistent data: everything it holds is lost when the process exits.
type Ephemeral struct {
	mu      sync.Mutex
	secrets map[string][]byte
}

// NewEphemeral returns an empty process-memory vault.
func NewEphemeral() *Ephemeral { return &Ephemeral{secrets: map[string][]byte{}} }

// Status implements Vault.
func (e *Ephemeral) Status(context.Context) Status {
	return Status{Backend: "process-memory", State: StateAvailable, Detail: "Key held only in this process's memory for data that never leaves memory; lost on exit. Not an OS credential store.", CheckedAt: time.Now().UTC()}
}

// Get implements Vault.
func (e *Ephemeral) Get(_ context.Context, account string) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok := e.secrets[account]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

// Set implements Vault.
func (e *Ephemeral) Set(_ context.Context, account string, secret []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.secrets[account] = append([]byte(nil), secret...)
	return nil
}

// Delete implements Vault.
func (e *Ephemeral) Delete(_ context.Context, account string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.secrets, account)
	return nil
}

// None is a vault with no backend: every operation fails with ErrUnavailable.
// It stands in where no credential custody is wired, so a caller that needs a
// credential fails closed instead of reaching a simulated or ambient one.
type None struct{ Detail string }

// Status implements Vault.
func (n None) Status(context.Context) Status {
	return Status{Backend: "none", State: StateMissing, Detail: n.Detail, CheckedAt: time.Now().UTC()}
}

// Get implements Vault.
func (None) Get(context.Context, string) ([]byte, error) { return nil, ErrUnavailable }

// Set implements Vault.
func (None) Set(context.Context, string, []byte) error { return ErrUnavailable }

// Delete implements Vault.
func (None) Delete(context.Context, string) error { return ErrUnavailable }
