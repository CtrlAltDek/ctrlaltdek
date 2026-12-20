//go:build cad_synthetic_apex

package copilotauth

import (
	"context"
	"errors"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

type apexSyntheticProvider struct{}

func (apexSyntheticProvider) fixtureOnly() {}
func (apexSyntheticProvider) Acquire(context.Context) (Tokens, error) {
	now := time.Now()
	return Tokens{Access: Secret(adapterprotocol.SyntheticCredential), Refresh: Secret("synthetic-invalid-refresh"),
		Subject: "synthetic-operator", Scopes: []string{},
		Expires: now.Add(8 * time.Hour), RefreshExpires: now.Add(24 * time.Hour)}, nil
}
func (apexSyntheticProvider) Refresh(context.Context, Secret) (Tokens, error) {
	return Tokens{}, errors.New("synthetic refresh denied")
}
func (apexSyntheticProvider) Revoke(context.Context, Secret) error { return nil }

// NewApexSyntheticManager is build-tagged lab scaffolding. It always uses an
// in-memory fixture vault and an unchangeable invalid credential.
func NewApexSyntheticManager() (*Manager, error) {
	return New(vault.NewFixture(), apexSyntheticProvider{}, Binding{
		Profile: "apex-synthetic-profile", ClientID: "synthetic-client", Subject: "synthetic-operator",
	})
}
