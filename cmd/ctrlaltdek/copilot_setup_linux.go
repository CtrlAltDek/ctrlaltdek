//go:build linux

package main

import (
	"errors"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/server"
)

func setupCopilotCredentials(a *app.App, enabled, tls bool) (server.CopilotCredentials, error) {
	if !enabled {
		return nil, nil
	}
	if a == nil || !tls || a.Profile.Mode != profile.Live || !a.Profile.Persistent || a.Cfg.StorageVault != "os" {
		return nil, errors.New("setting up Copilot credentials requires HTTPS and a persistent live profile with OS key custody")
	}
	return copilotauth.NewOperatorCredentials(a.Profile, a.Store, a.Audit)
}
