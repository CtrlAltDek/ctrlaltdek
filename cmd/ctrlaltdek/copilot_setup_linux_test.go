//go:build linux

package main

import (
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
)

func TestCopilotSetupRequiresTLSAndOSBackedLiveProfile(t *testing.T) {
	if credentials, err := setupCopilotCredentials(nil, false, false); err != nil || credentials != nil {
		t.Fatal("disabled setup should have no credential authority")
	}
	for _, tc := range []struct {
		name string
		app  *app.App
		tls  bool
	}{
		{"nil app", nil, true},
		{"no TLS", &app.App{Profile: profile.Identity{Mode: profile.Live, Persistent: true}, Cfg: app.Config{StorageVault: "os"}}, false},
		{"fixture", &app.App{Profile: profile.Identity{Mode: profile.Fixture, Persistent: true}, Cfg: app.Config{StorageVault: "os"}}, true},
		{"nonpersistent", &app.App{Profile: profile.Identity{Mode: profile.Live}, Cfg: app.Config{StorageVault: "os"}}, true},
		{"non-OS vault", &app.App{Profile: profile.Identity{Mode: profile.Live, Persistent: true}, Cfg: app.Config{StorageVault: "local"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := setupCopilotCredentials(tc.app, true, tc.tls); err == nil {
				t.Fatal("unsupported setup accepted")
			}
		})
	}
}
