package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

func TestDoctorReportsLockedLocalVaultAndMissingProfileWithoutCreatingState(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	var out bytes.Buffer
	if err := doctor([]string{"--vault", "local", "--mode", "live", "--runtime-dir", base, "--json"}, &out); err != nil {
		t.Fatal(err)
	}
	var human bytes.Buffer
	if err := doctor([]string{"--vault", "local", "--mode", "live", "--runtime-dir", base}, &human); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(human.String(), "OS credential store : ") {
		t.Fatal("doctor omitted the OS credential-store status")
	}
	var missing struct {
		Selected string       `json:"selectedCredentialBackend"`
		Status   vault.Status `json:"credentialBackendStatus"`
	}
	if err := json.Unmarshal(out.Bytes(), &missing); err != nil {
		t.Fatal(err)
	}
	if missing.Selected != "local" || missing.Status.State != vault.StateMissing {
		t.Fatalf("missing vault status: %+v", missing)
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("doctor created runtime state: %v", entries)
	}

	id, dir, err := profile.Open(base, profile.Live)
	if err != nil {
		t.Fatal(err)
	}
	local, err := vault.NewLocal(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.Initialize(ctx, []byte("synthetic-local-vault-passphrase")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := doctor([]string{"--vault", "local", "--mode", "live", "--runtime-dir", base, "--json"}, &out); err != nil {
		t.Fatal(err)
	}
	var locked struct {
		Selected string       `json:"selectedCredentialBackend"`
		Status   vault.Status `json:"credentialBackendStatus"`
		Ready    bool         `json:"persistentStorageReady"`
		Unlock   bool         `json:"restartRequiresOperatorUnlock"`
		Live     bool         `json:"liveOperationsPermitted"`
	}
	if err := json.Unmarshal(out.Bytes(), &locked); err != nil {
		t.Fatal(err)
	}
	if locked.Selected != "local" || locked.Status.State != vault.StateLocked ||
		!locked.Status.Persistent || !locked.Status.Initialized || !locked.Unlock ||
		locked.Ready || locked.Live {
		t.Fatalf("locked vault status: %+v", locked)
	}
	if _, err := os.Stat(filepath.Join(dir, "vault.json")); err != nil {
		t.Fatal(err)
	}
}
