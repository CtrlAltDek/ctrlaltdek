//go:build linux

package launcher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

const apexCLIHash = "d1eadd609a339dfd7131a677b375885dee1eeedf27fffe93c06a40d1db0a5bb3"

func validateManagedManifest(manifest []RootFile, bootstrap, supervisor, adapter string) error {
	if err := validateApexManifest(manifest); err != nil {
		return err
	}
	if err := validateApexPackage(manifest); err != nil {
		return err
	}
	required := map[string]string{
		apexBootstrap:            bootstrap,
		apexSupervisor:           supervisor,
		apexAdapter:              adapter,
		"opt/ctrlaltdek/copilot": apexCLIHash,
	}
	for path, digest := range required {
		hash, err := hex.DecodeString(digest)
		if err != nil || len(hash) != sha256.Size || digest != strings.ToLower(digest) {
			return fmt.Errorf("expected digest for %s is invalid", path)
		}
	}
	for _, entry := range manifest {
		if hash, ok := required[entry.Path]; ok {
			if !entry.Executable || entry.SHA256 != hash {
				return fmt.Errorf("required executable %s does not match", entry.Path)
			}
			delete(required, entry.Path)
		}
	}
	if len(required) != 0 {
		return errors.New("required managed runtime executable is missing")
	}
	return nil
}

func TestManagedManifestValidation(t *testing.T) {
	digest := strings.Repeat("a", 64)
	manifest := []RootFile{
		{Path: apexBootstrap, SHA256: digest, Executable: true},
		{Path: apexSupervisor, SHA256: digest, Executable: true},
		{Path: apexAdapter, SHA256: digest, Executable: true},
		{Path: "opt/ctrlaltdek/copilot", SHA256: apexCLIHash, Executable: true},
		{Path: apexRuntimeLibutil, SHA256: digest},
	}
	for path, hash := range apexPackageHashes {
		manifest = append(manifest, RootFile{Path: apexPackageDir + path, SHA256: hash})
	}
	if err := validateManagedManifest(manifest, digest, digest, digest); err != nil {
		t.Fatal(err)
	}
	for name, alter := range map[string]func([]RootFile) []RootFile{
		"missing cli": func(m []RootFile) []RootFile { return append(m[:3], m[4:]...) },
		"changed cli": func(m []RootFile) []RootFile {
			m[3].SHA256 = digest
			return m
		},
		"nonexecutable bootstrap": func(m []RootFile) []RootFile {
			m[0].Executable = false
			return m
		},
		"missing runtime libutil": func(m []RootFile) []RootFile { return append(m[:4], m[5:]...) },
		"executable runtime libutil": func(m []RootFile) []RootFile {
			m[4].Executable = true
			return m
		},
		"missing cache":        func(m []RootFile) []RootFile { return m[:len(m)-1] },
		"duplicate executable": func(m []RootFile) []RootFile { return append(m, m[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := alter(append([]RootFile(nil), manifest...))
			if err := validateManagedManifest(changed, digest, digest, digest); err == nil {
				t.Fatal("invalid manifest accepted")
			}
		})
	}
	if err := validateManagedManifest(manifest, strings.Repeat("b", 64), digest, digest); err == nil {
		t.Fatal("incorrect build digest accepted")
	}
	if err := validateManagedManifest(manifest, "", digest, digest); err == nil {
		t.Fatal("missing build digest accepted")
	}
}

func TestDecodeManagedManifest(t *testing.T) {
	digest := func(raw []byte) string {
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}
	valid := []byte(`[{"Path":"a","SHA256":"b","Executable":true}]`)
	if _, err := decodeManagedManifest(valid, digest(valid)); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{
		[]byte(`[{"Unknown":true}]`),
		[]byte(`[] {}`),
		[]byte(`[{"Path":`),
		bytes.Repeat([]byte(" "), 1<<20+1),
	} {
		if _, err := decodeManagedManifest(invalid, digest(invalid)); err == nil {
			t.Fatal("invalid manifest encoding accepted")
		}
	}
	if _, err := decodeManagedManifest(valid, strings.Repeat("0", 64)); err == nil {
		t.Fatal("manifest with incorrect digest accepted")
	}
}

// This only exercises the manager and cleanup, never the adapter or CLI.
// In particular it does not send even synthetic SCM_RIGHTS capabilities.
func TestApexSystemdManagedPreflight(t *testing.T) {
	if os.Getenv("CAD_APEX_MANAGED_PREFLIGHT") != "1" {
		t.Skip("requires separately approved offline Apex manager target")
	}
	if runtime.GOARCH != "amd64" || os.Geteuid() == 0 {
		t.Fatal("an unprivileged Linux AMD64 operator is required")
	}
	manifest, err := ReadApexManifest(os.Getenv("CAD_APEX_MANIFEST"), os.Getenv("CAD_APEX_MANIFEST_SHA256"))
	if err != nil {
		t.Fatalf("read trusted manifest: %v", err)
	}
	if err := validateManagedManifest(manifest, os.Getenv("CAD_APEX_BOOTSTRAP_SHA256"),
		os.Getenv("CAD_APEX_SUPERVISOR_SHA256"), os.Getenv("CAD_APEX_ADAPTER_SHA256")); err != nil {
		t.Fatalf("validate managed manifest: %v", err)
	}
	limits := Limits{MemoryBytes: 2 << 30, CPUQuotaUS: 100000, CPUPeriodUS: 100000, PIDs: 128}
	cfg := ApexSystemdConfig{
		SystemdRun: os.Getenv("CAD_APEX_SYSTEMD_RUN"), Systemctl: os.Getenv("CAD_APEX_SYSTEMCTL"),
		SocketDir: os.Getenv("CAD_APEX_SOCKET_DIR"), Root: os.Getenv("CAD_APEX_ROOT"),
		Manifest: manifest, Limits: limits, Runtime: 55 * time.Second,
	}
	unit, err := NewApexSystemdUnit(cfg)
	if err != nil {
		t.Fatalf("prepare credential-free manager: %v", err)
	}
	defer unit.Close()
	t.Logf("reserved unit: %s; retain this name for investigation on unknown outcome", unit.Name())
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	err = RunApexLifecycle(ctx, unit, ApexLifecycleConfig{
		Root: cfg.Root, Manifest: manifest, Limits: limits,
		StartupTimeout: 30 * time.Second, CleanupTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("managed preflight or cleanup failed: %v", err)
	}
	t.Log("manager preflight only; CLI execution and synthetic session remain disabled")
}
