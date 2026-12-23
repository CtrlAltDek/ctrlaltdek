//go:build linux && cad_synthetic_apex

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

func TestRequestIsBoundedToSyntheticUnit(t *testing.T) {
	valid := []string{"ctrlaltdek-apex-0123456789abcdef0123456789abcdef.service",
		"123", "456", "789", "/opt/apex", "/opt/apex-manifest", strings.Repeat("a", 64)}
	if _, err := parseRequest(valid); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]string{
		nil, valid[:6], append(slices.Clone(valid), "extra"),
		{"other.service", "123", "456", "789", "/opt/apex", "/opt/manifest", strings.Repeat("a", 64)},
		{"ctrlaltdek-apex-00000000000000000000000000000000.service", "123", "456", "789", "/opt/apex", "/opt/manifest", strings.Repeat("a", 64)},
		{valid[0], "1", "456", "789", valid[4], valid[5], valid[6]},
		{valid[0], "123", "0", "789", valid[4], valid[5], valid[6]},
		{valid[0], "123", "456", "123", valid[4], valid[5], valid[6]},
		{valid[0], "123", "456", "789", "/", valid[5], valid[6]},
		{valid[0], "123", "456", "789", valid[4], "/opt/../etc", valid[6]},
		{valid[0], "123", "456", "789", valid[4], valid[5], strings.Repeat("g", 64)},
	} {
		if _, err := parseRequest(invalid); err == nil {
			t.Fatalf("unsafe request accepted: %q", invalid)
		}
	}
}

func TestManifestRejectsUntrustedPath(t *testing.T) {
	if _, err := readManifest("/proc/self/status", strings.Repeat("0", 64)); err == nil {
		t.Fatal("proc symlink accepted")
	}
}

func TestManifestRequiresDigestAndGuard(t *testing.T) {
	raw := []byte(`[{"Path":"opt/ctrlaltdek/exec-guard","SHA256":"` + guardHash + `","Executable":true}]`)
	digest := func(b []byte) string {
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}
	if _, err := decodeManifest(raw, digest(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeManifest(raw, strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong manifest digest accepted")
	}
	for _, invalid := range [][]byte{
		[]byte(`[]`), append(slices.Clone(raw), []byte(` {}`)...),
		[]byte(`[{"Path":"opt/ctrlaltdek/exec-guard","SHA256":"` + guardHash + `","Executable":true,"Extra":1}]`),
		make([]byte, 1<<20+1),
	} {
		if _, err := decodeManifest(invalid, digest(invalid)); err == nil {
			t.Fatal("invalid manifest accepted")
		}
	}
}
