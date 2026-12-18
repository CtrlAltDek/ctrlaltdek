package crypt

import (
	"bytes"
	"errors"
	"testing"
)

func TestSealOpenAndTamper(t *testing.T) {
	k, _ := NewKey()
	aad := AAD("inst", "runtime", "view_revisions", "7", "1")
	blob, err := k.Seal([]byte("secret view title"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("secret")) {
		t.Fatal("plaintext visible in ciphertext")
	}
	pt, err := k.Open(blob, aad)
	if err != nil || string(pt) != "secret view title" {
		t.Fatalf("open: %q %v", pt, err)
	}
	for i := range blob {
		mod := append([]byte(nil), blob...)
		mod[i] ^= 0x01
		if _, err := k.Open(mod, aad); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("tamper at byte %d not detected", i)
		}
	}
	if _, err := k.Open(blob, AAD("inst", "runtime", "view_revisions", "8", "1")); err == nil {
		t.Fatal("record swap (different AAD) not detected")
	}
	other, _ := NewKey()
	if _, err := other.Open(blob, aad); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := k.Open(blob[:10], aad); err == nil {
		t.Fatal("truncated blob accepted")
	}
}

func TestNonceUniqueness(t *testing.T) {
	k, _ := NewKey()
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		b, _ := k.Seal([]byte("x"), nil)
		n := string(b[1+keyIDSize : 1+keyIDSize+nonceSize])
		if seen[n] {
			t.Fatal("nonce reuse")
		}
		seen[n] = true
	}
}

func TestWrapUnwrap(t *testing.T) {
	root, _ := NewKey()
	dk, _ := NewKey()
	w, err := root.Wrap(dk, "inst-1", "policy")
	if err != nil {
		t.Fatal(err)
	}
	got, err := root.Unwrap(w, "inst-1", "policy")
	if err != nil || !bytes.Equal(got.Bytes(), dk.Bytes()) {
		t.Fatal("unwrap mismatch")
	}
	if _, err := root.Unwrap(w, "inst-1", "runtime"); err == nil {
		t.Fatal("partition substitution accepted")
	}
	if _, err := root.Unwrap(w, "inst-2", "policy"); err == nil {
		t.Fatal("installation substitution accepted")
	}
}
