package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
)

func TestVaultHintOnlyForCredentialStoreRefusal(t *testing.T) {
	err := fmt.Errorf("open: %w (os-keychain:secret-service: missing)", store.ErrVaultUnavailable)
	if h := vaultHint(err); !strings.Contains(h, "locked or unreachable") || strings.Contains(h, "missing") {
		t.Fatalf("hint = %q", h)
	}
	if h := vaultHint(errors.New("listen: address in use")); h != "" {
		t.Fatalf("unrelated error got hint %q", h)
	}
}
