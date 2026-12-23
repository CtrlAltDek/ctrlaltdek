//go:build linux

package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
)

func TestCopilotTokenRejectsInvalidInputBeforeCreatingProfile(t *testing.T) {
	root := filepath.Join(t.TempDir(), "runtime")
	for _, args := range [][]string{
		{},
		{"--runtime-dir", root, "--subject", "123", "--expires", "2099-01-01"},
		{"--runtime-dir", root, "--subject", "0123", "--expires", "2099-01-01", "--accept-permissions"},
		{"--runtime-dir", root, "--subject", "123", "--expires", "2000-01-01", "--accept-permissions"},
	} {
		if err := copilotTokenCommand(args, io.Discard); err == nil {
			t.Fatalf("accepted invalid token provisioning arguments: %v", args)
		}
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("invalid input created a runtime profile")
	}
}

func TestCopilotTokenRefusesNonTerminalBeforeInitialization(t *testing.T) {
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(name, "")
	}
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	old := os.Stdin
	os.Stdin = read
	defer func() { os.Stdin = old }()
	root := filepath.Join(t.TempDir(), "runtime")
	err = copilotTokenCommand([]string{
		"--runtime-dir", root, "--subject", "123", "--expires", "2099-01-01",
		"--accept-permissions", "--initialize",
	}, io.Discard)
	if err == nil {
		t.Fatal("non-terminal token provisioning was accepted")
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("non-terminal invocation created a runtime profile")
	}
}

func TestDirectIdentityRouteRejectsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := copilotauth.DirectIdentityRoute(ctx); err == nil {
		t.Fatal("cancelled context accepted")
	}
}
