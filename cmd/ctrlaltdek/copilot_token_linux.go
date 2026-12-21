//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/netguard"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"golang.org/x/term"
)

func copilotTokenCommand(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("copilot-token", flag.ContinueOnError)
	base := fs.String("runtime-dir", "", "dedicated live trial runtime directory")
	subject := fs.String("subject", "", "expected numeric GitHub user ID")
	expiry := fs.String("expires", "", "token expiry date (YYYY-MM-DD, treated as start of day UTC)")
	initialize := fs.Bool("initialize", false, "initialize the native credential lifecycle once")
	accept := fs.Bool("accept-permissions", false, "confirm only Copilot Requests is granted and accept unverified permissions and expiry")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *base == "" || *subject == "" || *expiry == "" || !*accept {
		return errors.New("runtime directory, subject, expiry and permission confirmation are required")
	}
	userID, err := strconv.ParseUint(*subject, 10, 64)
	if err != nil || userID == 0 || strconv.FormatUint(userID, 10) != *subject {
		return errors.New("subject must be a numeric GitHub user ID")
	}
	expires, err := time.Parse("2006-01-02", *expiry)
	if err != nil || !expires.After(time.Now().Add(time.Hour)) {
		return errors.New("token expiry must be a future date with more than one hour remaining")
	}
	if netguard.ProxyConfigured() {
		return netguard.ErrProxyConfigured
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("token provisioning requires an interactive trusted terminal")
	}
	root, err := filepath.Abs(*base)
	if err != nil {
		return err
	}
	if err := store.CheckOutsideWorktree(root); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	identityRoute, err := copilotauth.DirectIdentityRoute(ctx)
	if err != nil {
		return err
	}
	id, dir, err := profile.Open(root, profile.Live)
	if err != nil {
		return err
	}
	osVault, err := vault.NewLinuxCopilotOS(dir, string(id.Installation), string(id.Profile))
	if err != nil {
		return err
	}
	if *initialize {
		if err := osVault.InitializeCredentialLifecycle(ctx); err != nil {
			return fmt.Errorf("initialize native credential lifecycle: %w", err)
		}
	}
	fmt.Fprintln(os.Stderr, "The token will be sent to api.github.com to verify identity; permissions and expiry are operator-asserted.")
	token, err := readTerminalSecret("Fine-grained GitHub token: ")
	if err != nil {
		return err
	}
	defer clear(token)
	if netguard.ProxyConfigured() {
		return netguard.ErrProxyConfigured
	}
	provider, err := copilotauth.NewGitHubFineGrainedProvider(*subject, identityRoute, *accept,
		func(context.Context) (copilotauth.Secret, time.Time, error) {
			return copilotauth.Secret(token), expires, nil
		})
	if err != nil {
		return err
	}
	manager, err := copilotauth.New(osVault, provider, copilotauth.Binding{
		Installation: string(id.Installation), Profile: string(id.Profile),
		ClientID: copilotauth.FineGrainedClientID, Subject: *subject,
	})
	if err != nil {
		return err
	}
	if err := manager.Acquire(ctx); err != nil {
		return fmt.Errorf("credential authorization failed; do not retry an uncertain authorization without revoking it: %w", err)
	}
	_, err = fmt.Fprintln(out, "Copilot trial token stored in the OS keyring; live inference remains disabled.")
	return err
}
