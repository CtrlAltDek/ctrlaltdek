// Command ctrlaltdek runs the CtrlAltDek broker and browser client.
package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/agent"
	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/connector/gitlocal"
	"github.com/ctrlaltdek/ctrlaltdek/internal/connector/httpsrc"
	"github.com/ctrlaltdek/ctrlaltdek/internal/netguard"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/server"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/version"
	"github.com/ctrlaltdek/ctrlaltdek/web"
	"golang.org/x/term"
)

const usage = `CtrlAltDek — give your agents a screen of their own without giving them control of yours.

Usage:
  ctrlaltdek serve   [flags]   Run the broker and browser client (fixture profile by default)
  ctrlaltdek pairing-token <socket>  Request one fresh code from a local broker
  ctrlaltdek doctor  [flags]   Report platform capabilities (credential store, runtime dir, agents)
  ctrlaltdek vault   <command> Manage the local encrypted vault from a trusted terminal
  ctrlaltdek copilot-token [flags]  Experimental token provisioning (inference disabled)
  ctrlaltdek routes  [--mode]  Print the activity route and egress manifest (JSON)
  ctrlaltdek migrate-profile --runtime-dir <dir>  Move a pre-profile disk store into the fixture profile
  ctrlaltdek version           Print build information

Run 'ctrlaltdek <command> -h' for flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "pairing-token":
		if len(os.Args) != 3 {
			err = errors.New("usage: ctrlaltdek pairing-token <socket>")
		} else {
			err = requestPairingToken(os.Args[2], os.Stdout)
		}
	case "doctor":
		err = doctor(os.Args[2:], os.Stdout)
	case "vault":
		err = vaultCommand(os.Args[2:], os.Stdout)
	case "copilot-token":
		err = copilotTokenCommand(os.Args[2:], os.Stdout)
	case "routes":
		err = routes(os.Args[2:], os.Stdout)
	case "migrate-profile":
		err = migrateProfile(os.Args[2:], os.Stdout)
	case "version", "--version", "-v":
		b, _ := json.MarshalIndent(version.Get(), "", "  ")
		fmt.Println(string(b))
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ctrlaltdek:", err)
		if hint := vaultHint(err); hint != "" {
			fmt.Fprintln(os.Stderr, hint)
		}
		os.Exit(1)
	}
}

// vaultHint explains a fail-closed credential-store refusal. The service
// serves nothing in this state, so the operator sees this on stderr or in the
// journal rather than in the browser.
func vaultHint(err error) string {
	if !errors.Is(err, store.ErrVaultUnavailable) {
		return ""
	}
	return "ctrlaltdek: the OS credential store is locked or unreachable, so encrypted storage was not opened and nothing is being served. " +
		"Unlock the keychain for this user (after a reboot it stays locked until unlocked), then restart the service. " +
		"Run `ctrlaltdek doctor` to check key custody. See docs/RUNNING.md (OS keychain unlock after a reboot)."
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:7317", "listen address")
	allowNonLoopback := fs.Bool("allow-nonloopback", false, "permit binding a non-loopback address (pairing is still required)")
	tlsCert := fs.String("tls-cert", "", "TLS certificate PEM file")
	tlsKey := fs.String("tls-key", "", "TLS private key PEM file")
	var hosts multiFlag
	fs.Var(&hosts, "allow-host", "additional exact Host header value accepted (repeatable), e.g. gaia.local:7317")
	modeFlag := fs.String("mode", "fixture", "profile: fixture (offline simulation, the default) or live (operator-registered read-only sources only)")
	storeMode := fs.String("store", "memory", "runtime storage: memory or disk")
	dir := fs.String("runtime-dir", "", "runtime base directory for --store disk; each profile uses its own subdirectory (default: platform app-data dir)")
	vaultKind := fs.String("vault", "", "storage key custody: fixture, memory, os or local (experimental, operator-unlocked)")
	var gitRepos multiFlag
	fs.Var(&gitRepos, "git-repo", "live profile: local Git repository to read commit metadata from (repeatable; read-only, no network)")
	httpSources := fs.String("http-sources", "", "live profile: operator config file registering read-only HTTP JSON/RSS/Atom sources (default: none, no egress)")
	copilotCredentials := fs.Bool("enable-copilot-credential-setup", false, "enable experimental HTTPS Copilot token setup (does not enable inference)")
	apexTrialConfig := fs.String("apex-trial-config", "", "root-owned configuration for a time-bound experimental inference trial")
	inferenceConfig := fs.String("inference-config", "", "root-owned production provider/runtime configuration for user-requested inference")
	extra := fs.Int("fixture-sources", 0, "fixture profile: additional synthetic sources (benchmarks)")
	speed := fs.Duration("fixture-speed", time.Second, "fixture profile: collector interval unit")
	tokenFile := fs.String("pairing-token-file", "", "also write the pairing token to this file (mode 0600)")
	pairSocket := fs.String("pairing-socket", "", "issue codes on demand via a private Unix socket instead of printing a startup link")
	logLevel := fs.String("log-level", "warn", "log level: debug, info, warn, error")
	fs.Parse(args)

	if *pairSocket != "" && *tokenFile != "" {
		return errors.New("--pairing-socket and --pairing-token-file are mutually exclusive")
	}
	tlsConfig, err := serverTLS(*tlsCert, *tlsKey)
	if err != nil {
		return err
	}

	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*logLevel)); err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))

	host, port, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	loopback := ip != nil && ip.IsLoopback() || host == "localhost"
	if !loopback && !*allowNonLoopback {
		return fmt.Errorf("refusing to listen on non-loopback address %s without --allow-nonloopback", host)
	}
	mode := store.Mode(*storeMode)
	pmode, err := profile.ParseMode(*modeFlag)
	if err != nil {
		return err
	}
	if pmode == profile.Live && !loopback && tlsConfig == nil {
		return errors.New("non-loopback live access requires TLS")
	}
	if err := checkModeFlags(fs, pmode); err != nil {
		return err
	}
	vk := *vaultKind
	rd := *dir
	if mode == store.Disk && rd == "" {
		if rd, err = store.DefaultDir(); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var hs0 *httpsrc.Config
	if *httpSources != "" {
		if hs0, err = httpsrc.Load(*httpSources); err != nil {
			return fmt.Errorf("--http-sources: %w", err)
		}
	}
	var repos []gitlocal.Repo
	for _, p := range gitRepos {
		r, err := gitlocal.NewRepo(p)
		if err != nil {
			return err
		}
		repos = append(repos, r)
	}
	var localPassphrase []byte
	if vk == "local" {
		if pmode != profile.Live || mode != store.Disk {
			return errors.New("--vault local requires --mode live --store disk")
		}
		localPassphrase, err = readTerminalSecret("Vault passphrase: ")
		if err != nil {
			return err
		}
		defer clear(localPassphrase)
	}
	cfg := app.Config{Mode: pmode, Store: mode, Dir: rd, StorageVault: vk, LocalVaultPassphrase: localPassphrase, HTTPSources: hs0, GitRepos: repos}
	if pmode == profile.Fixture {
		cfg.ExtraSources, cfg.Speed, cfg.Seed = *extra, *speed, 2026
	}
	if *apexTrialConfig != "" && *inferenceConfig != "" {
		return errors.New("--inference-config and --apex-trial-config are mutually exclusive")
	}
	runtimeConfig := *apexTrialConfig
	if *inferenceConfig != "" {
		runtimeConfig = *inferenceConfig
	}
	if runtimeConfig != "" && (pmode != profile.Live || mode != store.Disk || tlsConfig == nil || vk != "" && vk != "os") {
		return errors.New("configured inference requires HTTPS and a persistent live profile with OS key custody")
	}
	trial, err := newApexTrialStartup(runtimeConfig)
	if err != nil {
		return err
	}
	if *inferenceConfig != "" && !trial.production() {
		return errors.New("--inference-config requires production provider settings, not a trial approval")
	}
	if trial != nil {
		cfg.ApexTrialSetup = trial.bind
	}
	a, err := app.New(ctx, cfg)
	if err != nil {
		return err
	}
	defer a.Close()

	credentials, err := setupCopilotCredentials(a, *copilotCredentials, tlsConfig != nil)
	if err != nil {
		return err
	}
	allowed := []string{"127.0.0.1:" + port, "localhost:" + port, "[::1]:" + port}
	allowed = append(allowed, hosts...)
	srv, err := trial.server(a, web.Static(), server.Options{AllowedHosts: allowed, Logger: logger, TLSOnly: tlsConfig != nil, CopilotCredentials: credentials})
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	errCh := make(chan error, 2)
	if *pairSocket != "" {
		local, err := listenPairing(*pairSocket)
		if err != nil {
			return err
		}
		defer local.Close()
		go func() { errCh <- servePairing(local, srv.IssuePairingToken, logger) }()
	}
	a.Start(ctx)
	v := version.Get()
	fmt.Printf("CtrlAltDek %s (%s) — %s\n", v.Version, v.Platform, a.ModeInfo(ctx).Label)
	fmt.Printf("Profile: %s %s · storage: %s", a.Profile.Mode, a.Profile.Profile, mode)
	if mode == store.Disk {
		fmt.Printf(" at %s", a.Store.Dir)
	}
	st := a.StorageVault.Status(ctx)
	fmt.Printf(" · key custody: %s (%s)\n", st.Backend, st.State)
	if m := a.ModeInfo(ctx); len(m.LiveSources) > 0 {
		fmt.Printf("LIVE read-only sources: %s — egress: %s\n", strings.Join(m.LiveSources, ", "), m.Egress)
	}
	scheme := "http"
	if tlsConfig != nil {
		scheme = "https"
		ln = tls.NewListener(ln, tlsConfig)
	}
	fmt.Printf("Listening on %s://%s\n", scheme, ln.Addr())
	if *pairSocket == "" {
		token := srv.IssuePairingToken()
		if *tokenFile != "" {
			if err := os.WriteFile(*tokenFile, []byte(token+"\n"), 0o600); err != nil {
				return err
			}
		}
		if tlsConfig != nil {
			fmt.Printf("Pairing code (single use, 24 hours or until restart): %s\n", token)
		} else {
			fmt.Printf("Pair this browser (single use, 24 hours or until restart): http://127.0.0.1:%s/#pair=%s\n", port, token)
		}
	}

	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelWarn)}
	go func() { errCh <- hs.Serve(ln) }()
	select {
	case <-ctx.Done():
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = hs.Shutdown(sctx)
	fmt.Println("CtrlAltDek stopped.")
	return nil
}

func serverTLS(certPath, keyPath string) (*tls.Config, error) {
	if certPath == "" && keyPath == "" {
		return nil, nil
	}
	if certPath == "" || keyPath == "" {
		return nil, errors.New("--tls-cert and --tls-key must be provided together")
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		return nil, fmt.Errorf("load TLS certificate: %w", err)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			pair, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				return nil, err
			}
			return &pair, nil
		},
	}, nil
}

// checkModeFlags rejects explicitly set flags that belong to the other profile.
func checkModeFlags(fs *flag.FlagSet, m profile.Mode) error {
	foreign := map[string]profile.Mode{"fixture-sources": profile.Fixture, "fixture-speed": profile.Fixture, "http-sources": profile.Live, "git-repo": profile.Live}
	var bad []string
	fs.Visit(func(f *flag.Flag) {
		if owner, ok := foreign[f.Name]; ok && owner != m {
			bad = append(bad, "--"+f.Name+" ("+string(owner)+" profile only)")
		}
	})
	if len(bad) > 0 {
		return fmt.Errorf("%w in the %s profile: %s", app.ErrMixedInput, m, strings.Join(bad, ", "))
	}
	return nil
}

func routes(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("routes", flag.ExitOnError)
	modeFlag := fs.String("mode", "fixture", "profile whose default route manifest to print: fixture or live")
	fs.Parse(args)
	m, err := profile.ParseMode(*modeFlag)
	if err != nil {
		return err
	}
	a, err := app.New(context.Background(), app.Config{Mode: m, Store: store.Memory})
	if err != nil {
		return err
	}
	defer a.Close()
	srv := server.New(a, web.Static(), server.Options{})
	b, _ := json.MarshalIndent(srv.Manifest(), "", "  ")
	_, err = fmt.Fprintln(w, string(b))
	return err
}

// migrateProfile moves a pre-profile disk store into the fixture profile. It
// only runs when the operator asks for it, against the directory they name.
func migrateProfile(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("migrate-profile", flag.ExitOnError)
	dir := fs.String("runtime-dir", "", "runtime base directory holding the pre-profile store (required)")
	fs.Parse(args)
	if *dir == "" {
		return errors.New("migrate-profile: --runtime-dir is required; it is never inferred")
	}
	rep, err := store.MigrateLegacy(context.Background(), *dir, vault.NewOS())
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	_, err = fmt.Fprintln(w, string(b))
	return err
}

func vaultCommand(args []string, w io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: ctrlaltdek vault init|change-passphrase|rotate-master-key|backup|restore|export-root-key|import-root-key")
	}
	switch args[0] {
	case "init":
		return vaultInit(args[1:], w)
	case "change-passphrase":
		return vaultWithUnlock(args[1:], "change-passphrase", func(v *vault.Local, _ string) error {
			next, err := readTerminalSecret("New vault passphrase: ")
			if err != nil {
				return err
			}
			defer clear(next)
			confirm, err := readTerminalSecret("Repeat new vault passphrase: ")
			if err != nil {
				return err
			}
			defer clear(confirm)
			if subtle.ConstantTimeCompare(next, confirm) != 1 {
				return errors.New("new passphrases do not match")
			}
			return v.ChangePassphrase(context.Background(), next)
		})
	case "rotate-master-key":
		return vaultWithUnlock(args[1:], "rotate-master-key", func(v *vault.Local, _ string) error {
			return v.RotateMasterKey(context.Background())
		})
	case "export-root-key":
		return rootKeyCommand(args[1:], w, true)
	case "import-root-key":
		return rootKeyCommand(args[1:], w, false)
	case "backup":
		return vaultBackup(args[1:])
	case "restore":
		return vaultRestore(args[1:], w)
	default:
		return fmt.Errorf("unknown vault command %q", args[0])
	}
}

func vaultInit(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("vault init", flag.ExitOnError)
	base := fs.String("runtime-dir", "", "runtime base directory (default: platform application-data directory)")
	mode := fs.String("mode", string(profile.Live), "profile mode; local vault is live-profile only")
	fs.Parse(args)
	if *mode != string(profile.Live) {
		return errors.New("local vault initialization is restricted to --mode live")
	}
	runtimeBase, err := resolveRuntimeBase(*base)
	if err != nil {
		return err
	}
	if err := store.CheckOutsideWorktree(runtimeBase); err != nil {
		return err
	}
	id, dir, err := profile.Open(runtimeBase, profile.Live)
	if err != nil {
		return err
	}
	local, err := vault.NewLocal(dir, id)
	if err != nil {
		return err
	}
	passphrase, err := readTerminalSecret("New vault passphrase (12+ UTF-8 bytes): ")
	if err != nil {
		return err
	}
	defer clear(passphrase)
	confirm, err := readTerminalSecret("Repeat new vault passphrase: ")
	if err != nil {
		return err
	}
	defer clear(confirm)
	if subtle.ConstantTimeCompare(passphrase, confirm) != 1 {
		return errors.New("new passphrases do not match")
	}
	if err := local.Initialize(context.Background(), passphrase); err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "Initialized encrypted local vault for live profile %s under %s. The vault is locked; serve prompts for operator unlock.\n", id.Profile, dir)
	return err
}

func vaultWithUnlock(args []string, command string, action func(*vault.Local, string) error) error {
	fs := flag.NewFlagSet("vault "+command, flag.ExitOnError)
	base := fs.String("runtime-dir", "", "runtime base directory (default: platform application-data directory)")
	fs.Parse(args)
	runtimeBase, err := resolveRuntimeBase(*base)
	if err != nil {
		return err
	}
	id, dir, err := openExistingLiveProfile(runtimeBase)
	if err != nil {
		return err
	}
	local, err := vault.NewLocal(dir, id)
	if err != nil {
		return err
	}
	passphrase, err := readTerminalSecret("Vault passphrase: ")
	if err != nil {
		return err
	}
	if err := local.Unlock(context.Background(), passphrase); err != nil {
		clear(passphrase)
		return err
	}
	clear(passphrase)
	defer local.Lock()
	return action(local, dir)
}

// rootKeyCommand exports or restores the OS-keychain store root key under a
// recovery passphrase. It needs an interactive terminal and an unlocked
// keychain, and it is not recorded in the audit chain because it runs offline
// from the service.
func rootKeyCommand(args []string, w io.Writer, export bool) error {
	name := "vault import-root-key"
	if export {
		name = "vault export-root-key"
	}
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	base := fs.String("runtime-dir", "", "runtime base directory (default: platform application-data directory)")
	file := fs.String("file", "", "recovery file: a new private file to write (export) or an existing file to read (import)")
	fs.Parse(args)
	if *file == "" {
		return fmt.Errorf("%s requires --file", name)
	}
	runtimeBase, err := resolveRuntimeBase(*base)
	if err != nil {
		return err
	}
	id, dir, err := openExistingLiveProfile(runtimeBase)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pass, err := readTerminalSecret("Recovery passphrase: ")
	if err != nil {
		return err
	}
	defer clear(pass)
	if err := ctx.Err(); err != nil {
		return err
	}
	if export {
		confirm, err := readTerminalSecret("Repeat recovery passphrase: ")
		if err != nil {
			return err
		}
		defer clear(confirm)
		if err := ctx.Err(); err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(pass, confirm) != 1 {
			return errors.New("recovery passphrases do not match")
		}
		if err := store.ExportRootKey(ctx, vault.NewOS(), id, dir, pass, *file); err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "Wrote the wrapped store root key to %s.\nKeep the file and the passphrase apart and offline. Anyone with both and the store files can read the data. It does not include the Copilot token or other credentials; provision those again after a restore.\n", *file)
		return err
	}
	if err := store.ImportRootKey(ctx, vault.NewOS(), id, dir, pass, *file); err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, "Restored the store root key into the OS credential store. Start the service and verify the store opens.")
	return err
}

func vaultBackup(args []string) error {
	fs := flag.NewFlagSet("vault backup", flag.ExitOnError)
	base := fs.String("runtime-dir", "", "runtime base directory (default: platform application-data directory)")
	output := fs.String("output", "", "new private destination for an encrypted vault-only backup")
	fs.Parse(args)
	if *output == "" {
		return errors.New("vault backup requires --output")
	}
	return vaultWithUnlock([]string{"--runtime-dir", *base}, "backup", func(v *vault.Local, _ string) error {
		return v.Backup(context.Background(), *output)
	})
}

func vaultRestore(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("vault restore", flag.ExitOnError)
	base := fs.String("runtime-dir", "", "existing runtime base directory (default: platform application-data directory)")
	input := fs.String("input", "", "encrypted vault-only backup to restore")
	fs.Parse(args)
	if *input == "" {
		return errors.New("vault restore requires --input")
	}
	runtimeBase, err := resolveRuntimeBase(*base)
	if err != nil {
		return err
	}
	id, dir, err := openExistingLiveProfile(runtimeBase)
	if err != nil {
		return err
	}
	if err := vault.RestoreBackup(context.Background(), *input, dir, id); err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "Restored encrypted vault file for live profile %s. Verify it by unlocking before starting the broker.\n", id.Profile)
	return err
}

func openExistingLiveProfile(runtimeBase string) (profile.Identity, string, error) {
	if _, err := os.Lstat(filepath.Join(runtimeBase, profile.InstallationFile)); err != nil {
		return profile.Identity{}, "", errors.New("live profile is not initialized; run 'ctrlaltdek vault init' first")
	}
	if _, err := os.Lstat(filepath.Join(runtimeBase, string(profile.Live), profile.ProfileFile)); err != nil {
		return profile.Identity{}, "", errors.New("live profile identity is missing; keep the runtime data and inspect it before recovery")
	}
	return profile.Inspect(runtimeBase, profile.Live)
}

func resolveRuntimeBase(path string) (string, error) {
	if path != "" {
		return filepath.Abs(path)
	}
	return store.DefaultDir()
}

func readTerminalSecret(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("secret input requires an interactive trusted terminal; no stdin, argv or environment fallback is allowed")
	}
	fmt.Fprint(os.Stderr, prompt)
	secret, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		clear(secret)
		return nil, errors.New("could not read secret from terminal")
	}
	return secret, nil
}

func doctor(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	probe := fs.Bool("probe-agents", false, "run detected agent CLIs with --version (empty environment)")
	backend := fs.String("vault", "os", "selected storage-key backend: os or local")
	mode := fs.String("mode", string(profile.Live), "profile to inspect when --vault local is selected")
	base := fs.String("runtime-dir", "", "runtime base directory (default: platform application-data directory)")
	fs.Parse(args)
	ctx := context.Background()
	rep := map[string]any{"version": version.Get(), "os": runtime.GOOS, "arch": runtime.GOARCH, "cpus": runtime.NumCPU()}

	osVault := vault.NewOS().Status(ctx)
	rep["osCredentialStore"] = osVault
	selected := osVault
	runtimeBase, derr := resolveRuntimeBase(*base)
	if derr != nil {
		return derr
	}
	if *backend == "local" {
		if *mode != string(profile.Live) {
			return errors.New("doctor --vault local requires --mode live")
		}
		id, _, err := profile.Inspect(runtimeBase, profile.Live)
		if err != nil {
			selected = vault.Status{Backend: "local-encrypted", Persistent: true, CheckedAt: time.Now().UTC()}
			if errors.Is(err, os.ErrNotExist) {
				selected.State = vault.StateMissing
				selected.UnlockRequired = true
				selected.Detail = "Live profile or local vault is not initialized; run the trusted vault initialization command."
			} else {
				selected.State = vault.StateError
				selected.Detail = "Live profile identity is unavailable or invalid; inspect the runtime directory."
			}
		} else {
			selected = vault.InspectLocal(runtimeBase, id)
		}
	} else if *backend != "os" {
		return errors.New("doctor --vault must be os or local")
	}
	rep["selectedCredentialBackend"] = *backend
	rep["credentialBackendStatus"] = selected
	rep["persistentStorageReady"] = selected.State == vault.StateAvailable
	rep["restartRequiresOperatorUnlock"] = selected.UnlockRequired
	rep["recovery"] = selected.Recovery
	rep["liveOperationsPermitted"] = false
	rep["liveOperationsReason"] = "No credentialed live connector or verified live agent is enabled in this build."
	dir := runtimeBase
	rd := map[string]any{"path": dir}
	if err := store.CheckOutsideWorktree(dir); err != nil {
		rd["error"] = err.Error()
	} else {
		rd["outsideWorktree"] = true
	}
	rep["runtimeDir"] = rd
	var proxies []string
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if _, ok := os.LookupEnv(k); ok {
			proxies = append(proxies, k)
		}
	}
	rep["networkEnvironment"] = map[string]any{"set": proxies, "note": "Only variable names are reported. Fixture mode makes no network requests; opt-in HTTP sources refuse to run while proxy variables are set."}
	var ambient []string
	for _, k := range []string{"GH_TOKEN", "GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DISCORD_TOKEN"} {
		if _, ok := os.LookupEnv(k); ok {
			ambient = append(ambient, k)
		}
	}
	rep["ambientCredentialVariables"] = map[string]any{"present": ambient, "policy": "CtrlAltDek never reads these. Agent workers must run with a minimal environment."}
	rep["agents"] = agent.DetectHarnesses()
	rep["copilot"] = agent.Copilot{Probe: *probe}.Info(ctx)
	_, gitErr := exec.LookPath("git")
	caps := []map[string]string{
		{"capability": "encrypted storage (memory)", "status": "available"},
		{"capability": "encrypted storage (disk)", "status": statusIf(selected.State == vault.StateAvailable, "available", "blocked: selected "+*backend+" vault "+selected.State)},
		{"capability": "fixture profile (default)", "status": "available (offline; simulated sources, agent, vault and outcomes)"},
		{"capability": "live profile (--mode live)", "status": "available (opt-in; separate storage, keys and history; read-only sources only, no agent or provider writes)"},
		{"capability": "live read: local Git (--mode live --git-repo)", "status": statusIf(gitErr == nil, "available (opt-in; read-only, no network)", "unavailable: git not on PATH")},
		{"capability": "live read: HTTP JSON/RSS/Atom (--mode live --http-sources)", "status": statusIf(!netguard.ProxyConfigured(), "available (opt-in; allowlisted public HTTPS GET only)", "blocked: proxy environment set (unsupported, fails closed)")},
		{"capability": "live GitHub reads and provider writes", "status": "disabled (awaiting approved test resources and credentials)"},
		{"capability": "agent: Copilot", "status": "disabled (pending credential custody and isolation approval)"},
	}
	rep["capabilities"] = caps
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Fprintln(w, string(b))
		return nil
	}
	v := version.Get()
	fmt.Fprintf(w, "CtrlAltDek %s · %s · %s\n\n", v.Version, v.Platform, v.GoVersion)
	fmt.Fprintf(w, "OS credential store : %s — %s %s\n", osVault.Backend, osVault.State, osVault.Detail)
	fmt.Fprintf(w, "Selected vault       : %s — %s %s\n", selected.Backend, selected.State, selected.Detail)
	fmt.Fprintf(w, "Persistent storage   : %s\n", statusIf(selected.State == vault.StateAvailable, "ready", "not ready"))
	fmt.Fprintf(w, "Restart unlock       : %s\n", statusIf(selected.UnlockRequired, "operator required", "not required"))
	if selected.Recovery != "" {
		fmt.Fprintf(w, "Recovery             : %s\n", selected.Recovery)
	}
	fmt.Fprintf(w, "Live operations      : disabled (%s)\n", rep["liveOperationsReason"])
	fmt.Fprintf(w, "Runtime directory   : %s", dir)
	if e, ok := rd["error"]; ok {
		fmt.Fprintf(w, " (%v)", e)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Proxy/trust env vars: %s\n", strings.Join(orNone(proxies), ", "))
	fmt.Fprintf(w, "Ambient credentials : %s (never used)\n\n", strings.Join(orNone(ambient), ", "))
	fmt.Fprintln(w, "Capabilities:")
	for _, c := range caps {
		fmt.Fprintf(w, "  %-48s %s\n", c["capability"], c["status"])
	}
	fmt.Fprintln(w, "\nAgent CLIs on PATH (not executed unless --probe-agents):")
	for _, h := range agent.DetectHarnesses() {
		fmt.Fprintf(w, "  %-12s %-4s %s %s\n", h["id"], h["detected"], h["status"], filepath.ToSlash(h["path"]))
	}
	ci := rep["copilot"].(agent.Info)
	if ci.Version != "" {
		fmt.Fprintf(w, "\nCopilot CLI version : %s\n", ci.Version)
	}
	return nil
}

func statusIf(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

func orNone(s []string) []string {
	if len(s) == 0 {
		return []string{"none"}
	}
	return s
}
