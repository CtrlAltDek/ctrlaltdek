// Command ctrlaltdek runs the CtrlAltDek broker and browser client.
package main

import (
	"context"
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
	"github.com/ctrlaltdek/ctrlaltdek/internal/server"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/version"
	"github.com/ctrlaltdek/ctrlaltdek/web"
)

const usage = `CtrlAltDek — give your agents a screen of their own without giving them control of yours.

Usage:
  ctrlaltdek serve   [flags]   Run the broker and browser client (fixture mode)
  ctrlaltdek pairing-token <socket>  Request one fresh code from a local broker
  ctrlaltdek doctor  [flags]   Report platform capabilities (credential store, runtime dir, agents)
  ctrlaltdek routes            Print the activity route and egress manifest (JSON)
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
	case "routes":
		err = routes(os.Stdout)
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
		os.Exit(1)
	}
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:7317", "listen address")
	allowNonLoopback := fs.Bool("allow-nonloopback", false, "permit binding a non-loopback address (pairing is still required)")
	var hosts multiFlag
	fs.Var(&hosts, "allow-host", "additional exact Host header value accepted (repeatable), e.g. gaia.local:7317")
	fixtureMode := fs.Bool("fixture", true, "fixture mode: simulated sources and outcomes, no external effects")
	storeMode := fs.String("store", "memory", "runtime storage: memory or disk")
	dir := fs.String("runtime-dir", "", "runtime data directory for --store disk (default: platform app-data dir)")
	vaultKind := fs.String("vault", "", "storage key custody: fixture (memory only) or os (OS credential store)")
	var gitRepos multiFlag
	fs.Var(&gitRepos, "git-repo", "local Git repository to read commit metadata from (repeatable; read-only, no network)")
	httpSources := fs.String("http-sources", "", "operator config file registering live read-only HTTP JSON/RSS/Atom sources (default: none, no egress)")
	extra := fs.Int("fixture-sources", 0, "additional synthetic fixture sources (benchmarks)")
	speed := fs.Duration("fixture-speed", time.Second, "fixture collector interval unit")
	tokenFile := fs.String("pairing-token-file", "", "also write the pairing token to this file (mode 0600)")
	pairSocket := fs.String("pairing-socket", "", "issue codes on demand via a private Unix socket instead of printing a startup link")
	logLevel := fs.String("log-level", "warn", "log level: debug, info, warn, error")
	fs.Parse(args)

	if *pairSocket != "" && *tokenFile != "" {
		return errors.New("--pairing-socket and --pairing-token-file are mutually exclusive")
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
	if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && host != "localhost" && !*allowNonLoopback {
		return fmt.Errorf("refusing to listen on non-loopback address %s without --allow-nonloopback", host)
	}
	mode := store.Mode(*storeMode)
	vk := *vaultKind
	if vk == "" {
		vk = "fixture"
		if mode == store.Disk {
			vk = "os"
		}
	}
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
	a, err := app.New(ctx, app.Config{Fixture: *fixtureMode, Store: mode, Dir: rd, StorageVault: vk, ExtraSources: *extra, Speed: *speed, Seed: 2026, HTTPSources: hs0, GitRepos: repos})
	if err != nil {
		return err
	}
	defer a.Close()

	allowed := []string{"127.0.0.1:" + port, "localhost:" + port, "[::1]:" + port}
	allowed = append(allowed, hosts...)
	srv := server.New(a, web.Static(), server.Options{AllowedHosts: allowed, Logger: logger})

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
	fmt.Printf("Storage: %s", mode)
	if mode == store.Disk {
		fmt.Printf(" at %s", a.Store.Dir)
	}
	st := a.StorageVault.Status(ctx)
	fmt.Printf(" · key custody: %s (%s)\n", st.Backend, st.State)
	if m := a.ModeInfo(ctx); len(m.LiveSources) > 0 {
		fmt.Printf("LIVE read-only sources: %s — egress: %s\n", strings.Join(m.LiveSources, ", "), m.Egress)
	}
	fmt.Printf("Listening on http://%s\n", ln.Addr())
	if *pairSocket == "" {
		token := srv.IssuePairingToken()
		if *tokenFile != "" {
			if err := os.WriteFile(*tokenFile, []byte(token+"\n"), 0o600); err != nil {
				return err
			}
		}
		fmt.Printf("Pair this browser (single use, 15 min): http://127.0.0.1:%s/#pair=%s\n", port, token)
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

func routes(w io.Writer) error {
	a, err := app.New(context.Background(), app.Config{Fixture: true, Store: store.Memory})
	if err != nil {
		return err
	}
	defer a.Close()
	srv := server.New(a, web.Static(), server.Options{})
	b, _ := json.MarshalIndent(srv.Manifest(), "", "  ")
	_, err = fmt.Fprintln(w, string(b))
	return err
}

func doctor(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	probe := fs.Bool("probe-agents", false, "run detected agent CLIs with --version (empty environment)")
	fs.Parse(args)
	ctx := context.Background()
	rep := map[string]any{"version": version.Get(), "os": runtime.GOOS, "arch": runtime.GOARCH, "cpus": runtime.NumCPU()}

	vs := vault.NewOS().Status(ctx)
	rep["osCredentialStore"] = vs
	dir, derr := store.DefaultDir()
	rd := map[string]any{"path": dir}
	if derr != nil {
		rd["error"] = derr.Error()
	} else if err := store.CheckOutsideWorktree(dir); err != nil {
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
		{"capability": "encrypted storage (disk)", "status": statusIf(vs.State == vault.StateAvailable, "available", "blocked: OS credential store "+vs.State)},
		{"capability": "fixture mode", "status": "available"},
		{"capability": "live read: local Git (--git-repo)", "status": statusIf(gitErr == nil, "available (opt-in; read-only, no network)", "unavailable: git not on PATH")},
		{"capability": "live read: HTTP JSON/RSS/Atom (--http-sources)", "status": statusIf(!netguard.ProxyConfigured(), "available (opt-in; allowlisted public HTTPS GET only)", "blocked: proxy environment set (unsupported, fails closed)")},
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
	fmt.Fprintf(w, "OS credential store : %s — %s %s\n", vs.Backend, vs.State, vs.Detail)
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
