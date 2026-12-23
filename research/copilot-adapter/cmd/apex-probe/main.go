// apex-probe is an offline laboratory driver, not a production adapter.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/research/copilot-adapter/adapter"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
	"golang.org/x/sys/unix"
)

type denyTransport struct{ attempts atomic.Int64 }

func (d *denyTransport) RoundTrip(*http.Request) (*http.Response, error) {
	d.attempts.Add(1)
	return nil, errors.New("offline laboratory transport")
}

func sessionFailureClass(err error) string {
	if err == nil {
		return "nil-session"
	}
	message := strings.ToLower(err.Error())
	var classes []string
	for _, word := range []string{
		"sandbox", "auth", "token", "credential", "model", "network", "transport",
		"discover", "file", "config", "tool", "cwd", "permission", "denied",
		"missing", "unsupported", "unavailable", "internal", "invalid", "required",
		"failed", "copilot", "bubblewrap", "bwrap", "no such host", "resolution",
		"dns", "resolve", "proxy", "unauthorized", "enotfound", "request",
		"exchange", "scope", "endpoint", "scheme", "url", "tls", "connect", "401",
	} {
		if strings.Contains(message, word) {
			classes = append(classes, word)
		}
	}
	if len(classes) == 0 {
		return "other"
	}
	return strings.Join(classes, ",")
}

func sessionBlockedOffline(err error, ctx context.Context, delivered, before, after int64) bool {
	if err == nil || ctx.Err() != nil || delivered == 0 {
		return false
	}
	message := strings.ToLower(err.Error())
	return (after > before && strings.Contains(message, "proxy")) ||
		(strings.Contains(message, "network") && strings.Contains(message, "token"))
}

func readLabRequest(r io.Reader) (adapterprotocol.Request, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return adapterprotocol.Request{}, errors.New("laboratory request unavailable")
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > 4096 {
		return adapterprotocol.Request{}, errors.New("laboratory request rejected")
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return adapterprotocol.Request{}, errors.New("laboratory request unavailable")
	}
	return adapterprotocol.DecodeRequest(raw, time.Now())
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	os.Clearenv()
	if os.Geteuid() == 0 {
		return errors.New("probe requires an unprivileged sandbox")
	}
	dir, err := os.MkdirTemp("/run", "cad-apex-")
	if err != nil {
		return errors.New("private state unavailable")
	}
	defer os.RemoveAll(dir)
	transport := &denyTransport{}
	opts, err := adapter.SyntheticOptions(dir, transport)
	if err != nil {
		return errors.New("synthetic options unavailable")
	}
	var websockets atomic.Int64
	var proxyRequests atomic.Int64
	opts.Network = &copilot.NetworkConfig{
		Scope: copilot.NetworkScopeRuntime,
		ResolveProxy: func(context.Context, copilot.NetworkResolveProxyRequest) (string, error) {
			proxyRequests.Add(1)
			return "", errors.New("offline laboratory proxy denied")
		},
	}
	opts.Models.RequestHandler.OpenWebSocket = func(*copilot.CopilotRequestContext) (copilot.CopilotWebSocketHandler, error) {
		websockets.Add(1)
		return nil, errors.New("offline laboratory websocket")
	}
	opts.Runtime = copilot.SpawnedStdioConnection{
		Path: "/opt/ctrlaltdek/exec-guard", BaseDirectory: dir, WorkingDirectory: dir,
		Env: []string{"HOME=" + dir, "XDG_CONFIG_HOME=" + dir, "XDG_CACHE_HOME=" + dir, "XDG_DATA_HOME=" + dir,
			"COPILOT_PKG_CACHE_HOME=/opt/ctrlaltdek/cache"},
	}
	fmt.Println("ready-for-independent-inspection")
	var signal [1]byte
	if _, err := io.ReadFull(os.Stdin, signal[:]); err != nil || signal[0] != 's' {
		return errors.New("inspection authorization unavailable")
	}
	req, err := readLabRequest(os.Stdin)
	if err != nil {
		return errors.New("synthetic broker request unavailable")
	}
	channel, err := newLabChannel(os.Stdin, os.Stdout)
	if err != nil {
		return errors.New("synthetic broker channel unavailable")
	}
	defer channel.Close()
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err == nil {
			_ = unix.Close(fd)
			return errors.New("IP socket unexpectedly permitted")
		}
		if !errors.Is(err, unix.EAFNOSUPPORT) && !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EACCES) {
			return errors.New("IP socket probe failed unexpectedly")
		}
	}
	fmt.Println("ip-sockets-denied")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	credential, err := adapterprotocol.NewSyntheticCredentialClient(ctx, channel, req)
	if err != nil {
		return errors.New("synthetic credential channel unavailable")
	}
	defer credential.Close()
	client := copilot.NewClient(opts)
	defer client.ForceStop()
	if err := client.Start(ctx); err != nil {
		fmt.Println("runtime-start-failed")
		return errors.New("runtime startup failed")
	}
	fmt.Println("runtime-started")
	var credentials, delivered atomic.Int64
	var hostClass, reasonClass atomic.Value
	hostClass.Store("none")
	reasonClass.Store("none")
	sessionOpts := adapter.SyntheticSessionOptions()
	fmt.Println("credential-channel-ready")
	sessionOpts.GitHub.TokenProvider = func(args copilot.GitHubTokenProviderArgs) (*copilot.GitHubTokenProviderResult, error) {
		credentials.Add(1)
		switch args.Host {
		case "github.com":
			hostClass.Store("github.com")
		case "https://github.com":
			hostClass.Store("https://github.com")
		case "api.github.com":
			hostClass.Store("api.github.com")
		case "":
			hostClass.Store("empty")
		default:
			hostClass.Store("other")
		}
		switch args.Reason {
		case copilot.GitHubTokenRequestReasonInitial:
			reasonClass.Store("initial")
		case copilot.GitHubTokenRequestReasonRefresh:
			reasonClass.Store("refresh")
		case "":
			reasonClass.Store("empty")
		default:
			reasonClass.Store("other")
		}
		if args.Host != "github.com" && args.Host != "https://github.com" {
			return nil, errors.New("synthetic credential host denied")
		}
		token, expiry, err := credential.Get("github.com", string(args.Reason))
		remaining := int64(time.Until(expiry) / time.Second)
		if err != nil || remaining <= 3600 {
			return nil, errors.New("synthetic credential unavailable")
		}
		delivered.Add(1)
		return copilot.GitHubTokenResult(&copilot.GitHubToken{AccessToken: token, ExpiresIn: remaining}), nil
	}
	proxyBeforeSession := proxyRequests.Load()
	session, err := client.CreateSession(ctx, sessionOpts)
	if err != nil || session == nil {
		fmt.Printf("session-create-failed class=%s credential-callbacks=%d delivered=%d host=%s reason=%s denied-transfers=%d proxy-requests=%d\n", sessionFailureClass(err), credentials.Load(), delivered.Load(), hostClass.Load(), reasonClass.Load(), transport.attempts.Load()+websockets.Load(), proxyRequests.Load())
		if sessionBlockedOffline(err, ctx, delivered.Load(), proxyBeforeSession, proxyRequests.Load()) {
			if proxyRequests.Load() > proxyBeforeSession {
				fmt.Println("proxy-resolution-denied")
			}
			fmt.Println("session-create-blocked-offline")
			if err := client.Stop(); err != nil {
				return errors.New("runtime shutdown failed")
			}
			fmt.Println("runtime-stopped")
			return nil
		}
		return errors.New("synthetic session creation failed")
	}
	fmt.Println("session-created")
	var sessionErrors atomic.Int64
	unsubscribe := session.On(func(event copilot.SessionEvent) {
		if _, ok := event.Data.(*copilot.SessionErrorData); ok {
			sessionErrors.Add(1)
		}
	})
	defer unsubscribe()
	turnCtx, turnCancel := context.WithTimeout(ctx, 15*time.Second)
	event, turnErr := session.SendAndWait(turnCtx, copilot.MessageOptions{Prompt: "synthetic offline test"})
	turnCancel()
	fmt.Printf("synthetic-result credential-callbacks=%d delivered=%d denied-transfers=%d session-errors=%d\n", credentials.Load(), delivered.Load(), transport.attempts.Load()+websockets.Load(), sessionErrors.Load())
	if event != nil || errors.Is(turnErr, context.DeadlineExceeded) ||
		(turnErr == nil && sessionErrors.Load() == 0) || delivered.Load() == 0 ||
		transport.attempts.Load()+websockets.Load() == 0 {
		return errors.New("synthetic credential or denied transfer was not observed")
	}
	if err := client.Stop(); err != nil {
		fmt.Println("runtime-stop-failed")
		return errors.New("runtime shutdown failed")
	}
	fmt.Println("runtime-stopped")
	return nil
}
