package adapter

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	copilot "github.com/microsoft/copilot-sdk/go/v2"
)

func TestSyntheticConfigurationIsExplicitAndDoesNotStartRuntime(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	transport, err := NewPolicyTransport("http://127.0.0.1:7317", OperationPolicy{OperationInference: true})
	if err != nil {
		t.Fatal(err)
	}
	options, err := SyntheticOptions(dir, transport)
	if err != nil {
		t.Fatal(err)
	}
	runtime, ok := options.Runtime.(copilot.SpawnedStdioConnection)
	if !ok || options.Mode != copilot.ModeEmpty {
		t.Fatalf("unexpected runtime mode or transport: mode=%q runtime=%T", options.Mode, options.Runtime)
	}
	if runtime.Path != filepath.Join(dir, "runtime-not-installed") || runtime.BaseDirectory != dir ||
		runtime.WorkingDirectory != dir || runtime.Env == nil || len(runtime.Env) != 0 {
		t.Fatalf("runtime has inherited or unexpected configuration: %+v", runtime)
	}
	if options.GitHub.UseLoggedInUser == nil || *options.GitHub.UseLoggedInUser {
		t.Fatal("ambient GitHub login is not explicitly disabled")
	}
	if options.Models.RequestHandler == nil || options.Models.RequestHandler.Transport != transport ||
		options.Models.RequestHandler.OpenWebSocket == nil {
		t.Fatal("inference transport or WebSocket deny handler missing")
	}

	session := SyntheticSessionOptions()
	if session.Model != "auto" || session.Tools.AvailableTools == nil ||
		len(session.Tools.AvailableTools) != 0 || len(session.Tools.Definitions) != 0 ||
		session.GitHub.TelemetryEnabled == nil || *session.GitHub.TelemetryEnabled {
		t.Fatalf("synthetic session configuration is incomplete: %+v", session)
	}
	if session.GitHub.TokenProvider == nil {
		t.Fatal("synthetic-only token provider missing")
	}
}

func TestSyntheticTokenProviderNeverFallsBack(t *testing.T) {
	for _, host := range []string{"github.com", "https://github.com", "enterprise.example", "https://github.com.evil.example", "http://github.com"} {
		result, err := SyntheticTokenProvider(copilot.GitHubTokenProviderArgs{
			Host: host, Reason: copilot.GitHubTokenRequestReasonInitial,
		})
		if host != "github.com" && host != "https://github.com" {
			if err == nil || result != nil {
				t.Fatal("non-GitHub host unexpectedly received a token")
			}
			continue
		}
		if err != nil || result == nil || result.Token == nil ||
			result.Token.AccessToken != syntheticAccessToken || result.Token.ExpiresIn < 3600 {
			t.Fatalf("synthetic token callback: %+v, %v", result, err)
		}
		if result, err := SyntheticTokenProvider(copilot.GitHubTokenProviderArgs{
			Host: "https://github.com", Reason: "unexpected",
		}); err == nil || result != nil {
			t.Fatal("unexpected credential reason received a token")
		}
	}
}

func TestSyntheticOptionsRejectUnsafeStateDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := SyntheticOptions(dir, http.DefaultTransport); err == nil {
		t.Fatal("group/world accessible state directory accepted")
	}
}
