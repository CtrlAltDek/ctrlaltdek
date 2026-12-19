package adapter

import (
	"context"
	"net/http"
	"testing"

	copilot "github.com/microsoft/copilot-sdk/go/v2"
)

func TestIsolatedClientOptionsDisableAmbientRuntimeConfiguration(t *testing.T) {
	transport := &http.Transport{}
	options, err := IsolatedClientOptions("/runtime/copilot", "/state", transport)
	if err != nil {
		t.Fatal(err)
	}
	runtime, ok := options.Runtime.(copilot.SpawnedStdioConnection)
	if !ok || options.Mode != copilot.ModeEmpty || runtime.Path != "/runtime/copilot" ||
		runtime.BaseDirectory != "/state" || runtime.WorkingDirectory != "/state" || runtime.Env == nil || len(runtime.Env) != 0 ||
		options.GitHub.UseLoggedInUser == nil || *options.GitHub.UseLoggedInUser || options.GitHub.Token != "" ||
		options.Observability.LogLevel != "none" || options.Observability.Telemetry != nil {
		t.Fatal("unsafe or unexpected client configuration")
	}
	if options.Models.RequestHandler == nil || options.Models.RequestHandler.Transport != transport ||
		options.Models.RequestHandler.OpenWebSocket == nil || options.Network == nil ||
		options.Network.Scope != copilot.NetworkScopeRuntime || options.Network.ResolveProxy == nil {
		t.Fatal("explicit network controls missing")
	}
	if proxy, err := options.Network.ResolveProxy(t.Context(), copilot.NetworkResolveProxyRequest{}); err == nil || proxy != "" {
		t.Fatal("runtime proxy resolution did not deny by default")
	}
	ws, err := options.Models.RequestHandler.OpenWebSocket(nil)
	if err != nil || ws.Open(context.Background(), nil) == nil {
		t.Fatal("unmediated WebSocket was not denied")
	}
}

func TestIsolatedClientOptionsRejectImplicitInputs(t *testing.T) {
	for _, tc := range []struct {
		runtime, state string
		transport      http.RoundTripper
	}{
		{"", "/state", http.DefaultTransport},
		{"/", "/state", http.DefaultTransport},
		{"/runtime/../copilot", "/state", http.DefaultTransport},
		{"/runtime/copilot", "state", http.DefaultTransport},
		{"/runtime/copilot", "/", http.DefaultTransport},
		{"/runtime/copilot", "/runtime/copilot", http.DefaultTransport},
		{"/runtime/copilot", "/state", nil},
	} {
		if _, err := IsolatedClientOptions(tc.runtime, tc.state, tc.transport); err == nil {
			t.Fatalf("unsafe client input accepted: runtime=%q state=%q", tc.runtime, tc.state)
		}
	}
}
