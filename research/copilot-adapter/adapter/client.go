package adapter

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"

	copilot "github.com/microsoft/copilot-sdk/go/v2"
)

// IsolatedClientOptions constructs an SDK client configuration without
// starting it. The paths and transport must come from trusted launcher and
// broker wiring, not a model or view. The broker transport must independently
// authorize each transfer. OS confinement must already cover the SDK and CLI
// before any client method can start the runtime.
//
// Runtime-owned proxy requests are denied until an independently enforced
// broker egress route is implemented. SDK callbacks do not mediate all
// sockets, so this configuration is not an isolation boundary.
func IsolatedClientOptions(runtimePath, stateDir string, transport http.RoundTripper) (*copilot.ClientOptions, error) {
	if transport == nil {
		return nil, errors.New("explicit absolute runtime and state paths and broker transport are required")
	}
	options, err := baseClientOptions(runtimePath, stateDir)
	if err != nil {
		return nil, err
	}
	options.Models = copilot.ClientModelOptions{RequestHandler: &copilot.CopilotRequestHandler{
		Transport: transport,
		OpenWebSocket: func(*copilot.CopilotRequestContext) (copilot.CopilotWebSocketHandler, error) {
			return deniedWebSocket{}, nil
		},
	}}
	return options, nil
}

func baseClientOptions(runtimePath, stateDir string) (*copilot.ClientOptions, error) {
	if !filepath.IsAbs(runtimePath) || filepath.Clean(runtimePath) != runtimePath || runtimePath == string(filepath.Separator) ||
		!filepath.IsAbs(stateDir) || filepath.Clean(stateDir) != stateDir || stateDir == string(filepath.Separator) ||
		runtimePath == stateDir {
		return nil, errors.New("explicit absolute runtime and state paths are required")
	}
	return &copilot.ClientOptions{
		Mode: copilot.ModeEmpty,
		Runtime: copilot.SpawnedStdioConnection{
			Path:             runtimePath,
			BaseDirectory:    stateDir,
			Env:              []string{},
			WorkingDirectory: stateDir,
		},
		GitHub:        copilot.ClientGitHubOptions{UseLoggedInUser: copilot.Bool(false)},
		Observability: copilot.ClientObservabilityOptions{LogLevel: "none"},
		Network: &copilot.NetworkConfig{
			Scope: copilot.NetworkScopeRuntime,
			ResolveProxy: func(context.Context, copilot.NetworkResolveProxyRequest) (string, error) {
				return "", errors.New("runtime proxy request denied")
			},
		},
	}, nil
}
