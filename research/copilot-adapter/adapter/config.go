package adapter

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"

	copilot "github.com/microsoft/copilot-sdk/go/v2"
)

const syntheticAccessToken = "synthetic-invalid-not-a-credential"

// SyntheticOptions returns inert configuration only. Its runtime path is a
// nonexistent file inside the private state directory, so it cannot start the
// pinned CLI artifact.
func SyntheticOptions(stateDir string, transport http.RoundTripper) (*copilot.ClientOptions, error) {
	if !filepath.IsAbs(stateDir) || transport == nil {
		return nil, errors.New("absolute state path and explicit transport are required")
	}
	info, err := os.Lstat(stateDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("runtime state directory must be private and non-symlinked")
	}
	disabled := copilot.Bool(false)
	return &copilot.ClientOptions{
		Mode: copilot.ModeEmpty,
		Runtime: copilot.SpawnedStdioConnection{
			Path:             filepath.Join(stateDir, "runtime-not-installed"),
			BaseDirectory:    stateDir,
			Env:              []string{},
			WorkingDirectory: stateDir,
		},
		GitHub: copilot.ClientGitHubOptions{UseLoggedInUser: disabled},
		Models: copilot.ClientModelOptions{RequestHandler: &copilot.CopilotRequestHandler{
			Transport: transport,
			OpenWebSocket: func(*copilot.CopilotRequestContext) (copilot.CopilotWebSocketHandler, error) {
				return deniedWebSocket{}, nil
			},
		}},
	}, nil
}

// SyntheticSessionOptions explicitly disables the runtime's optional tools and
// persistent/discovery features. The token callback returns only a fake value.
func SyntheticSessionOptions() *copilot.CreateSessionOptions {
	return autoSessionOptions(SyntheticTokenProvider)
}

func autoSessionOptions(tokenProvider copilot.GitHubTokenProvider) *copilot.CreateSessionOptions {
	return &copilot.CreateSessionOptions{
		Model:                 "auto",
		EnableConfigDiscovery: copilot.Bool(false),
		Filesystem:            copilot.CreateSessionFilesystemOptions{},
		State: copilot.SessionStateOptions{
			EnableCrossSessionStore: copilot.Bool(false),
			EmbeddingCacheStorage:   stringPointer("in-memory"),
			SkipEmbeddingRetrieval:  copilot.Bool(true),
		},
		Instructions: copilot.CreateSessionInstructionOptions{
			SkipCustomInstructions: copilot.Bool(true),
		},
		Hooks: copilot.SessionHookOptions{
			EnableRepositoryHooks: copilot.Bool(false),
			EnableHostHooks:       copilot.Bool(false),
		},
		Git:    copilot.SessionGitOptions{EnableHostGitOperations: copilot.Bool(false)},
		Skills: copilot.SessionSkillOptions{Enabled: copilot.Bool(false)},
		Tools: copilot.SessionToolOptions{
			Definitions:    []copilot.Tool{},
			AvailableTools: []string{},
		},
		Agents: copilot.SessionAgentOptions{
			Definitions:           []copilot.CustomAgentConfig{},
			IncludedBuiltinAgents: []string{},
		},
		MCP: copilot.SessionMCPOptions{
			Servers:         map[string]copilot.MCPServerConfig{},
			DisabledServers: []string{},
		},
		GitHub: copilot.SessionGitHubOptions{
			TokenProvider:    tokenProvider,
			TelemetryEnabled: copilot.Bool(false),
		},
		Plugins:    copilot.SessionPluginOptions{Directories: []string{}},
		Extensions: copilot.SessionExtensionOptions{Enabled: copilot.Bool(false)},
		Events:     copilot.SessionEventOptions{Streaming: copilot.Bool(false)},
	}
}

func SyntheticTokenProvider(args copilot.GitHubTokenProviderArgs) (*copilot.GitHubTokenProviderResult, error) {
	if _, err := githubTokenHost(args.Host); err != nil ||
		(args.Reason != copilot.GitHubTokenRequestReasonInitial && args.Reason != copilot.GitHubTokenRequestReasonRefresh) {
		return nil, errors.New("synthetic token request denied")
	}
	return copilot.GitHubTokenResult(&copilot.GitHubToken{
		AccessToken: syntheticAccessToken,
		ExpiresIn:   7200,
	}), nil
}

func githubTokenHost(host string) (string, error) {
	switch host {
	case "github.com", "https://github.com":
		return "github.com", nil
	default:
		return "", errors.New("credential host denied")
	}
}

func stringPointer(value string) *string { return &value }

type deniedWebSocket struct{}

func (deniedWebSocket) Open(context.Context, copilot.WebSocketResponseWriter) error {
	return errors.New("websocket transport disabled in synthetic harness")
}

func (deniedWebSocket) SendRequestMessage(context.Context, copilot.CopilotWebSocketMessage) error {
	return errors.New("websocket transport disabled in synthetic harness")
}

func (deniedWebSocket) Done() <-chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}

func (deniedWebSocket) Err() error   { return errors.New("websocket transport disabled") }
func (deniedWebSocket) Close() error { return nil }
