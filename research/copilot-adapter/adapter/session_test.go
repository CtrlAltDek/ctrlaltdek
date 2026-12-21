package adapter

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
)

type fakeSessionClient struct {
	createFunc func(context.Context, *copilot.CreateSessionOptions) (TurnSession, error)
	creates    int
	stops      int
}

func TestSyntheticSessionUsesSeparateAuthorizedCallbackChannel(t *testing.T) {
	req := turnRequest()
	broker, peer := net.Pipe()
	done := make(chan error, 1)
	var attempts []adapterprotocol.CredentialAttempt
	go func() {
		done <- adapterprotocol.ServeSyntheticCredentials(t.Context(), broker, req, req.CredentialGeneration, func(_ context.Context, a adapterprotocol.CredentialAttempt) error {
			attempts = append(attempts, a)
			return nil
		})
	}()
	session := &fakeTurnSession{send: func(context.Context, copilot.MessageOptions) (*copilot.SessionEvent, error) {
		return &copilot.SessionEvent{Data: &copilot.AssistantMessageData{Content: `{"ok":true}`}}, nil
	}}
	client := &fakeSessionClient{createFunc: func(_ context.Context, options *copilot.CreateSessionOptions) (TurnSession, error) {
		if got, err := options.GitHub.TokenProvider(copilot.GitHubTokenProviderArgs{
			Host: "https://github.com.evil.example", Reason: copilot.GitHubTokenRequestReasonInitial,
		}); err == nil || got != nil {
			t.Fatal("unapproved callback host received a credential")
		}
		for i, reason := range []copilot.GitHubTokenRequestReason{copilot.GitHubTokenRequestReasonInitial, copilot.GitHubTokenRequestReasonRefresh} {
			hosts := []string{"https://github.com", "github.com"}
			got, err := options.GitHub.TokenProvider(copilot.GitHubTokenProviderArgs{Host: hosts[i], Reason: reason})
			if err != nil || got == nil || got.Token == nil || got.Token.AccessToken != adapterprotocol.SyntheticCredential || got.Token.ExpiresIn <= 3600 {
				t.Fatal("synthetic callback failed")
			}
		}
		return session, nil
	}}
	resp, err := runSyntheticAutoSession(t.Context(), client, peer, req)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeCompleted || client.stops != 1 {
		t.Fatal("synthetic session failed")
	}
	if err := <-done; err != nil || len(attempts) != 2 || attempts[0].Host != "github.com" ||
		attempts[1].Host != "github.com" || attempts[0].Reason != "initial" || attempts[1].Reason != "refresh" {
		t.Fatalf("callbacks not separately authorized: %v", err)
	}
}

func TestSyntheticSessionStopsClientOnEarlyFailure(t *testing.T) {
	tests := []struct {
		name string
		ctx  context.Context
		req  adapterprotocol.Request
	}{
		{"invalid request", t.Context(), adapterprotocol.Request{}},
		{"missing channel", t.Context(), turnRequest()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &fakeSessionClient{}
			if _, err := runSyntheticAutoSession(tt.ctx, client, nil, tt.req); err == nil || client.creates != 0 || client.stops != 1 {
				t.Fatal("failure did not stop the client")
			}
		})
	}
}

func (c *fakeSessionClient) create(ctx context.Context, options *copilot.CreateSessionOptions) (TurnSession, error) {
	c.creates++
	return c.createFunc(ctx, options)
}

func (c *fakeSessionClient) forceStop() { c.stops++ }

func TestSDKSessionReportsRuntimeStartFailure(t *testing.T) {
	options, err := baseClientOptions("/no-such-cad-runtime", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	client := copilot.NewClient(options)
	defer client.ForceStop()
	var stage string
	wrapped := sdkSessionClient{client: client, report: func(value string) { stage = value }}
	if _, err := wrapped.create(t.Context(), autoSessionOptions(SyntheticTokenProvider)); err == nil || stage != "runtime-path" {
		t.Fatalf("runtime startup failure not reported: stage=%q err=%v", stage, err)
	}
}

func TestRuntimeFailureClassDoesNotExposeErrorText(t *testing.T) {
	for _, test := range []struct{ message, want string }{
		{"open runtime: synthetic-private-value", "guard-open"},
		{"execute runtime: synthetic-private-value", "guard-exec"},
		{"CLI process exited: synthetic-private-value", "runtime-process"},
		{"synthetic-private-value", "runtime"},
	} {
		if got := runtimeFailureClass(errors.New(test.message)); got != test.want {
			t.Fatalf("failure class = %q", got)
		}
	}
}

func TestSessionFailureCodeUsesOnlyFixedClasses(t *testing.T) {
	for _, test := range []struct{ message, want string }{
		{"token rejected synthetic-private-value", "session_auth"},
		{"proxy refused synthetic-private-value", "session_proxy"},
		{"token endpoint returned 401 synthetic-private-value", "session_auth_401"},
		{"token endpoint returned 403 synthetic-private-value", "session_auth_403"},
		{"subscription not available synthetic-private-value", "session_auth_entitlement"},
		{"token expired synthetic-private-value", "session_auth_expiry"},
		{"token lacks scope synthetic-private-value", "session_auth_permission"},
		{"DNS resolution failed synthetic-private-value", "session_network"},
		{"token validation failed: network unavailable synthetic-private-value", "session_network"},
		{"credential request failed: TLS connection failed synthetic-private-value", "session_network"},
		{"token endpoint returned 401: network response synthetic-private-value", "session_auth_401"},
		{"invalid configuration synthetic-private-value", "session_config"},
		{"synthetic-private-value", "session_other"},
	} {
		if got := sessionFailureCode(errors.New(test.message)); got != test.want {
			t.Fatalf("failure class = %q", got)
		}
	}
}

func TestRunAutoSessionReportsOnlySanitizedStartClass(t *testing.T) {
	for _, code := range []string{"runtime_start", "session_auth", "session_proxy", "session_network", "session_config",
		"session_other", "session_auth_401", "session_auth_403", "session_auth_permission", "session_auth_entitlement"} {
		client := &fakeSessionClient{createFunc: func(context.Context, *copilot.CreateSessionOptions) (TurnSession, error) {
			return nil, sessionStartFailure(code)
		}}
		resp, err := runAutoSession(t.Context(), client, SyntheticTokenProvider, turnRequest())
		if err != nil || resp.Outcome != adapterprotocol.OutcomeFailed || resp.ErrorCode != code {
			t.Fatalf("startup code %q: %+v, %v", code, resp, err)
		}
	}
}

func TestBoundSessionClassifiesCredentialCallbackFailures(t *testing.T) {
	for _, tc := range []struct {
		name, host string
		reason     copilot.GitHubTokenRequestReason
		want       string
	}{
		{"host", "unapproved.example", copilot.GitHubTokenRequestReasonInitial, "session_auth_host"},
		{"callback", "github.com", copilot.GitHubTokenRequestReason("unapproved"), "session_auth_callback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broker, peer := net.Pipe()
			defer broker.Close()
			client := &fakeSessionClient{createFunc: func(_ context.Context, options *copilot.CreateSessionOptions) (TurnSession, error) {
				_, err := options.GitHub.TokenProvider(copilot.GitHubTokenProviderArgs{Host: tc.host, Reason: tc.reason})
				if err == nil {
					t.Fatal("invalid callback accepted")
				}
				return nil, sessionStartFailure("session_auth")
			}}
			resp, err := runCredentialAutoSession(t.Context(), client, peer, turnRequest(), false)
			if err != nil || resp.ErrorCode != tc.want {
				t.Fatalf("callback result: %+v %v", resp, err)
			}
		})
	}
}

func TestRunAutoSessionConfiguresOneTurnAndStops(t *testing.T) {
	req := turnRequest()
	session := &fakeTurnSession{send: func(_ context.Context, options copilot.MessageOptions) (*copilot.SessionEvent, error) {
		if options.Prompt != req.PayloadJSON {
			t.Error("session received an unapproved payload")
		}
		return &copilot.SessionEvent{Data: &copilot.AssistantMessageData{Content: `{"ok":true}`}}, nil
	}}
	client := &fakeSessionClient{createFunc: func(ctx context.Context, options *copilot.CreateSessionOptions) (TurnSession, error) {
		if deadline, ok := ctx.Deadline(); !ok || deadline.UnixMilli() != req.DeadlineUnixMS {
			t.Error("session creation was not bounded by the request deadline")
		}
		if options.Model != "auto" || options.GitHub.TokenProvider == nil ||
			options.Tools.AvailableTools == nil || len(options.Tools.AvailableTools) != 0 ||
			options.GitHub.TelemetryEnabled == nil || *options.GitHub.TelemetryEnabled {
			t.Error("session controls missing")
		}
		return session, nil
	}}
	resp, err := runAutoSession(t.Context(), client, SyntheticTokenProvider, req)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeCompleted || resp.ResultJSON != `{"ok":true}` ||
		client.creates != 1 || client.stops != 1 || session.sendCalls != 1 {
		t.Fatalf("unexpected session result: %+v, %v", resp, err)
	}
}

func TestRunAutoSessionRejectsBeforeStarting(t *testing.T) {
	cases := map[string]struct {
		req      adapterprotocol.Request
		provider copilot.GitHubTokenProvider
	}{
		"missing token callback": {turnRequest(), nil},
		"unknown routing denied": {func() adapterprotocol.Request {
			r := turnRequest()
			r.UnknownProcessorPolicy = adapterprotocol.DenyUnknownProcessor
			return r
		}(), SyntheticTokenProvider},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			client := &fakeSessionClient{}
			if _, err := runAutoSession(t.Context(), client, tc.provider, tc.req); err == nil || client.creates != 0 || client.stops != 1 {
				t.Fatal("invalid request started a session or did not stop the client")
			}
		})
	}
	client := &fakeSessionClient{}
	req := turnRequest()
	req.ModelPolicy, req.ModelID = adapterprotocol.ModelFixed, "fixed-model"
	resp, err := runAutoSession(t.Context(), client, SyntheticTokenProvider, req)
	if err != nil || resp.ErrorCode != "denied" || client.creates != 0 || client.stops != 1 {
		t.Fatal("fixed model started an Auto session")
	}
}

func TestRunAutoSessionSanitizesStartupFailuresAndStops(t *testing.T) {
	client := &fakeSessionClient{createFunc: func(context.Context, *copilot.CreateSessionOptions) (TurnSession, error) {
		return nil, errors.New("synthetic-secret-provider-error")
	}}
	resp, err := runAutoSession(t.Context(), client, SyntheticTokenProvider, turnRequest())
	if err != nil || resp.Outcome != adapterprotocol.OutcomeFailed || resp.ErrorCode != "unavailable" ||
		strings.Contains(resp.ErrorCode, "synthetic-secret") || client.stops != 1 {
		t.Fatalf("startup failure was not sanitized: %+v, %v", resp, err)
	}
}

func TestRunAutoSessionDoesNotSendAfterCreationCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	session := &fakeTurnSession{}
	client := &fakeSessionClient{createFunc: func(context.Context, *copilot.CreateSessionOptions) (TurnSession, error) {
		cancel()
		return session, nil
	}}
	resp, err := runAutoSession(ctx, client, SyntheticTokenProvider, turnRequest())
	if err != nil || resp.ErrorCode != "cancelled" || session.sendCalls != 0 || client.stops != 1 {
		t.Fatal("cancelled session dispatched a turn or was not stopped")
	}
}

func TestBoundSessionUsesAuthorizedChannel(t *testing.T) {
	req := turnRequest()
	broker, peer := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- adapterprotocol.ServeCredentials(t.Context(), broker, req, req.CredentialGeneration,
			func(_ context.Context, a adapterprotocol.CredentialAttempt, send func([]byte, time.Time) error) error {
				if a.Reason != "initial" || a.CredentialGeneration != req.CredentialGeneration {
					return errors.New("unexpected binding")
				}
				return send([]byte("test-access-value"), time.Now().Add(2*time.Hour))
			})
	}()
	session := &fakeTurnSession{send: func(context.Context, copilot.MessageOptions) (*copilot.SessionEvent, error) {
		return &copilot.SessionEvent{Data: &copilot.AssistantMessageData{Content: `{"ok":true}`}}, nil
	}}
	client := &fakeSessionClient{createFunc: func(_ context.Context, options *copilot.CreateSessionOptions) (TurnSession, error) {
		got, err := options.GitHub.TokenProvider(copilot.GitHubTokenProviderArgs{
			Host: "github.com", Reason: copilot.GitHubTokenRequestReasonInitial,
		})
		if err != nil || got == nil || got.Token == nil || got.Token.AccessToken != "test-access-value" {
			t.Fatal("broker callback did not deliver the authorized test credential")
		}
		return session, nil
	}}
	resp, err := runCredentialAutoSession(t.Context(), client, peer, req, false)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeCompleted || client.stops != 1 {
		t.Fatal("bound session failed")
	}
	if err := <-done; err != nil {
		t.Fatal("credential handoff did not complete")
	}
}
