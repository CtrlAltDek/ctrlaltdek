package adapter

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
)

type fakeSessionClient struct {
	createFunc func(context.Context, *copilot.CreateSessionOptions) (TurnSession, error)
	creates    int
	stops      int
}

func (c *fakeSessionClient) create(ctx context.Context, options *copilot.CreateSessionOptions) (TurnSession, error) {
	c.creates++
	return c.createFunc(ctx, options)
}

func (c *fakeSessionClient) forceStop() { c.stops++ }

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
