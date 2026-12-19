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

type fakeTurnSession struct {
	send       func(context.Context, copilot.MessageOptions) (*copilot.SessionEvent, error)
	abortErr   error
	abortCalls int
	sendCalls  int
}

func (s *fakeTurnSession) SendAndWait(ctx context.Context, options copilot.MessageOptions) (*copilot.SessionEvent, error) {
	s.sendCalls++
	return s.send(ctx, options)
}

func (s *fakeTurnSession) Abort(context.Context) error {
	s.abortCalls++
	return s.abortErr
}

func turnRequest() adapterprotocol.Request {
	return adapterprotocol.Request{
		Version: adapterprotocol.Version, RequestID: "request-12345678", ProfileID: "profile-gaia",
		ProcessorID: "processor-copilot", CredentialGeneration: "generation-0001",
		DeadlineUnixMS: time.Now().Add(time.Minute).UnixMilli(), ModelPolicy: adapterprotocol.ModelAuto,
		UnknownProcessorPolicy: adapterprotocol.AllowUnknownProcessor,
		PayloadJSON:            `{"prompt":"synthetic"}`, MaxOutputBytes: 1024,
	}
}

func TestExecuteTurnSendsOnlyApprovedPayloadAndReturnsBoundResponse(t *testing.T) {
	req := turnRequest()
	session := &fakeTurnSession{send: func(ctx context.Context, options copilot.MessageOptions) (*copilot.SessionEvent, error) {
		deadline, ok := ctx.Deadline()
		if !ok || deadline.UnixMilli() != req.DeadlineUnixMS {
			t.Error("turn deadline was not applied")
		}
		if options.Prompt != req.PayloadJSON || len(options.Attachments) != 0 ||
			len(options.RequestHeaders) != 0 || options.AgentMode != "" {
			t.Error("turn contained unapproved input")
		}
		return &copilot.SessionEvent{Data: &copilot.AssistantMessageData{Content: `{"message":"synthetic"}`}}, nil
	}}
	resp, err := ExecuteTurn(t.Context(), session, req)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeCompleted ||
		resp.ResultJSON != `{"message":"synthetic"}` || session.abortCalls != 0 {
		t.Fatalf("unexpected result %+v, %v", resp, err)
	}
	if err := adapterprotocol.ValidateResponse(req, resp); err != nil {
		t.Fatalf("response is not correlated: %v", err)
	}
}

func TestExecuteTurnRejectsUnapprovedModelAndCancelledContextBeforeSend(t *testing.T) {
	session := &fakeTurnSession{}
	req := turnRequest()
	req.UnknownProcessorPolicy = adapterprotocol.DenyUnknownProcessor
	if _, err := ExecuteTurn(t.Context(), session, req); err == nil || session.sendCalls != 0 {
		t.Fatal("auto routing without unknown-processor authorization was sent")
	}
	req.UnknownProcessorPolicy = adapterprotocol.AllowUnknownProcessor
	req.ModelPolicy, req.ModelID = adapterprotocol.ModelFixed, "fixed-model"
	resp, err := ExecuteTurn(t.Context(), session, req)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeFailed || resp.ErrorCode != "denied" || session.sendCalls != 0 {
		t.Fatal("unsupported fixed model was sent")
	}
	req = turnRequest()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	resp, err = ExecuteTurn(ctx, session, req)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeFailed || resp.ErrorCode != "cancelled" || session.sendCalls != 0 {
		t.Fatal("cancelled request was sent")
	}
}

func TestExecuteTurnUnknownOutcomeAttemptsAbortWithoutLeakingErrors(t *testing.T) {
	for _, abortErr := range []error{nil, errors.New("synthetic-secret-abort")} {
		session := &fakeTurnSession{
			send: func(context.Context, copilot.MessageOptions) (*copilot.SessionEvent, error) {
				return nil, errors.New("synthetic-secret-provider")
			},
			abortErr: abortErr,
		}
		resp, err := ExecuteTurn(t.Context(), session, turnRequest())
		if resp.Outcome != adapterprotocol.OutcomeUnknown || resp.ResultJSON != "" || session.abortCalls != 1 {
			t.Fatalf("ambiguous request was not aborted: %+v", resp)
		}
		if (abortErr != nil) != (err != nil) || (err != nil && strings.Contains(err.Error(), "synthetic-secret")) {
			t.Fatalf("abort failure not safely surfaced: %v", err)
		}
	}
}

func TestExecuteTurnRejectsInvalidOutputAndTools(t *testing.T) {
	subagent := "child"
	cases := map[string]*copilot.SessionEvent{
		"empty":       nil,
		"subagent":    {AgentID: &subagent, Data: &copilot.AssistantMessageData{Content: `{}`}},
		"wrong event": {Data: &copilot.SessionIdleData{}},
		"non-json":    {Data: &copilot.AssistantMessageData{Content: "not JSON"}},
		"oversized":   {Data: &copilot.AssistantMessageData{Content: `"` + strings.Repeat("x", 1024) + `"`}},
		"tool request": {Data: &copilot.AssistantMessageData{Content: `{}`,
			ToolRequests: []copilot.AssistantMessageToolRequest{{}}}},
	}
	for name, event := range cases {
		t.Run(name, func(t *testing.T) {
			session := &fakeTurnSession{send: func(context.Context, copilot.MessageOptions) (*copilot.SessionEvent, error) {
				return event, nil
			}}
			resp, err := ExecuteTurn(t.Context(), session, turnRequest())
			if err != nil || resp.Outcome != adapterprotocol.OutcomeFailed || resp.ErrorCode != "invalid_response" || resp.ResultJSON != "" {
				t.Fatalf("invalid result accepted: %+v, %v", resp, err)
			}
		})
	}
}

func TestExecuteTurnDiscardsLateResultAndAborts(t *testing.T) {
	req := turnRequest()
	ctx, cancel := context.WithCancel(t.Context())
	session := &fakeTurnSession{send: func(context.Context, copilot.MessageOptions) (*copilot.SessionEvent, error) {
		cancel()
		return &copilot.SessionEvent{Data: &copilot.AssistantMessageData{Content: `{}`}}, nil
	}}
	resp, err := ExecuteTurn(ctx, session, req)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeUnknown || resp.ResultJSON != "" || session.abortCalls != 1 {
		t.Fatalf("late result was not discarded: %+v, %v", resp, err)
	}
}

func TestBrokerChannelRunsOneSyntheticSDKTurn(t *testing.T) {
	client, server := net.Pipe()
	req := turnRequest()
	session := &fakeTurnSession{send: func(_ context.Context, options copilot.MessageOptions) (*copilot.SessionEvent, error) {
		if options.Prompt != req.PayloadJSON {
			t.Error("channel changed the broker projection")
		}
		return &copilot.SessionEvent{Data: &copilot.AssistantMessageData{Content: `{"message":"synthetic"}`}}, nil
	}}
	done := make(chan error, 1)
	go func() {
		done <- adapterprotocol.ServeOne(t.Context(), server, func(ctx context.Context, input adapterprotocol.Request) (adapterprotocol.Response, error) {
			return ExecuteTurn(ctx, session, input)
		})
	}()
	resp, err := adapterprotocol.Exchange(t.Context(), client, req)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeCompleted || resp.ResultJSON != `{"message":"synthetic"}` {
		t.Fatalf("synthetic broker/adapter exchange failed: %+v %v", resp, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
