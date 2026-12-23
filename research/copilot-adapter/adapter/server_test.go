package adapter

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
)

func TestServeBoundOneCorrelatesCredentialAndResult(t *testing.T) {
	req := turnRequest()
	brokerRequest, adapterRequest := net.Pipe()
	brokerCredential, adapterCredential := net.Pipe()
	credentialDone := make(chan error, 1)
	go func() {
		credentialDone <- adapterprotocol.ServeSyntheticCredentials(t.Context(), brokerCredential, req, req.CredentialGeneration,
			func(_ context.Context, attempt adapterprotocol.CredentialAttempt) error {
				if attempt.RequestID != req.RequestID || attempt.Host != "github.com" || attempt.Reason != "initial" {
					return errors.New("unexpected attempt")
				}
				return nil
			})
	}()
	session := &fakeTurnSession{send: func(_ context.Context, options copilot.MessageOptions) (*copilot.SessionEvent, error) {
		if options.Prompt != req.PayloadJSON {
			t.Error("unapproved prompt sent")
		}
		return &copilot.SessionEvent{Data: &copilot.AssistantMessageData{Content: `{"message":"synthetic"}`}}, nil
	}}
	client := &fakeSessionClient{createFunc: func(_ context.Context, options *copilot.CreateSessionOptions) (TurnSession, error) {
		result, err := options.GitHub.TokenProvider(copilot.GitHubTokenProviderArgs{
			Host: "https://github.com", Reason: copilot.GitHubTokenRequestReasonInitial,
		})
		if err != nil || result == nil || result.Token == nil || result.Token.AccessToken != adapterprotocol.SyntheticCredential {
			return nil, errors.New("credential unavailable")
		}
		return session, nil
	}}
	done := make(chan error, 1)
	go func() {
		done <- serveBoundOne(t.Context(), adapterRequest, adapterCredential, func() (sessionClient, error) {
			return client, nil
		}, true)
	}()
	resp, err := adapterprotocol.Exchange(t.Context(), brokerRequest, req)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeCompleted || resp.ResultJSON != `{"message":"synthetic"}` {
		t.Fatalf("unexpected broker response: %+v, %v", resp, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-credentialDone; err != nil {
		t.Fatal(err)
	}
	if client.stops != 1 || session.sendCalls != 1 {
		t.Fatal("session was not stopped exactly once")
	}
}

func TestServeBoundOneRejectsInvalidRequestBeforeClient(t *testing.T) {
	brokerRequest, adapterRequest := net.Pipe()
	brokerCredential, adapterCredential := net.Pipe()
	defer brokerCredential.Close()
	done := make(chan error, 1)
	created := make(chan struct{}, 1)
	go func() {
		done <- serveBoundOne(t.Context(), adapterRequest, adapterCredential, func() (sessionClient, error) {
			created <- struct{}{}
			return nil, errors.New("must not start")
		}, true)
	}()
	if _, err := brokerRequest.Write([]byte{0, 0, 0, 2, '{', '}'}); err != nil {
		t.Fatal(err)
	}
	_ = brokerRequest.Close()
	if err := <-done; err == nil {
		t.Fatal("invalid request was accepted")
	}
	select {
	case <-created:
		t.Fatal("client started for invalid request")
	default:
	}
	if _, err := brokerCredential.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("credential channel remained open: %v", err)
	}
}

func TestServeBoundOneFailsClosedOnCredentialDenial(t *testing.T) {
	req := turnRequest()
	brokerRequest, adapterRequest := net.Pipe()
	brokerCredential, adapterCredential := net.Pipe()
	credentialDone := make(chan error, 1)
	go func() {
		credentialDone <- adapterprotocol.ServeSyntheticCredentials(t.Context(), brokerCredential, req, req.CredentialGeneration,
			func(context.Context, adapterprotocol.CredentialAttempt) error { return errors.New("denied") })
	}()
	client := &fakeSessionClient{createFunc: func(_ context.Context, options *copilot.CreateSessionOptions) (TurnSession, error) {
		_, err := options.GitHub.TokenProvider(copilot.GitHubTokenProviderArgs{
			Host: "github.com", Reason: copilot.GitHubTokenRequestReasonInitial,
		})
		return nil, err
	}}
	done := make(chan error, 1)
	go func() {
		done <- serveBoundOne(t.Context(), adapterRequest, adapterCredential, func() (sessionClient, error) {
			return client, nil
		}, true)
	}()
	resp, err := adapterprotocol.Exchange(t.Context(), brokerRequest, req)
	if err != nil || resp.Outcome != adapterprotocol.OutcomeFailed || resp.ErrorCode != "session_auth_callback" {
		t.Fatalf("credential denial not surfaced: %+v, %v", resp, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-credentialDone; err == nil || client.stops != 1 {
		t.Fatal("credential denial was not enforced and cleaned up")
	}
}

func TestServeBoundOneCancellationClosesChannelsAndStopsClient(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	brokerRequest, adapterRequest := net.Pipe()
	brokerCredential, adapterCredential := net.Pipe()
	defer brokerCredential.Close()
	started := make(chan struct{})
	client := &fakeSessionClient{createFunc: func(ctx context.Context, _ *copilot.CreateSessionOptions) (TurnSession, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	done := make(chan error, 1)
	go func() {
		done <- serveBoundOne(ctx, adapterRequest, adapterCredential, func() (sessionClient, error) {
			return client, nil
		}, true)
	}()
	exchangeDone := make(chan error, 1)
	go func() {
		_, err := adapterprotocol.Exchange(t.Context(), brokerRequest, turnRequest())
		exchangeDone <- err
	}()
	<-started
	cancel()
	if err := <-done; !errors.Is(err, adapterprotocol.ErrExecution) {
		t.Fatalf("unexpected server result: %v", err)
	}
	if err := <-exchangeDone; !errors.Is(err, adapterprotocol.ErrOutcomeUnknown) {
		t.Fatalf("cancelled handoff must be ambiguous: %v", err)
	}
	if client.stops != 1 {
		t.Fatal("cancelled client was not stopped")
	}
	if _, err := brokerCredential.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("credential channel remained open: %v", err)
	}
}
