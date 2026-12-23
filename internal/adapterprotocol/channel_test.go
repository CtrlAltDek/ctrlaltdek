package adapterprotocol

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestChannelRoundTrip(t *testing.T) {
	client, server := net.Pipe()
	req := testRequest(time.Now())
	done := make(chan error, 1)
	go func() {
		done <- ServeOne(t.Context(), server, func(_ context.Context, got Request) (Response, error) {
			if got != req {
				t.Error("channel changed the approved request")
			}
			return withResult(testResponse(got, OutcomeCompleted), `{"message":"synthetic"}`), nil
		})
	}()
	resp, err := Exchange(t.Context(), client, req)
	if err != nil || resp.Outcome != OutcomeCompleted || resp.ResultJSON != `{"message":"synthetic"}` {
		t.Fatalf("exchange failed: %+v %v", resp, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("server failed: %v", err)
	}
}

func TestBeginExchangeBoundsBlockedHandoff(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	start := time.Now()
	_, err := BeginExchange(ctx, client, testRequest(start))
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("blocked handoff returned %v", err)
	}
	if ctx.Err() != nil {
		t.Fatal("handoff waited for the longer request context")
	}
}

func TestChannelRejectsOversizedRequestBeforeExecution(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	executed := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- ServeOne(t.Context(), server, func(context.Context, Request) (Response, error) {
			executed <- struct{}{}
			return Response{}, nil
		})
	}()
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], MaxRequestBytes+1)
	if _, err := client.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("unexpected error: %v", err)
	}
	select {
	case <-executed:
		t.Fatal("oversized request reached the executor")
	default:
	}
}

func TestChannelMalformedResponseIsUnknownWithoutEcho(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		if _, err := readFrame(server, MaxRequestBytes); err != nil {
			done <- err
			return
		}
		done <- writeFrame(server, []byte(`{"version":1,"accessToken":"synthetic-secret"}`))
	}()
	resp, err := Exchange(t.Context(), client, testRequest(time.Now()))
	if !errors.Is(err, ErrOutcomeUnknown) || strings.Contains(err.Error(), "synthetic-secret") || resp.ResultJSON != "" {
		t.Fatalf("malformed response was not safely rejected: %+v %v", resp, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestChannelCannotMultiplexCallbackRequest(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeOne(t.Context(), server, func(ctx context.Context, _ Request) (Response, error) {
			// A callback request is not a valid worker response. There is no
			// broker-side callback reader while Exchange waits for the result.
			if err := writeFrame(server, []byte(`{"kind":"token-request"}`)); err != nil {
				return Response{}, err
			}
			_, err := readFrame(server, 1024)
			return Response{}, err
		})
	}()
	_, err := Exchange(t.Context(), client, testRequest(time.Now()))
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("callback frame was not rejected as an ambiguous response: %v", err)
	}
	if err := <-done; !errors.Is(err, ErrExecution) {
		t.Fatalf("callback unexpectedly completed: %v", err)
	}
}

func TestChannelCancellationCannotClaimUnsentOrFailed(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	_, err := Exchange(ctx, client, testRequest(time.Now()))
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("interrupted write did not preserve unknown: %v", err)
	}
}

func TestChannelInvalidRequestNeverDispatches(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	req := testRequest(time.Now())
	req.UnknownProcessorPolicy = DenyUnknownProcessor
	req.ModelPolicy, req.ModelID = ModelAuto, ""
	if _, err := Exchange(t.Context(), client, req); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("unauthorized Auto request accepted: %v", err)
	}
	var b [1]byte
	if _, err := server.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("bytes were sent for a rejected request: %v", err)
	}
}

func TestChannelExecutionErrorClosesWithoutProviderDetails(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeOne(t.Context(), server, func(context.Context, Request) (Response, error) {
			return Response{}, errors.New("synthetic-secret")
		})
	}()
	_, err := Exchange(t.Context(), client, testRequest(time.Now()))
	if !errors.Is(err, ErrOutcomeUnknown) || strings.Contains(err.Error(), "synthetic-secret") {
		t.Fatalf("execution failure was not safely ambiguous: %v", err)
	}
	err = <-done
	if !errors.Is(err, ErrExecution) || strings.Contains(err.Error(), "synthetic-secret") {
		t.Fatalf("provider error escaped: %v", err)
	}
}

func TestChannelRejectsResponseFromDifferentRequest(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan error, 1)
	req := testRequest(time.Now())
	go func() {
		defer server.Close()
		if _, err := readFrame(server, MaxRequestBytes); err != nil {
			done <- err
			return
		}
		resp := withResult(testResponse(req, OutcomeCompleted), `{}`)
		resp.ProfileID = "another-profile"
		raw, err := json.Marshal(resp)
		if err != nil {
			done <- err
			return
		}
		done <- writeFrame(server, raw)
	}()
	if _, err := Exchange(t.Context(), client, req); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("cross-profile response accepted: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestChannelDiscardsResultAfterCancellation(t *testing.T) {
	client, server := net.Pipe()
	serverCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- ServeOne(serverCtx, server, func(_ context.Context, req Request) (Response, error) {
			cancel()
			return withResult(testResponse(req, OutcomeCompleted), `{}`), nil
		})
	}()
	if _, err := Exchange(t.Context(), client, testRequest(time.Now())); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("cancelled result was not discarded: %v", err)
	}
	if err := <-done; !errors.Is(err, ErrExecution) {
		t.Fatalf("cancellation was not surfaced: %v", err)
	}
}

type shortWriter struct{ data []byte }

func (w *shortWriter) Write(b []byte) (int, error) {
	if len(b) > 1 {
		b = b[:1]
	}
	w.data = append(w.data, b...)
	return len(b), nil
}

func TestChannelHandlesShortWrites(t *testing.T) {
	w := &shortWriter{}
	if err := writeFrame(w, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if len(w.data) != 6 || binary.BigEndian.Uint32(w.data[:4]) != 2 || string(w.data[4:]) != "{}" {
		t.Fatalf("bad frame: %v", w.data)
	}
}

func TestBeginExchangeSeparatesHandoffFromResult(t *testing.T) {
	client, server := net.Pipe()
	allowed := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ServeOne(t.Context(), server, func(_ context.Context, req Request) (Response, error) {
			<-allowed
			return withResult(testResponse(req, OutcomeCompleted), `{}`), nil
		})
	}()
	pending, err := BeginExchange(t.Context(), client, testRequest(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	close(allowed)
	if response, err := pending.Await(t.Context()); err != nil || response.Outcome != OutcomeCompleted {
		t.Fatalf("unexpected result: %+v %v", response, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := pending.Await(t.Context()); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("second await accepted: %v", err)
	}
}

func TestBeginExchangeCancellationCannotBeResetByAwait(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	sent := make(chan struct{})
	go func() {
		_, _ = readFrame(server, MaxRequestBytes)
		close(sent)
	}()
	ctx, cancel := context.WithCancel(t.Context())
	pending, err := BeginExchange(ctx, client, testRequest(time.Now()))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	<-sent
	cancel()
	if _, err := pending.Await(t.Context()); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("cancelled handoff accepted: %v", err)
	}
}
