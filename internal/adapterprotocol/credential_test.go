package adapterprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestSyntheticCredentialDeliveryAndReauthorization(t *testing.T) {
	broker, peer := net.Pipe()
	req := testRequest(time.Now())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	var checked []CredentialAttempt
	go func() {
		done <- ServeSyntheticCredentials(ctx, broker, req, req.CredentialGeneration, func(_ context.Context, a CredentialAttempt) error {
			checked = append(checked, a)
			if len(checked) == 3 {
				return errors.New("revoked")
			}
			return nil
		})
	}()
	client, err := NewSyntheticCredentialClient(ctx, peer, req)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, reason := range []string{"initial", "refresh"} {
		token, expiry, err := client.Get("github.com", reason)
		if err != nil || token != SyntheticCredential || !expiry.After(time.Now().Add(time.Hour)) {
			t.Fatal("authorized synthetic delivery failed")
		}
	}
	if token, _, err := client.Get("github.com", "refresh"); err == nil || token != "" {
		t.Fatal("revoked delivery succeeded")
	}
	if err := <-done; err == nil {
		t.Fatal("broker did not reject revoked delivery")
	}
	for i, a := range checked {
		if a.Sequence != uint64(i+1) || a.CredentialGeneration != req.CredentialGeneration ||
			a.ProfileID != req.ProfileID || a.ProcessorID != req.ProcessorID ||
			a.RequestID != req.RequestID || a.DeadlineUnixMS != req.DeadlineUnixMS ||
			a.Host != "github.com" || a.ExpiresUnixMS <= time.Now().Add(time.Hour).UnixMilli() {
			t.Fatalf("incorrect authorization binding: %+v", a)
		}
	}
}

func TestSyntheticCredentialConcurrentCallbacksSerialize(t *testing.T) {
	broker, peer := net.Pipe()
	req := testRequest(time.Now())
	done := make(chan error, 1)
	var seen []uint64
	go func() {
		done <- ServeSyntheticCredentials(t.Context(), broker, req, req.CredentialGeneration, func(_ context.Context, a CredentialAttempt) error {
			seen = append(seen, a.Sequence)
			return nil
		})
	}()
	client, err := NewSyntheticCredentialClient(t.Context(), peer, req)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if token, _, err := client.Get("github.com", "refresh"); err != nil || token != SyntheticCredential {
				t.Error("concurrent callback failed")
			}
		}()
	}
	wg.Wait()
	_ = client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(seen) != 6 {
		t.Fatalf("got %d authorizations", len(seen))
	}
	for i, seq := range seen {
		if seq != uint64(i+1) {
			t.Fatal("callback sequences were not serialized")
		}
	}
}

func TestSyntheticCredentialRejectsSubstitutionAndReplay(t *testing.T) {
	for name, mutate := range map[string]func(*credentialRequest){
		"request":    func(r *credentialRequest) { r.RequestID = "request-other" },
		"profile":    func(r *credentialRequest) { r.ProfileID = "profile-other" },
		"processor":  func(r *credentialRequest) { r.ProcessorID = "processor-other" },
		"generation": func(r *credentialRequest) { r.CredentialGeneration = "generation-old" },
		"deadline":   func(r *credentialRequest) { r.DeadlineUnixMS++ },
		"host":       func(r *credentialRequest) { r.Host = "other.example" },
		"reason":     func(r *credentialRequest) { r.Reason = "other" },
		"expiry":     func(r *credentialRequest) { r.ExpiresUnixMS = 1 },
		"sequence":   func(r *credentialRequest) { r.Sequence = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			broker, peer := net.Pipe()
			defer peer.Close()
			req := testRequest(time.Now())
			done := make(chan error, 1)
			called := make(chan struct{}, 1)
			go func() {
				done <- ServeSyntheticCredentials(t.Context(), broker, req, req.CredentialGeneration, func(context.Context, CredentialAttempt) error {
					called <- struct{}{}
					return nil
				})
			}()
			request := credentialRequest{Version: Version, CredentialAttempt: attempt(req, "github.com", "initial", 1)}
			mutate(&request)
			raw, _ := json.Marshal(request)
			if err := writeFrame(peer, raw); err != nil {
				t.Fatal(err)
			}
			if _, err := readFrame(peer, maxCredentialFrame); err == nil {
				t.Fatal("substituted request received a response")
			}
			if <-done == nil {
				t.Fatal("substituted request was accepted")
			}
			select {
			case <-called:
				t.Fatal("invalid binding reached authorization")
			default:
			}
		})
	}
	t.Run("replay", func(t *testing.T) {
		broker, peer := net.Pipe()
		defer peer.Close()
		req := testRequest(time.Now())
		done := make(chan error, 1)
		go func() {
			done <- ServeSyntheticCredentials(t.Context(), broker, req, req.CredentialGeneration, func(context.Context, CredentialAttempt) error { return nil })
		}()
		raw, _ := json.Marshal(credentialRequest{Version: Version, CredentialAttempt: attempt(req, "github.com", "initial", 1)})
		if err := writeFrame(peer, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := readFrame(peer, maxCredentialFrame); err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(peer, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := readFrame(peer, maxCredentialFrame); err == nil || <-done == nil {
			t.Fatal("replayed callback accepted")
		}
	})
}

func TestSyntheticCredentialCancellationAndTrustedGeneration(t *testing.T) {
	req := testRequest(time.Now())
	broker, peer := net.Pipe()
	if err := ServeSyntheticCredentials(t.Context(), broker, req, "generation-other", func(context.Context, CredentialAttempt) error { t.Error("authorized"); return nil }); err == nil {
		t.Fatal("untrusted generation accepted")
	}

	_ = peer.Close()

	broker, peer = net.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ServeSyntheticCredentials(ctx, broker, req, req.CredentialGeneration, func(context.Context, CredentialAttempt) error {
			cancel()
			return nil
		})
	}()
	client, err := NewSyntheticCredentialClient(t.Context(), peer, req)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if token, _, err := client.Get("github.com", "initial"); err == nil || token != "" {
		t.Fatal("credential delivered after cancellation")
	}
	if <-done == nil {
		t.Fatal("broker did not observe cancellation")
	}
}

type eofOnCloseConn struct {
	net.Conn
	reading chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (c *eofOnCloseConn) Read([]byte) (int, error) {
	close(c.reading)
	<-c.closed
	return 0, io.EOF
}

func (c *eofOnCloseConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func TestSyntheticCredentialCanceledWhileWaiting(t *testing.T) {
	req := testRequest(time.Now())
	broker, peer := net.Pipe()
	defer peer.Close()
	conn := &eofOnCloseConn{Conn: broker, reading: make(chan struct{}), closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ServeSyntheticCredentials(ctx, conn, req, req.CredentialGeneration, func(context.Context, CredentialAttempt) error {
			t.Error("unexpected authorization")
			return nil
		})
	}()
	<-conn.reading
	cancel()
	if err := <-done; err == nil {
		t.Fatal("cancellation reported as a successful handoff")
	}
}

func TestSyntheticCredentialDeadlineBoundsAuthorization(t *testing.T) {
	req := testRequest(time.Now())
	req.DeadlineUnixMS = time.Now().Add(50 * time.Millisecond).UnixMilli()
	broker, peer := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- ServeSyntheticCredentials(t.Context(), broker, req, req.CredentialGeneration, func(ctx context.Context, _ CredentialAttempt) error {
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	client, err := NewSyntheticCredentialClient(t.Context(), peer, req)
	if err != nil {
		t.Fatal(err)
	}

	defer client.Close()
	if token, _, err := client.Get("github.com", "initial"); err == nil || token != "" {
		t.Fatal("expired authorization delivered a token")
	}
	if <-done == nil {
		t.Fatal("expired authorization accepted")
	}
}

func TestSyntheticCredentialClientRejectsSubstitutedResponse(t *testing.T) {
	broker, peer := net.Pipe()
	req := testRequest(time.Now())
	done := make(chan error, 1)
	go func() {
		defer broker.Close()
		raw, err := readFrame(broker, maxCredentialFrame)
		if err != nil {
			done <- err
			return
		}

		var request credentialRequest
		if err := json.Unmarshal(raw, &request); err != nil {
			done <- err
			return
		}
		request.CredentialGeneration = "generation-other"
		request.ExpiresUnixMS = time.Now().Add(2 * time.Hour).UnixMilli()
		raw, _ = json.Marshal(credentialResponse{Request: request, Token: SyntheticCredential})
		done <- writeFrame(broker, raw)
	}()
	client, err := NewSyntheticCredentialClient(t.Context(), peer, req)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if token, _, err := client.Get("github.com", "initial"); err == nil || token != "" {
		t.Fatal("substituted response accepted")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCredentialChannelRejectsInvalidDelivery(t *testing.T) {
	cases := map[string]struct {
		token  []byte
		expiry time.Time
	}{
		"empty":     {nil, time.Now().Add(2 * time.Hour)},
		"control":   {[]byte("synthetic\nvalue"), time.Now().Add(2 * time.Hour)},
		"oversized": {bytes.Repeat([]byte("x"), maxCredentialBytes+1), time.Now().Add(2 * time.Hour)},
		"expired":   {[]byte("synthetic-value"), time.Now().Add(time.Minute)},
		"too-long":  {[]byte("synthetic-value"), time.Now().Add(25 * time.Hour)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			broker, peer := net.Pipe()
			req := testRequest(time.Now())
			done := make(chan error, 1)
			go func() {
				done <- ServeCredentials(t.Context(), broker, req, req.CredentialGeneration,
					func(_ context.Context, _ CredentialAttempt, send func([]byte, time.Time) error) error {
						return send(tc.token, tc.expiry)
					})
			}()
			client, err := NewCredentialClient(t.Context(), peer, req)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if token, _, err := client.Get("github.com", "initial"); err == nil || token != "" {
				t.Fatal("invalid credential was released")
			}
			if err := <-done; err == nil {
				t.Fatal("invalid delivery was reported as successful")
			}
		})
	}
}

func TestSyntheticClientRejectsGeneralChannelCredential(t *testing.T) {
	broker, peer := net.Pipe()
	req := testRequest(time.Now())
	done := make(chan error, 1)
	go func() {
		done <- ServeCredentials(t.Context(), broker, req, req.CredentialGeneration,
			func(_ context.Context, _ CredentialAttempt, send func([]byte, time.Time) error) error {
				return send([]byte("different-test-value"), time.Now().Add(2*time.Hour))
			})
	}()
	client, err := NewSyntheticCredentialClient(t.Context(), peer, req)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if token, _, err := client.Get("github.com", "initial"); err == nil || token != "" {
		t.Fatal("synthetic client accepted a different credential")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCredentialChannelRejectsLateAndRepeatedSends(t *testing.T) {
	t.Run("late", func(t *testing.T) {
		broker, peer := net.Pipe()
		req := testRequest(time.Now())
		done := make(chan error, 1)
		saved := make(chan func([]byte, time.Time) error, 1)
		go func() {
			done <- ServeCredentials(t.Context(), broker, req, req.CredentialGeneration,
				func(_ context.Context, _ CredentialAttempt, send func([]byte, time.Time) error) error {
					saved <- send
					return nil
				})
		}()
		client, err := NewCredentialClient(t.Context(), peer, req)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if token, _, err := client.Get("github.com", "initial"); err == nil || token != "" {
			t.Fatal("delivery without a synchronous send succeeded")
		}
		if err := <-done; err == nil {
			t.Fatal("missing synchronous send was accepted")
		}
		send := <-saved
		if err := send([]byte("test-value"), time.Now().Add(2*time.Hour)); err == nil {
			t.Fatal("late send was accepted")
		}
	})
	t.Run("repeated", func(t *testing.T) {
		broker, peer := net.Pipe()
		req := testRequest(time.Now())
		done := make(chan error, 1)
		go func() {
			done <- ServeCredentials(t.Context(), broker, req, req.CredentialGeneration,
				func(_ context.Context, _ CredentialAttempt, send func([]byte, time.Time) error) error {
					if err := send([]byte("test-value"), time.Now().Add(2*time.Hour)); err != nil {
						return err
					}
					_ = send([]byte("second-value"), time.Now().Add(2*time.Hour))
					return nil
				})
		}()
		client, err := NewCredentialClient(t.Context(), peer, req)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if token, _, err := client.Get("github.com", "initial"); err != nil || token != "test-value" {
			t.Fatal("first send failed")
		}
		if err := <-done; err == nil {
			t.Fatal("repeated send was accepted")
		}
	})
}
