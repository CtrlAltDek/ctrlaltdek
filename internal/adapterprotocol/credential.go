package adapterprotocol

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

const (
	SyntheticCredential = "synthetic-invalid-not-a-credential"
	maxCredentialFrame  = 16 << 10
	maxCredentialBytes  = 8192
	maxCredentialCalls  = 8
)

var errCredential = errors.New("credential handoff denied")
var credentialLimits = schema.Limits{MaxBytes: maxCredentialFrame, MaxDepth: 4, MaxTokens: 48}

// CredentialAttempt is the broker's independently checked delivery binding.
type CredentialAttempt struct {
	RequestID, ProfileID, ProcessorID, CredentialGeneration string
	DeadlineUnixMS, ExpiresUnixMS                           int64
	Host, Reason                                            string
	Sequence                                                uint64
}

type credentialRequest struct {
	Version int `json:"version"`
	CredentialAttempt
}

type credentialResponse struct {
	Request credentialRequest `json:"request"`
	Token   string            `json:"token"`
}

func attempt(req Request, host, reason string, sequence uint64) CredentialAttempt {
	return CredentialAttempt{RequestID: req.RequestID, ProfileID: req.ProfileID,
		ProcessorID: req.ProcessorID, CredentialGeneration: req.CredentialGeneration,
		DeadlineUnixMS: req.DeadlineUnixMS, Host: host, Reason: reason, Sequence: sequence}
}

func validCredentialRequest(w credentialRequest, req Request, sequence uint64) bool {
	if w.Version != Version || w.Host != "github.com" ||
		(w.Reason != "initial" && w.Reason != "refresh") {
		return false
	}
	expected := attempt(req, w.Host, w.Reason, sequence)
	return w.CredentialAttempt == expected
}

func ServeSyntheticCredentials(ctx context.Context, conn net.Conn, req Request, generation string, authorize func(context.Context, CredentialAttempt) error) error {
	if authorize == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return errCredential
	}
	return ServeCredentials(ctx, conn, req, generation, func(ctx context.Context, attempt CredentialAttempt, send func([]byte, time.Time) error) error {
		expiry := time.Now().Add(2 * time.Hour)
		attempt.ExpiresUnixMS = expiry.UnixMilli()
		if authorize(ctx, attempt) != nil {
			return errCredential
		}
		return send([]byte(SyntheticCredential), expiry)
	})
}

// ServeCredentials owns a private capability channel. deliver must be trusted
// broker code and keep current authorization valid through its synchronous
// send call; possession of the channel alone is not authorization. The
// request and generation must originate independently from broker state.
func ServeCredentials(ctx context.Context, conn net.Conn, req Request, generation string, deliver func(context.Context, CredentialAttempt, func([]byte, time.Time) error) error) error {
	if conn == nil {
		return errCredential
	}
	defer conn.Close()
	if ctx == nil || deliver == nil || generation != req.CredentialGeneration ||
		ValidateRequest(req, time.Now()) != nil || ctx.Err() != nil {
		return errCredential
	}
	ctx, cancel := context.WithDeadline(ctx, time.UnixMilli(req.DeadlineUnixMS))
	defer cancel()
	if setDeadline(ctx, conn, time.UnixMilli(req.DeadlineUnixMS)) != nil {
		return errCredential
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	for seq := uint64(1); seq <= maxCredentialCalls; seq++ {
		raw, err := readFrame(conn, maxCredentialFrame)
		if errors.Is(err, io.EOF) {
			if ctx.Err() != nil {
				return errCredential
			}
			return nil
		}
		if err != nil {
			return errCredential
		}
		var request credentialRequest
		err = schema.UnmarshalStrict(raw, credentialLimits, &request)
		clear(raw)
		if err != nil || !validCredentialRequest(request, req, seq) || ctx.Err() != nil ||
			!time.Now().Before(time.UnixMilli(req.DeadlineUnixMS)) {
			return errCredential
		}
		var mu sync.Mutex
		open, attempted, sent := true, false, false
		var sendErr error
		send := func(token []byte, expiry time.Time) error {
			mu.Lock()
			defer mu.Unlock()
			if !open || attempted {
				sendErr = errCredential
				return errCredential
			}
			attempted = true
			if !validCredentialToken(token) || ctx.Err() != nil ||
				!time.Now().Before(time.UnixMilli(req.DeadlineUnixMS)) ||
				!validCredentialExpiry(expiry) {
				sendErr = errCredential
				return errCredential
			}
			responseRequest := request
			responseRequest.ExpiresUnixMS = expiry.UnixMilli()
			response, err := json.Marshal(credentialResponse{Request: responseRequest, Token: string(token)})
			if err == nil {
				err = writeFrame(conn, response)
			}
			clear(response)
			if err != nil || ctx.Err() != nil {
				sendErr = errCredential
				return errCredential
			}
			sent = true
			return nil
		}
		err = deliver(ctx, request.CredentialAttempt, send)
		mu.Lock()
		open = false
		wasSent := sent
		writeErr := sendErr
		mu.Unlock()
		if err != nil || writeErr != nil || !wasSent || ctx.Err() != nil {
			return errCredential
		}
	}
	return nil
}

func validCredentialToken(token []byte) bool {
	if len(token) == 0 || len(token) > maxCredentialBytes {
		return false
	}
	for _, c := range token {
		if c < 33 || c > 126 || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func validCredentialExpiry(expiry time.Time) bool {
	now := time.Now()
	return expiry.After(now.Add(time.Hour)) && !expiry.After(now.Add(24*time.Hour))
}

// CredentialClient binds callbacks to a single request and channel.
// Closing the context or client terminates pending I/O and prevents reuse.
type CredentialClient struct {
	ctx           context.Context
	cancel        context.CancelFunc
	conn          net.Conn
	req           Request
	mu            sync.Mutex
	seq           uint64
	once          sync.Once
	syntheticOnly bool
}

func NewSyntheticCredentialClient(ctx context.Context, conn net.Conn, req Request) (*CredentialClient, error) {
	return newCredentialClient(ctx, conn, req, true)
}

// NewCredentialClient accepts a broker-delivered token over a private channel.
// The caller remains responsible for confining and authenticating the peer.
func NewCredentialClient(ctx context.Context, conn net.Conn, req Request) (*CredentialClient, error) {
	return newCredentialClient(ctx, conn, req, false)
}

func newCredentialClient(ctx context.Context, conn net.Conn, req Request, syntheticOnly bool) (*CredentialClient, error) {
	if conn == nil {
		return nil, errCredential
	}
	if ctx == nil || ctx.Err() != nil || ValidateRequest(req, time.Now()) != nil ||
		setDeadline(ctx, conn, time.UnixMilli(req.DeadlineUnixMS)) != nil {
		_ = conn.Close()
		return nil, errCredential
	}
	ctx, cancel := context.WithDeadline(ctx, time.UnixMilli(req.DeadlineUnixMS))
	c := &CredentialClient{ctx: ctx, cancel: cancel, conn: conn, req: req, syntheticOnly: syntheticOnly}
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	return c, nil
}

func (c *CredentialClient) Close() error {
	c.once.Do(func() { c.cancel(); _ = c.conn.Close() })
	return nil
}

// Get returns a validated token and its absolute expiry.
func (c *CredentialClient) Get(host, reason string) (string, time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() != nil || !time.Now().Before(time.UnixMilli(c.req.DeadlineUnixMS)) || c.seq >= maxCredentialCalls {
		_ = c.Close()
		return "", time.Time{}, errCredential
	}
	c.seq++
	request := credentialRequest{Version: Version, CredentialAttempt: attempt(c.req, host, reason, c.seq)}
	if !validCredentialRequest(request, c.req, c.seq) {
		_ = c.Close()
		return "", time.Time{}, errCredential
	}
	raw, err := json.Marshal(request)
	if err == nil {
		err = writeFrame(c.conn, raw)
	}
	clear(raw)
	if err != nil {
		_ = c.Close()
		return "", time.Time{}, errCredential
	}
	raw, err = readFrame(c.conn, maxCredentialFrame)
	var response credentialResponse
	if err == nil {
		err = schema.UnmarshalStrict(raw, credentialLimits, &response)
	}
	clear(raw)
	expiry := time.UnixMilli(response.Request.ExpiresUnixMS)
	response.Request.ExpiresUnixMS = 0
	if err != nil || response.Request != request || !validCredentialToken([]byte(response.Token)) ||
		(c.syntheticOnly && (response.Token != SyntheticCredential || expiry.After(time.Now().Add(2*time.Hour)))) ||
		c.ctx.Err() != nil || !time.Now().Before(time.UnixMilli(c.req.DeadlineUnixMS)) ||
		!validCredentialExpiry(expiry) {
		_ = c.Close()
		return "", time.Time{}, errCredential
	}
	return response.Token, expiry, nil
}
