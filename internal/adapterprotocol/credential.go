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
	maxCredentialFrame  = 4096
	maxCredentialCalls  = 8
)

var errCredential = errors.New("synthetic credential handoff denied")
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

// ServeSyntheticCredentials owns one private capability channel. The request
// and generation must come independently from trusted broker configuration;
// authorize must honor its context and recheck current authority for every
// individual delivery.
// Only the fixed synthetic value can be delivered by this implementation.
func ServeSyntheticCredentials(ctx context.Context, conn net.Conn, req Request, generation string, authorize func(context.Context, CredentialAttempt) error) error {
	if conn == nil {
		return errCredential
	}
	defer conn.Close()
	if ctx == nil || authorize == nil || generation != req.CredentialGeneration ||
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
		delivery := request.CredentialAttempt
		delivery.ExpiresUnixMS = time.Now().Add(2 * time.Hour).UnixMilli()
		if authorize(ctx, delivery) != nil || ctx.Err() != nil ||
			!time.Now().Before(time.UnixMilli(req.DeadlineUnixMS)) {
			return errCredential
		}
		request.ExpiresUnixMS = delivery.ExpiresUnixMS
		raw, err = json.Marshal(credentialResponse{Request: request, Token: SyntheticCredential})
		if err != nil {
			return errCredential
		}
		err = writeFrame(conn, raw)
		clear(raw)
		if err != nil || ctx.Err() != nil {
			return errCredential
		}
	}
	return nil
}

// SyntheticCredentialClient binds callbacks to a single request and channel.
// Closing the context or client terminates pending I/O and prevents reuse.
type SyntheticCredentialClient struct {
	ctx    context.Context
	cancel context.CancelFunc
	conn   net.Conn
	req    Request
	mu     sync.Mutex
	seq    uint64
	once   sync.Once
}

func NewSyntheticCredentialClient(ctx context.Context, conn net.Conn, req Request) (*SyntheticCredentialClient, error) {
	if conn == nil {
		return nil, errCredential
	}
	if ctx == nil || ctx.Err() != nil || ValidateRequest(req, time.Now()) != nil ||
		setDeadline(ctx, conn, time.UnixMilli(req.DeadlineUnixMS)) != nil {
		_ = conn.Close()
		return nil, errCredential
	}
	ctx, cancel := context.WithDeadline(ctx, time.UnixMilli(req.DeadlineUnixMS))
	c := &SyntheticCredentialClient{ctx: ctx, cancel: cancel, conn: conn, req: req}
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	return c, nil
}

func (c *SyntheticCredentialClient) Close() error {
	c.once.Do(func() { c.cancel(); _ = c.conn.Close() })
	return nil
}

// Get returns only the fixed synthetic token and its absolute expiry.
func (c *SyntheticCredentialClient) Get(host, reason string) (string, time.Time, error) {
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
	if err != nil || response.Request != request || response.Token != SyntheticCredential ||
		c.ctx.Err() != nil || !time.Now().Before(time.UnixMilli(c.req.DeadlineUnixMS)) ||
		!expiry.After(time.Now().Add(time.Hour)) || expiry.After(time.Now().Add(2*time.Hour)) {
		_ = c.Close()
		return "", time.Time{}, errCredential
	}
	return response.Token, expiry, nil
}
