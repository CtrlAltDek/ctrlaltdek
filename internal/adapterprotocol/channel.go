package adapterprotocol

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrInvalidFrame   = errors.New("provider adapter frame rejected")
	ErrOutcomeUnknown = errors.New("provider adapter outcome unknown")
	ErrExecution      = errors.New("provider adapter execution failed")
)

const maxHandoffDuration = 5 * time.Second

// Exchange sends one request over an already-established private channel and
// reads its correlated response. It owns and closes conn. Any failure after a
// send is attempted is ambiguous and must not be automatically retried.
//
// The caller must independently authenticate the channel, authorize the
// complete transfer, and enforce isolation before providing the connection.
func Exchange(ctx context.Context, conn net.Conn, req Request) (Response, error) {
	pending, err := BeginExchange(ctx, conn, req)
	if err != nil {
		return Response{}, err
	}
	return pending.Await(ctx)
}

// PendingExchange owns a request already handed to the adapter. Closing it
// stops waiting; it cannot recall bytes already delivered to the peer.
type PendingExchange struct {
	conn   net.Conn
	req    Request
	ctx    context.Context
	stop   func() bool
	used   atomic.Bool
	closed sync.Once
}

// BeginExchange sends an authorized request without waiting for inference.
// The broker can hold its revocation lock through this bounded handoff and
// release it before Await. It owns conn, including on failure.
func BeginExchange(ctx context.Context, conn net.Conn, req Request) (*PendingExchange, error) {
	if conn == nil {
		return nil, ErrInvalidFrame
	}
	if ctx == nil {
		_ = conn.Close()
		return nil, ErrInvalidFrame
	}
	raw, err := EncodeRequest(req, time.Now())
	if err != nil {
		_ = conn.Close()
		return nil, ErrInvalidFrame
	}
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	deadline := time.UnixMilli(req.DeadlineUnixMS)
	if err := setDeadline(ctx, conn, deadline); err != nil {
		_ = conn.Close()
		return nil, ErrInvalidFrame
	}
	handoffDeadline := time.Now().Add(maxHandoffDuration)
	if deadline.Before(handoffDeadline) {
		handoffDeadline = deadline
	}
	if d, ok := ctx.Deadline(); ok && d.Before(handoffDeadline) {
		handoffDeadline = d
	}
	if err := conn.SetWriteDeadline(handoffDeadline); err != nil {
		_ = conn.Close()
		return nil, ErrInvalidFrame
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	if err := writeFrame(conn, raw); err != nil {
		stop()
		_ = conn.Close()
		return nil, ErrOutcomeUnknown
	}
	return &PendingExchange{conn: conn, req: req, ctx: ctx, stop: stop}, nil
}

// Await receives one correlated result. Once a send has been attempted,
// transport failure, cancellation or invalid output has an unknown outcome.
func (p *PendingExchange) Await(ctx context.Context) (Response, error) {
	if p == nil || p.conn == nil || p.ctx == nil || ctx == nil || !p.used.CompareAndSwap(false, true) {
		return Response{}, ErrInvalidFrame
	}
	defer p.Close()
	if ctx.Err() != nil || p.ctx.Err() != nil {
		return Response{}, ErrOutcomeUnknown
	}
	if err := setDeadline(ctx, p.conn, time.UnixMilli(p.req.DeadlineUnixMS)); err != nil {
		return Response{}, ErrOutcomeUnknown
	}
	if p.ctx.Err() != nil {
		return Response{}, ErrOutcomeUnknown
	}
	stop := context.AfterFunc(ctx, func() { _ = p.conn.SetDeadline(time.Now()) })
	defer stop()
	raw, err := readFrame(p.conn, MaxResponseBytes)
	if err != nil {
		return Response{}, ErrOutcomeUnknown
	}
	resp, err := DecodeResponse(raw, p.req)
	if err != nil || ctx.Err() != nil || p.ctx.Err() != nil {
		return Response{}, ErrOutcomeUnknown
	}
	return resp, nil
}

// Close releases the channel and cancels pending I/O. It is safe to call
// concurrently or after Await.
func (p *PendingExchange) Close() {
	if p != nil {
		p.closed.Do(func() {
			if p.stop != nil {
				p.stop()
			}
			if p.conn != nil {
				_ = p.conn.Close()
			}
		})
	}
}

// ServeOne reads and processes one request on an already-authenticated
// private channel and closes it. execute must honor its context, and its
// caller remains responsible for terminating the isolated process tree.
// This function is not itself an authorization or isolation boundary.
func ServeOne(ctx context.Context, conn net.Conn, execute func(context.Context, Request) (Response, error)) error {
	if conn == nil || execute == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return ErrInvalidFrame
	}
	defer conn.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := setDeadline(ctx, conn, time.Now().Add(MaxDeadline)); err != nil {
		return ErrInvalidFrame
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	raw, err := readFrame(conn, MaxRequestBytes)
	if err != nil {
		return ErrInvalidFrame
	}
	req, err := DecodeRequest(raw, time.Now())
	if err != nil {
		return ErrInvalidFrame
	}
	deadline := time.UnixMilli(req.DeadlineUnixMS)
	if err := setDeadline(ctx, conn, deadline); err != nil {
		return ErrInvalidFrame
	}
	execCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	resp, err := execute(execCtx, req)
	if err != nil || execCtx.Err() != nil {
		return ErrExecution
	}
	raw, err = EncodeResponse(req, resp)
	if err != nil {
		return ErrExecution
	}
	if err := writeFrame(conn, raw); err != nil {
		return ErrExecution
	}
	return nil
}

func setDeadline(ctx context.Context, conn net.Conn, deadline time.Time) error {
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	return conn.SetDeadline(deadline)
}

func readFrame(r io.Reader, max int) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || uint64(size) > uint64(max) {
		return nil, ErrInvalidFrame
	}
	raw := make([]byte, int(size))
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func writeFrame(w io.Writer, raw []byte) error {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(raw)))
	for _, part := range [][]byte{header[:], raw} {
		for len(part) > 0 {
			n, err := w.Write(part)
			if err != nil {
				return err
			}
			if n <= 0 || n > len(part) {
				return io.ErrShortWrite
			}
			part = part[n:]
		}
	}
	return nil
}
