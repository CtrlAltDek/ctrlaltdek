//go:build linux

// Package apexruntime contains the disabled product-side Apex exchange path.
package apexruntime

import (
	"context"
	"errors"
	"net"
	"os"
	"reflect"
	"sync"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
)

var ErrDisabled = errors.New("Apex provider runtime is disabled pending independent verification")

const verifiedApexLive = false

// Enabled reports the existing runtime gate without starting a lifecycle.
func Enabled() bool { return verifiedApexLive }

// Lifecycle is supplied only by trusted process-management code. It must call
// action at most once, synchronously, after verifying the supervisor, and must
// finish bounded teardown before returning.
type Lifecycle interface {
	RunWithSupervisor(context.Context, func(context.Context, *net.UnixConn) error) error
}

type managedExchange func(context.Context, string, net.Conn, net.Conn, net.Conn, *copilotauth.Manager, *providerproxy.Broker) (adapterprotocol.Response, error)
type selectedManagedExchange func(context.Context, string, string, string, int64, net.Conn, net.Conn, net.Conn, *copilotauth.Manager, *providerproxy.Broker) (adapterprotocol.Response, error)

type Runner struct {
	lifecycle   Lifecycle
	exchange    managedExchange
	selected    selectedManagedExchange
	credentials *copilotauth.Manager
	proxy       *providerproxy.Broker
}

// New wires trusted components only; it neither starts a process nor enables
// a provider. The broker retains transfer, credential and egress authority.
func New(lifecycle Lifecycle, adapter broker.CopilotAutoAdapter, credentials *copilotauth.Manager, proxy *providerproxy.Broker) *Runner {
	return &Runner{lifecycle: lifecycle, exchange: adapter.ExchangeWithManagedEgress,
		selected: adapter.ExchangeSelectedWithManagedEgress, credentials: credentials, proxy: proxy}
}

// Run is intentionally unavailable until the launch and handoff guarantees
// are independently implemented and verified. There is no configuration switch.
func (r *Runner) Run(ctx context.Context, prompt string) (adapterprotocol.Response, error) {
	if !verifiedApexLive {
		return adapterprotocol.Response{}, ErrDisabled
	}
	return r.run(ctx, prompt)
}

// RunSelected releases only the specified broker-validated view revision.
// As with Run, live execution is unconditionally disabled.
func (r *Runner) RunSelected(ctx context.Context, prompt, workspace, viewID string, revision int64) (adapterprotocol.Response, error) {
	if !verifiedApexLive {
		return adapterprotocol.Response{}, ErrDisabled
	}
	return r.runSelected(ctx, prompt, workspace, viewID, revision)
}

func (r *Runner) run(ctx context.Context, prompt string) (adapterprotocol.Response, error) {
	if r == nil || r.exchange == nil {
		return adapterprotocol.Response{}, broker.ErrTransferDenied
	}
	return r.runExchange(ctx, func(ctx context.Context, request, credentials, control net.Conn) (adapterprotocol.Response, error) {
		return r.exchange(ctx, prompt, request, credentials, control, r.credentials, r.proxy)
	})
}

func (r *Runner) runSelected(ctx context.Context, prompt, workspace, viewID string, revision int64) (adapterprotocol.Response, error) {
	if r == nil || r.selected == nil || schema.Ident("workspace", workspace) != nil ||
		schema.Ident("viewId", viewID) != nil || revision <= 0 {
		return adapterprotocol.Response{}, broker.ErrTransferDenied
	}
	return r.runExchange(ctx, func(ctx context.Context, request, credentials, control net.Conn) (adapterprotocol.Response, error) {
		return r.selected(ctx, prompt, workspace, viewID, revision, request, credentials, control, r.credentials, r.proxy)
	})
}

func (r *Runner) runExchange(ctx context.Context, exchange func(context.Context, net.Conn, net.Conn, net.Conn) (adapterprotocol.Response, error)) (adapterprotocol.Response, error) {
	if ctx == nil || nilLifecycle(r.lifecycle) || exchange == nil || r.credentials == nil || r.proxy == nil {
		return adapterprotocol.Response{}, broker.ErrTransferDenied
	}
	if err := ctx.Err(); err != nil {
		return adapterprotocol.Response{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	var mu sync.Mutex
	var response adapterprotocol.Response
	var actionErr error
	var called, done, closed, repeated bool
	err := r.lifecycle.RunWithSupervisor(ctx, func(actionCtx context.Context, control *net.UnixConn) error {
		mu.Lock()
		if closed || called {
			repeated = true
			mu.Unlock()
			return broker.ErrTransferDenied
		}
		called = true
		mu.Unlock()
		var result adapterprotocol.Response
		var err error
		if actionCtx == nil || actionCtx.Err() != nil {
			err = broker.ErrTransferDenied
		} else {
			bounded, stop := context.WithCancel(ctx)
			stopAction := context.AfterFunc(actionCtx, stop)
			result, err = exchangeWithSupervisor(bounded, control, exchange)
			stopAction()
			stop()
		}
		mu.Lock()
		response, actionErr, done = result, err, true
		mu.Unlock()
		return err
	})
	mu.Lock()
	closed = true
	result, exchangeErr, complete, duplicate := response, actionErr, done, repeated
	mu.Unlock()
	if err != nil || exchangeErr != nil {
		return adapterprotocol.Response{}, errors.Join(err, exchangeErr)
	}
	if !complete || duplicate {
		return adapterprotocol.Response{}, errors.New("supervisor exchange did not complete")
	}
	if err := ctx.Err(); err != nil {
		return adapterprotocol.Response{}, err
	}
	return result, nil
}

func nilLifecycle(lifecycle Lifecycle) bool {
	if lifecycle == nil {
		return true
	}
	value := reflect.ValueOf(lifecycle)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	}
	return false
}

func exchangeWithSupervisor(ctx context.Context, control *net.UnixConn, exchange func(context.Context, net.Conn, net.Conn, net.Conn) (adapterprotocol.Response, error)) (adapterprotocol.Response, error) {
	if ctx == nil || ctx.Err() != nil || control == nil {
		return adapterprotocol.Response{}, broker.ErrTransferDenied
	}
	var peers [3]net.Conn
	var files [3]*os.File
	for i := range peers {
		var err error
		peers[i], files[i], err = adapterprotocol.NewPrivateSocketPair()
		if err != nil {
			return adapterprotocol.Response{}, err
		}
		defer peers[i].Close()
		defer files[i].Close()
	}
	if err := adapterprotocol.SendCapabilities(ctx, control, files); err != nil {
		return adapterprotocol.Response{}, err
	}
	for _, file := range files {
		if err := file.Close(); err != nil {
			return adapterprotocol.Response{}, err
		}
	}
	return exchange(ctx, peers[0], peers[1], peers[2])
}
