package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/netguard"
	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
)

type adapterWait struct {
	grant  string
	cancel context.CancelFunc
}

func egressFailureCode(err error) string {
	if class := providerproxy.DeniedDestinationClass(err); class != "" {
		return "destination_denied_" + class
	}
	for _, entry := range []struct {
		err  error
		code string
	}{
		{providerproxy.ErrDestinationDenied, "destination_denied"},
		{providerproxy.ErrPrivateAddress, "private_address"},
		{providerproxy.ErrCapacity, "capacity"},
		{providerproxy.ErrDirectUnavailable, "direct_unavailable"},
		{providerproxy.ErrProxyUnavailable, "proxy_unavailable"},
		{providerproxy.ErrProxyTLS, "proxy_tls"},
		{providerproxy.ErrMalformedCONNECT, "proxy_malformed"},
		{providerproxy.ErrProxyRejected, "proxy_rejected"},
		{providerproxy.ErrByteLimit, "byte_limit"},
		{providerproxy.ErrTunnelFailed, "tunnel_failed"},
		{netguard.ErrProxyConfigured, "network_policy"},
	} {
		if errors.Is(err, entry.err) {
			return entry.code
		}
	}
	return "control_unconfirmed"
}

func newAdapterRequestID(random io.Reader) (string, error) {
	var id [16]byte
	if _, err := io.ReadFull(random, id[:]); err != nil {
		return "", err
	}
	return "adapter-" + hex.EncodeToString(id[:]), nil
}

// Exchange owns an independently authenticated, isolated adapter channel.
// This is trusted wiring only: no application runner or credential API is
// installed. ResultJSON and attribution remain untrusted, not view authority.
func (a CopilotAutoAdapter) Exchange(ctx context.Context, prompt string, conn net.Conn) (adapterprotocol.Response, error) {
	return a.exchange(ctx, prompt, conn, nil, nil, nil)
}

func (a CopilotAutoAdapter) selectView(workspace, viewID string, base int64) (CopilotAutoAdapter, error) {
	if a.transfer.b == nil {
		return CopilotAutoAdapter{}, ErrTransferDenied
	}
	b := a.transfer.b
	if _, ok := b.LiveViewChanges(); !ok || b.liveTransfer.Processor.Workspace != workspace {
		return CopilotAutoAdapter{}, ErrTransferDenied
	}
	selected, err := b.liveViews.Get(workspace, viewID)
	if err != nil || selected.ID != viewID || selected.Revision != base {
		return CopilotAutoAdapter{}, ErrTransferDenied
	}
	a.transfer.selected = selected.Clone()
	return a, nil
}

// ExchangeSelected obtains the snapshot from trusted view storage and releases
// it only through the existing source/field/classification disclosure checks.
func (a CopilotAutoAdapter) ExchangeSelected(ctx context.Context, prompt, workspace, viewID string, base int64, conn net.Conn) (adapterprotocol.Response, error) {
	selected, err := a.selectView(workspace, viewID, base)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return adapterprotocol.Response{}, err
	}
	return selected.Exchange(ctx, prompt, conn)
}

// ExchangeSelectedSource is trusted-only wiring for exercising the same
// metadata projection without the managed provider channels.
func (a CopilotAutoAdapter) ExchangeSelectedSource(ctx context.Context, prompt, workspace, viewID string, base int64, sourceID string, conn net.Conn) (adapterprotocol.Response, error) {
	selected, err := a.selectView(workspace, viewID, base)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return adapterprotocol.Response{}, err
	}
	selected.transfer.selectedSourceID = sourceID
	return selected.Exchange(ctx, prompt, conn)
}

func (a CopilotAutoAdapter) ExchangeSelectedWithCredentials(ctx context.Context, prompt, workspace, viewID string, base int64, conn, credentials net.Conn, manager *copilotauth.Manager) (adapterprotocol.Response, error) {
	selected, err := a.selectView(workspace, viewID, base)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		if credentials != nil {
			_ = credentials.Close()
		}
		return adapterprotocol.Response{}, err
	}
	return selected.ExchangeWithCredentials(ctx, prompt, conn, credentials, manager)
}

// ExchangeSelectedWithManagedEgress combines selected-view disclosure with
// the same trusted-only managed egress boundary.
func (a CopilotAutoAdapter) ExchangeSelectedWithManagedEgress(ctx context.Context, prompt, workspace, viewID string, base int64, conn, credentials, control net.Conn, manager *copilotauth.Manager, proxy *providerproxy.Broker) (adapterprotocol.Response, error) {
	selected, err := a.selectView(workspace, viewID, base)
	if err != nil {
		for _, channel := range []net.Conn{conn, credentials, control} {
			closeManagedChannel(channel)
		}
		return adapterprotocol.Response{}, err
	}
	return selected.ExchangeWithManagedEgress(ctx, prompt, conn, credentials, control, manager, proxy)
}

// ExchangeSelectedSourceWithManagedEgress adds only a broker-resolved public
// source descriptor to a selected-view request; source items are not included.
func (a CopilotAutoAdapter) ExchangeSelectedSourceWithManagedEgress(ctx context.Context, prompt, workspace, viewID string, base int64, sourceID string, conn, credentials, control net.Conn, manager *copilotauth.Manager, proxy *providerproxy.Broker) (adapterprotocol.Response, error) {
	selected, err := a.selectView(workspace, viewID, base)
	if err != nil {
		for _, channel := range []net.Conn{conn, credentials, control} {
			closeManagedChannel(channel)
		}
		return adapterprotocol.Response{}, err
	}
	selected.transfer.selectedSourceID = sourceID
	return selected.ExchangeWithManagedEgress(ctx, prompt, conn, credentials, control, manager, proxy)
}

// ExchangeWithCredentials is experimental trusted wiring, never a worker API.
// It owns two independently authenticated private channels and a preprovisioned
// manager. It neither acquires/refreshes credentials nor enables live transport.
func (a CopilotAutoAdapter) ExchangeWithCredentials(ctx context.Context, prompt string, conn, credentials net.Conn, manager *copilotauth.Manager) (adapterprotocol.Response, error) {
	if manager == nil || !distinctAdapterChannels(conn, credentials) {
		if credentials != nil {
			_ = credentials.Close()
		}
		if conn != nil {
			_ = conn.Close()
		}
		return adapterprotocol.Response{}, ErrTransferDenied
	}
	defer credentials.Close()
	return a.exchange(ctx, prompt, conn, credentials, manager, nil)
}

type managedEgress struct {
	control net.Conn
	proxy   *providerproxy.Broker
}

func nilManagedChannel(conn net.Conn) bool {
	if conn == nil {
		return true
	}
	value := reflect.ValueOf(conn)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	}
	return false
}

func closeManagedChannel(conn net.Conn) {
	if nilManagedChannel(conn) {
		return
	}
	_ = conn.Close()
}

// ExchangeWithManagedEgress is trusted-only, experimental wiring. It owns
// three distinct private channels and a previously configured managed proxy.
// It does not configure an adapter, authorize a route, or launch a process.
func (a CopilotAutoAdapter) ExchangeWithManagedEgress(ctx context.Context, prompt string, conn, credentials, control net.Conn, manager *copilotauth.Manager, proxy *providerproxy.Broker) (adapterprotocol.Response, error) {
	defer func() {
		closeManagedChannel(conn)
		closeManagedChannel(credentials)
		closeManagedChannel(control)
	}()
	unixControl, ok := control.(*net.UnixConn)
	if manager == nil || proxy == nil || !ok || unixControl == nil ||
		nilManagedChannel(conn) || nilManagedChannel(credentials) ||
		!distinctAdapterSockets(conn, credentials, control) {
		return adapterprotocol.Response{}, ErrTransferDenied
	}
	return a.exchange(ctx, prompt, conn, credentials, manager, &managedEgress{control: control, proxy: proxy})
}

func (a CopilotAutoAdapter) exchange(ctx context.Context, prompt string, conn, credentials net.Conn, manager *copilotauth.Manager, egress *managedEgress) (adapterprotocol.Response, error) {
	if conn == nil {
		return adapterprotocol.Response{}, ErrTransferDenied
	}
	defer conn.Close()
	if a.transfer.b == nil || ctx == nil {
		return adapterprotocol.Response{}, ErrTransferDenied
	}
	b := a.transfer.b
	cfg := b.liveTransfer
	if cfg == nil {
		return adapterprotocol.Response{}, ErrTransferDenied
	}
	if credentials != nil && (!cfg.Consent.AllowCredentialHandoff || contains(b.org.DenyOperations, ModelCredentialOp)) {
		return adapterprotocol.Response{}, ErrTransferDenied
	}
	requestID, err := newAdapterRequestID(rand.Reader)
	if err != nil {
		return adapterprotocol.Response{}, ErrTransferDenied
	}
	deadline := time.Now().Add(time.Minute)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	req := adapterprotocol.Request{
		Version: adapterprotocol.Version, RequestID: requestID,
		ProfileID: cfg.ProfileID, ProcessorID: cfg.Processor.Registration,
		CredentialGeneration: cfg.CredentialGeneration, DeadlineUnixMS: deadline.UnixMilli(),
		ModelPolicy: adapterprotocol.ModelAuto, UnknownProcessorPolicy: adapterprotocol.AllowUnknownProcessor,
		MaxOutputBytes: cfg.MaxOutputBytes,
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	b.mu.Lock()
	if b.adapterWaits == nil {
		b.adapterWaits = map[string]adapterWait{}
	}
	b.adapterWaits[req.RequestID] = adapterWait{grant: cfg.Scope.ID, cancel: cancel}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.adapterWaits, req.RequestID)
		b.mu.Unlock()
	}()
	correlation := audit.Record{AdapterRequestID: req.RequestID, AdapterProfileID: req.ProfileID,
		CredentialGeneration: req.CredentialGeneration, AdapterDeadlineMS: req.DeadlineUnixMS}
	a.transfer.correlation = &correlation
	a.transfer.validate = func(raw []byte) error {
		if hooks.ContainsSecret(req.ProfileID) || hooks.ContainsSecret(req.ProcessorID) ||
			hooks.ContainsSecret(req.CredentialGeneration) {
			return ErrTransferDenied
		}
		req.PayloadJSON = string(raw)
		_, err := adapterprotocol.EncodeRequest(req, time.Now())
		return err
	}
	var pending *adapterprotocol.PendingExchange
	var sendErr error
	if err := a.release(ctx, prompt, func(raw []byte) {
		// release holds the revocation lock through BeginExchange only.
		// PayloadJSON is precisely the serialization committed to audit.
		pending, sendErr = adapterprotocol.BeginExchange(ctx, conn, req)
	}); err != nil {
		return adapterprotocol.Response{}, err
	}
	var proxyDone chan struct{}
	var proxyCancel context.CancelFunc
	var proxyFailed atomic.Bool
	var proxyFailure atomic.Pointer[string]
	if egress != nil && sendErr == nil && ctx.Err() == nil {
		proxyCtx, stopProxy := context.WithCancel(ctx)
		proxyCancel = stopProxy
		proxyDone = make(chan struct{})
		go func() {
			defer close(proxyDone)
			fail := func(err error) {
				if err == nil || proxyCtx.Err() != nil &&
					(errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
					return
				}
				code := egressFailureCode(err)
				proxyFailure.CompareAndSwap(nil, &code)
				proxyFailed.Store(true)
				cancel()
			}
			err := serveManagedEgress(proxyCtx, egress.proxy, egress.control, fail)
			if err != nil {
				fail(err)
			} else {
				proxyFailed.Store(true)
				cancel()
			}
		}()
	}
	var credentialDone chan error
	if credentials != nil && sendErr == nil {
		credentialDone = make(chan error, 1)
		go func() {
			credentialErr := a.serveCredentials(ctx, credentials, req, manager)
			if credentialErr != nil {
				cancel()
			}
			credentialDone <- credentialErr
		}()
	}
	resp := adapterprotocol.Response{}
	err = sendErr
	if err == nil {
		resp, err = pending.Await(ctx)
	}
	if proxyDone != nil {
		if !managedControlIdle(egress.control) {
			proxyFailed.Store(true)
		}
		proxyCancel()
		_ = egress.control.Close()
		<-proxyDone
		if proxyFailed.Load() {
			resp = adapterprotocol.Response{}
			err = adapterprotocol.ErrOutcomeUnknown
		}
	}
	b.mu.Lock()
	g := b.transfers[cfg.Scope.ID]
	revoked := b.fault != nil || g == nil || g.Revoked
	b.mu.Unlock()
	if ctx.Err() != nil || revoked {
		resp = adapterprotocol.Response{}
		err = adapterprotocol.ErrOutcomeUnknown
	}
	if credentialDone != nil {
		// A successful adapter closes its credential channel before completing
		// inference. Never disguise an authorization/protocol failure as cleanup.
		timer := time.NewTimer(time.Second)
		var credentialErr error
		credentialFinished := false
		select {
		case credentialErr = <-credentialDone:
			credentialFinished = true
		case <-ctx.Done():
			credentialErr = adapterprotocol.ErrOutcomeUnknown
		case <-timer.C:
			credentialErr = adapterprotocol.ErrOutcomeUnknown
		}
		timer.Stop()
		cancel()
		_ = credentials.Close()
		if !credentialFinished {
			select {
			case <-credentialDone:
			case <-time.After(time.Second):
				credentialErr = adapterprotocol.ErrOutcomeUnknown
			}
		}
		if credentialErr != nil {
			err = adapterprotocol.ErrOutcomeUnknown
			resp = adapterprotocol.Response{}
		}
	}
	outcome := adapterprotocol.OutcomeUnknown
	if err == nil {
		outcome = resp.Outcome
	}
	r := correlation
	r.Kind, r.Actor, r.Operation, r.Destination = "model.adapter.outcome", "broker", ModelRequestOp, cfg.Provider
	r.GrantID, r.Registration, r.ProcessorDigest = cfg.Scope.ID, cfg.Processor.Registration, b.agent.ProcessorDigest
	r.Outcome, r.PolicyVersion = string(outcome), b.org.Version
	if code := proxyFailure.Load(); code != nil {
		r.EgressErrorCode = *code
	} else if proxyFailed.Load() {
		r.EgressErrorCode = "control_unconfirmed"
	}
	if err == nil {
		if resp.Outcome == adapterprotocol.OutcomeFailed {
			r.AdapterErrorCode = resp.ErrorCode
		}
		r.AdapterEvidenceAdvisory = resp.Usage != nil || resp.Attribution != nil
		if resp.Usage != nil {
			r.InputTokens, r.OutputTokens = resp.Usage.InputTokens, resp.Usage.OutputTokens
		}
		if resp.Attribution != nil {
			r.ResolvedModel = hooks.Redact(resp.Attribution.ResolvedModel)
			r.DownstreamProcessor = hooks.Redact(resp.Attribution.DownstreamProcessor)
			r.ReportedProviderID = hooks.Redact(resp.Attribution.ReportedProviderID)
		}
	}
	if _, auditErr := b.audit.Append(r); auditErr != nil {
		b.mu.Lock()
		if b.fault == nil {
			b.fault = auditErr
		}
		b.mu.Unlock()
		return adapterprotocol.Response{}, adapterprotocol.ErrOutcomeUnknown
	}
	if err != nil {
		return adapterprotocol.Response{}, adapterprotocol.ErrOutcomeUnknown
	}
	if resp.Outcome == adapterprotocol.OutcomeCompleted && b.liveViews != nil {
		b.mu.Lock()
		for id, receipt := range b.modelReceipts {
			if !b.now().Before(receipt.ExpiresAt) {
				delete(b.modelReceipts, id)
			}
		}
		for id, proposal := range b.viewProposals {
			if !b.now().Before(proposal.ExpiresAt) {
				delete(b.viewProposals, id)
			}
		}
		g := b.transfers[cfg.Scope.ID]
		if b.fault == nil && g != nil && !g.Revoked && len(b.modelReceipts) < 64 {
			var projection CopilotAutoRequest
			if err := json.Unmarshal([]byte(req.PayloadJSON), &projection); err != nil {
				b.mu.Unlock()
				return adapterprotocol.Response{}, adapterprotocol.ErrOutcomeUnknown
			}
			if projection.SelectedView != nil {
				b.modelReceipts[req.RequestID] = modelReceipt{RequestID: req.RequestID, GrantID: cfg.Scope.ID,
					Workspace: cfg.Processor.Workspace, Profile: cfg.ProfileID, Result: resp.ResultJSON,
					TermsDigest: digest("processor-terms", b.liveTerms()), SelectedSnapshot: projection.SelectedView,
					SelectedSource: projection.SelectedSource,
					ExpiresAt:      b.now().Add(5 * time.Minute)}
			}
		}
		b.mu.Unlock()
	}
	return resp, nil
}
