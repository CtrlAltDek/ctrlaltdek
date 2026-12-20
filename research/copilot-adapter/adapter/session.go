package adapter

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
)

// RunAutoSession creates one SDK session, executes one approved turn and
// force-stops the client. CreateSession can start or restart the CLI. The
// caller must first confine the entire process tree, authorize the complete
// transfer, provide a session-bound credential callback and enforce egress.
// The launcher must still kill descendants and erase private session state.
// This function is not wired to the product or a live transport.
func RunAutoSession(ctx context.Context, client *copilot.Client, tokenProvider copilot.GitHubTokenProvider, req adapterprotocol.Request) (adapterprotocol.Response, error) {
	if client == nil {
		return adapterprotocol.Response{}, errors.New("provider client unavailable")
	}
	return runAutoSession(ctx, sdkSessionClient{client: client}, tokenProvider, req)
}

// RunSyntheticAutoSession obtains only the fixed synthetic token over a
// separate capability channel. It does not wire live custody or isolation.
func RunSyntheticAutoSession(ctx context.Context, client *copilot.Client, credential net.Conn, req adapterprotocol.Request) (adapterprotocol.Response, error) {
	if client == nil {
		if credential != nil {
			_ = credential.Close()
		}
		return adapterprotocol.Response{}, errors.New("provider client unavailable")
	}
	return runSyntheticAutoSession(ctx, sdkSessionClient{client: client}, credential, req)
}

func runSyntheticAutoSession(ctx context.Context, client sessionClient, credential net.Conn, req adapterprotocol.Request) (adapterprotocol.Response, error) {
	return runCredentialAutoSession(ctx, client, credential, req, true)
}

// RunBoundAutoSession uses a broker-authorized credential channel. The caller
// must establish confinement and broker authorization before starting the SDK.
func RunBoundAutoSession(ctx context.Context, client *copilot.Client, credential net.Conn, req adapterprotocol.Request) (adapterprotocol.Response, error) {
	if client == nil {
		if credential != nil {
			_ = credential.Close()
		}
		return adapterprotocol.Response{}, errors.New("provider client unavailable")
	}
	return runCredentialAutoSession(ctx, sdkSessionClient{client: client}, credential, req, false)
}

func runCredentialAutoSession(ctx context.Context, client sessionClient, credential net.Conn, req adapterprotocol.Request, syntheticOnly bool) (adapterprotocol.Response, error) {
	if ctx == nil || adapterprotocol.ValidateRequest(req, time.Now()) != nil {
		if credential != nil {
			_ = credential.Close()
		}
		client.forceStop()
		return adapterprotocol.Response{}, errors.New("provider request rejected")
	}
	sessionCtx, cancel := context.WithDeadline(ctx, time.UnixMilli(req.DeadlineUnixMS))
	defer cancel()
	var channel *adapterprotocol.CredentialClient
	var err error
	if syntheticOnly {
		channel, err = adapterprotocol.NewSyntheticCredentialClient(sessionCtx, credential, req)
	} else {
		channel, err = adapterprotocol.NewCredentialClient(sessionCtx, credential, req)
	}
	if err != nil {
		client.forceStop()
		return adapterprotocol.Response{}, errors.New("credential channel unavailable")
	}
	defer channel.Close()
	provider := func(args copilot.GitHubTokenProviderArgs) (*copilot.GitHubTokenProviderResult, error) {
		host, err := githubTokenHost(args.Host)
		if err != nil {
			return nil, errors.New("credential unavailable")
		}
		token, expiry, err := channel.Get(host, string(args.Reason))
		remaining := int64(time.Until(expiry) / time.Second)
		if err != nil || sessionCtx.Err() != nil || remaining <= 3600 {
			return nil, errors.New("credential unavailable")
		}
		return copilot.GitHubTokenResult(&copilot.GitHubToken{AccessToken: token, ExpiresIn: remaining}), nil
	}
	return runAutoSession(sessionCtx, client, provider, req)
}

type sessionClient interface {
	create(context.Context, *copilot.CreateSessionOptions) (TurnSession, error)
	forceStop()
}

type sdkSessionClient struct {
	client *copilot.Client
	report func(string)
}

func (c sdkSessionClient) create(ctx context.Context, options *copilot.CreateSessionOptions) (TurnSession, error) {
	if err := c.client.Start(ctx); err != nil {
		if c.report != nil {
			c.report(runtimeFailureClass(err))
		}
		return nil, err
	}
	s, err := c.client.CreateSession(ctx, options)
	if err != nil {
		if c.report != nil {
			c.report("session")
		}
		return nil, err
	}
	if s == nil {
		return nil, errors.New("provider session unavailable")
	}
	return s, nil
}

// Runtime errors can contain provider-controlled text; expose only fixed
// diagnostic classes to the local supervisor.
func runtimeFailureClass(err error) string {
	text := strings.ToLower(err.Error())
	for _, entry := range []struct{ match, class string }{
		{"open runtime", "guard-open"}, {"close descriptors", "guard-close"},
		{"limit descriptors", "guard-limit"}, {"install execution filter", "guard-filter"},
		{"execute runtime", "guard-exec"}, {"unknown option", "runtime-option"},
		{"invalid option", "runtime-option"}, {"protocol version", "runtime-protocol"},
	} {
		if strings.Contains(text, entry.match) {
			return entry.class
		}
	}
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "runtime-cancelled"
	case errors.Is(err, os.ErrPermission):
		return "runtime-permission"
	case errors.Is(err, os.ErrNotExist):
		return "runtime-path"
	case strings.Contains(text, "cli process exited"):
		return "runtime-process"
	default:
		return "runtime"
	}
}

func (c sdkSessionClient) forceStop() { c.client.ForceStop() }

func runAutoSession(ctx context.Context, client sessionClient, tokenProvider copilot.GitHubTokenProvider, req adapterprotocol.Request) (adapterprotocol.Response, error) {
	defer client.forceStop()
	if ctx == nil || tokenProvider == nil || adapterprotocol.ValidateRequest(req, time.Now()) != nil {
		return adapterprotocol.Response{}, errors.New("provider request rejected")
	}
	response := adapterprotocol.Response{
		Version: adapterprotocol.Version, RequestID: req.RequestID, ProfileID: req.ProfileID,
		ProcessorID: req.ProcessorID, CredentialGeneration: req.CredentialGeneration,
		Outcome: adapterprotocol.OutcomeFailed,
	}
	if req.ModelPolicy != adapterprotocol.ModelAuto {
		response.ErrorCode = "denied"
		return response, nil
	}
	if ctx.Err() != nil {
		response.ErrorCode = "cancelled"
		return response, nil
	}
	sessionCtx, cancel := context.WithDeadline(ctx, time.UnixMilli(req.DeadlineUnixMS))
	defer cancel()
	session, err := client.create(sessionCtx, autoSessionOptions(tokenProvider))
	if err != nil || session == nil {
		response.ErrorCode = "unavailable"
		if sessionCtx.Err() != nil {
			response.ErrorCode = "cancelled"
		}
		return response, nil
	}
	if sessionCtx.Err() != nil {
		response.ErrorCode = "cancelled"
		return response, nil
	}
	return ExecuteTurn(sessionCtx, session, req)
}
