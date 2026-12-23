package adapter

import (
	"context"
	"errors"
	"net"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
)

// ServeBoundOne serves one correlated request using a separate credential
// capability. The caller must establish isolation, egress and current broker
// authorization before exposing either channel. Client construction happens
// only after the request passes the protocol's validation.
func ServeBoundOne(ctx context.Context, request, credential net.Conn, newClient func() (*copilot.Client, error), report func(string), networkFailure func() string) error {
	if newClient == nil {
		closeChannels(request, credential)
		return errors.New("provider client unavailable")
	}
	return serveBoundOne(ctx, request, credential, func() (sessionClient, error) {
		client, err := newClient()
		if err != nil || client == nil {
			return nil, errors.New("provider client unavailable")
		}
		return sdkSessionClient{client: client, report: report, networkFailure: networkFailure}, nil
	}, false)
}

func serveBoundOne(ctx context.Context, request, credential net.Conn, newClient func() (sessionClient, error), syntheticOnly bool) error {
	if ctx == nil || request == nil || credential == nil || newClient == nil {
		closeChannels(request, credential)
		return errors.New("provider channels unavailable")
	}
	defer credential.Close()
	return adapterprotocol.ServeOne(ctx, request, func(ctx context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
		client, err := newClient()
		if err != nil || client == nil {
			return adapterprotocol.Response{}, errors.New("provider client unavailable")
		}
		return runCredentialAutoSession(ctx, client, credential, req, syntheticOnly)
	})
}

func closeChannels(channels ...net.Conn) {
	for _, channel := range channels {
		if channel != nil {
			_ = channel.Close()
		}
	}
}
