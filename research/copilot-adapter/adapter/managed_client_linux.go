//go:build linux

package adapter

import (
	"context"
	"errors"

	copilot "github.com/microsoft/copilot-sdk/go/v2"
)

// ManagedClientOptions selects native SDK/CLI inference through the adapter's
// local relay. This configuration is not network enforcement: the launcher
// must independently confine the entire runtime to a private network namespace
// with no external routes and supply the broker-managed relay capability.
// The route is experimental and must not be used for live data until verified.
func ManagedClientOptions(runtimePath, stateDir string, proxy *LoopbackProxy) (*copilot.ClientOptions, error) {
	if proxy == nil || proxy.listener == nil || proxy.done == nil {
		return nil, errors.New("managed provider relay unavailable")
	}
	select {
	case <-proxy.done:
		return nil, errors.New("managed provider relay unavailable")
	default:
	}
	options, err := baseClientOptions(runtimePath, stateDir)
	if err != nil {
		return nil, err
	}
	options.Network.ResolveProxy = func(ctx context.Context, _ copilot.NetworkResolveProxyRequest) (string, error) {
		if ctx == nil || ctx.Err() != nil {
			return "", errors.New("managed provider relay unavailable")
		}
		select {
		case <-proxy.done:
			return "", errors.New("managed provider relay unavailable")
		default:
			return "PROXY " + proxy.listener.Addr().String(), nil
		}
	}
	return options, nil
}
