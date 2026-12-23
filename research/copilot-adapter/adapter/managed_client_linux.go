//go:build linux

package adapter

import (
	"context"
	"errors"
	"os"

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
			proxy.resolved.Add(1)
			return "PROXY " + proxy.listener.Addr().String(), nil
		}
	}
	return options, nil
}

// ManagedInProcessClientOptions is an experimental configuration. The caller
// must verify the runtime library, sanitize the process environment and
// establish confinement before using it. The SDK reads COPILOT_CLI_PATH from
// the process environment rather than InProcessConnection.
func ManagedInProcessClientOptions(runtimePath, stateDir string, proxy *LoopbackProxy) (*copilot.ClientOptions, error) {
	if os.Getenv("COPILOT_CLI_PATH") != runtimePath {
		return nil, errors.New("in-process runtime path does not match the process environment")
	}
	options, err := ManagedClientOptions(runtimePath, stateDir, proxy)
	if err != nil {
		return nil, err
	}
	options.Runtime = copilot.InProcessConnection{BaseDirectory: stateDir}
	return options, nil
}
