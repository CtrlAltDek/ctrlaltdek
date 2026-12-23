//go:build !linux

package broker

import (
	"context"
	"net"

	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
)

func managedControlIdle(net.Conn) bool { return false }

func serveManagedEgress(context.Context, *providerproxy.Broker, net.Conn, func(error)) error {
	return ErrTransferDenied
}
