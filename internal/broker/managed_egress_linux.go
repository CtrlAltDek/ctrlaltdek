//go:build linux

package broker

import (
	"context"
	"errors"
	"net"

	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
	"golang.org/x/sys/unix"
)

// A response cannot make an already closed or still active control channel
// successful merely by racing the proxy goroutine's final error report.
func managedControlIdle(conn net.Conn) bool {
	control, ok := conn.(*net.UnixConn)
	if !ok || control == nil {
		return false
	}
	raw, err := control.SyscallConn()
	if err != nil {
		return false
	}
	idle := false
	err = raw.Control(func(fd uintptr) {
		var data [1]byte
		_, _, recvErr := unix.Recvfrom(int(fd), data[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
		idle = errors.Is(recvErr, unix.EAGAIN) || errors.Is(recvErr, unix.EWOULDBLOCK)
	})
	return err == nil && idle
}

func serveManagedEgress(ctx context.Context, proxy *providerproxy.Broker, conn net.Conn, report func(error)) error {
	control, ok := conn.(*net.UnixConn)
	if !ok || control == nil {
		return ErrTransferDenied
	}
	return proxy.ServeControl(ctx, control, report)
}
