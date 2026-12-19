//go:build linux

package adapterprotocol

import (
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// NewPrivateSocketPair creates a connected, close-on-exec Unix socket pair.
// The parent owns the returned connection and file. A trusted launcher may
// explicitly pass the file to exactly one child, then close its own copy.
// Possession grants channel access; this function does not isolate a child or
// prove that its executable, process tree, or network policy is trustworthy.
func NewPrivateSocketPair() (net.Conn, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, errors.New("private adapter channel unavailable")
	}
	parent := os.NewFile(uintptr(fds[0]), "adapter-parent")
	child := os.NewFile(uintptr(fds[1]), "adapter-child")
	conn, err := net.FileConn(parent)
	closeErr := parent.Close()
	if err != nil || closeErr != nil {
		if conn != nil {
			_ = conn.Close()
		}
		_ = child.Close()
		return nil, nil, errors.New("private adapter channel unavailable")
	}
	return conn, child, nil
}
