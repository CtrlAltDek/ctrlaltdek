//go:build linux

package broker

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func adapterSocketIdentity(conn net.Conn) (uint64, bool) {
	socket, ok := conn.(syscall.Conn)
	if !ok {
		return 0, false
	}
	raw, err := socket.SyscallConn()
	if err != nil || raw == nil {
		return 0, false
	}
	var cookie uint64
	valid := false
	err = raw.Control(func(fd uintptr) {
		domain, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
		if err != nil || domain != unix.AF_UNIX {
			return
		}
		kind, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		if err != nil || kind != unix.SOCK_STREAM {
			return
		}
		peer, err := unix.Getpeername(int(fd))
		if _, ok := peer.(*unix.SockaddrUnix); err != nil || !ok {
			return
		}
		cookie, err = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
		valid = err == nil && cookie != 0
	})
	return cookie, err == nil && valid
}

// SO_COOKIE identifies the socket, not its descriptor or Go wrapper, so
// duplicated descriptors cannot masquerade as separate capability channels.
func distinctAdapterChannels(request, credentials net.Conn) bool {
	return distinctAdapterSockets(request, credentials)
}

func distinctAdapterSockets(conns ...net.Conn) bool {
	seen := make(map[uint64]bool, len(conns))
	for _, conn := range conns {
		id, ok := adapterSocketIdentity(conn)
		if !ok || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}
