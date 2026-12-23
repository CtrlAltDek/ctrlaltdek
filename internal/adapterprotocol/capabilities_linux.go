//go:build linux

package adapterprotocol

import (
	"context"
	"errors"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const capabilityCount = 3

// Supervisor status is advisory process-lifecycle evidence, not proof of
// credential delivery, transfer outcome, or isolation.
const (
	SupervisorStatusHandshake byte = 'H'
	SupervisorStatusSpawn     byte = 'S'
	SupervisorStatusChannels  byte = 'C'
	SupervisorStatusProxy     byte = 'P'
	SupervisorStatusExchange  byte = 'E'
	SupervisorStatusRuntime   byte = 'R'
	SupervisorStatusSession   byte = 'T'
	SupervisorStatusOther     byte = 'X'
	SupervisorStatusExited    byte = 'O'

	AdapterExitChannels          = 10
	AdapterExitProxy             = 11
	AdapterExitExchange          = 12
	AdapterExitRuntime           = 13
	AdapterExitSession           = 14
	AdapterExitGuardOpen         = 16
	AdapterExitGuardClose        = 17
	AdapterExitGuardLimit        = 18
	AdapterExitGuardFilter       = 19
	AdapterExitGuardExec         = 20
	AdapterExitRuntimePath       = 21
	AdapterExitRuntimePermission = 22
	AdapterExitRuntimeCancelled  = 23
	AdapterExitRuntimeProtocol   = 24
	AdapterExitRuntimeOption     = 25
	AdapterExitRuntimeProcess    = 26
)

// SendCapabilities transfers the request, credential and managed-egress
// socket endpoints to a separately verified supervisor. Control is an
// authenticated private Unix stream; possession alone does not establish
// isolation or authorization. The sender retains ownership of files.
func SendCapabilities(ctx context.Context, control *net.UnixConn, files [capabilityCount]*os.File) error {
	if ctx == nil || control == nil || ctx.Err() != nil {
		return ErrInvalidFrame
	}
	var fds []int
	defer func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}()
	for _, file := range files {
		if file == nil {
			return ErrInvalidFrame
		}
		raw, err := file.SyscallConn()
		if err != nil {
			return ErrInvalidFrame
		}
		fd := -1
		var dupErr error
		if err := raw.Control(func(original uintptr) {
			fd, dupErr = unix.FcntlInt(original, unix.F_DUPFD_CLOEXEC, 3)
		}); err != nil || dupErr != nil {
			return ErrInvalidFrame
		}
		fds = append(fds, fd)
	}
	if err := validateCapabilityControl(control, fds); err != nil {
		return err
	}
	if err := setCapabilityDeadline(ctx, control); err != nil {
		return err
	}
	defer control.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { _ = control.Close() })
	defer stop()
	rights := unix.UnixRights(fds...)
	n, oobn, err := control.WriteMsgUnix([]byte{1}, rights, nil)
	if err != nil || n != 1 || oobn != len(rights) {
		_ = control.Close()
		return ErrInvalidFrame
	}
	return nil
}

// ReceiveCapabilities receives exactly three distinct connected Unix streams.
// The returned files are close-on-exec and belong to the caller. Any malformed
// message is rejected and all received descriptors are closed.
func ReceiveCapabilities(ctx context.Context, control *net.UnixConn) ([capabilityCount]*os.File, error) {
	var files [capabilityCount]*os.File
	if ctx == nil || control == nil || ctx.Err() != nil {
		return files, ErrInvalidFrame
	}
	if err := setCapabilityDeadline(ctx, control); err != nil {
		return files, err
	}
	defer control.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { _ = control.Close() })
	defer stop()
	raw, err := control.SyscallConn()
	if err != nil {
		return files, ErrInvalidFrame
	}
	var body [1]byte
	oob := make([]byte, unix.CmsgSpace(capabilityCount*4))
	var n, oobn, flags int
	var recvErr error
	if err := raw.Read(func(fd uintptr) bool {
		n, oobn, flags, _, recvErr = unix.Recvmsg(int(fd), body[:], oob, unix.MSG_CMSG_CLOEXEC)
		return !errors.Is(recvErr, unix.EAGAIN) && !errors.Is(recvErr, unix.EWOULDBLOCK) && !errors.Is(recvErr, unix.EINTR)
	}); err != nil || recvErr != nil {
		return files, ErrInvalidFrame
	}
	messages, parseErr := unix.ParseSocketControlMessage(oob[:oobn])
	var fds []int
	for _, message := range messages {
		rights, err := unix.ParseUnixRights(&message)
		if err != nil {
			parseErr = err
			continue
		}
		fds = append(fds, rights...)
	}
	if parseErr == nil && flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) == 0 &&
		n == 1 && body[0] == 1 && len(fds) == capabilityCount {
		for i, fd := range fds {
			if fd >= 3 {
				continue
			}
			dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
			if err != nil {
				parseErr = err
				break
			}
			_ = unix.Close(fd)
			fds[i] = dup
		}
	}
	if parseErr != nil || flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 || n != 1 || body[0] != 1 ||
		len(fds) != capabilityCount || validateCapabilityControl(control, fds) != nil || ctx.Err() != nil {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		return files, ErrInvalidFrame
	}
	for i, fd := range fds {
		files[i] = os.NewFile(uintptr(fd), "adapter-capability")
	}
	return files, nil
}

func validateCapabilities(fds []int) error {
	var seen []unix.Stat_t
	for _, fd := range fds {
		var info unix.Stat_t
		if fd < 3 || unix.Fstat(fd, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFSOCK {
			return ErrInvalidFrame
		}
		for _, prior := range seen {
			if prior.Dev == info.Dev && prior.Ino == info.Ino {
				return ErrInvalidFrame
			}
		}
		seen = append(seen, info)
		kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
		peer, peerErr := unix.Getpeername(fd)
		if _, ok := peer.(*unix.SockaddrUnix); err != nil || kind != unix.SOCK_STREAM || peerErr != nil || !ok {
			return ErrInvalidFrame
		}
	}
	return nil
}

func validateCapabilityControl(control *net.UnixConn, fds []int) error {
	raw, err := control.SyscallConn()
	if err != nil {
		return ErrInvalidFrame
	}
	var validationErr error
	if err := raw.Control(func(fd uintptr) {
		all := make([]int, 0, len(fds)+1)
		all = append(all, fds...)
		all = append(all, int(fd))
		validationErr = validateCapabilities(all)
	}); err != nil || validationErr != nil {
		return ErrInvalidFrame
	}
	return nil
}

func setCapabilityDeadline(ctx context.Context, control *net.UnixConn) error {
	if deadline, ok := ctx.Deadline(); ok {
		if control.SetDeadline(deadline) != nil {
			return ErrInvalidFrame
		}
	}
	return nil
}
