//go:build linux

package providerproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const maxDestinationBytes = 260

// ServeControl services an isolated adapter's requests for individually
// bounded tunnels. The connected Unix socket is a capability: only a broker
// may provide it to an already-confined adapter. Destinations supplied on it
// remain untrusted and are checked against the broker's exact allowlist.
// Tunnel results are reported without provider data to report, which must be
// concurrency-safe and return promptly. Closing control cancels all tunnels.
func (b *Broker) ServeControl(ctx context.Context, control *net.UnixConn, report func(error)) error {
	if b == nil || ctx == nil || control == nil || report == nil {
		if control != nil {
			_ = control.Close()
		}
		return ErrInvalidConfig
	}
	ctx, cancel := context.WithCancel(ctx)
	var tunnels sync.WaitGroup
	pending := make(chan struct{}, cap(b.active))
	defer func() {
		cancel()
		_ = control.Close()
		tunnels.Wait()
	}()
	stop := context.AfterFunc(ctx, func() { _ = control.Close() })
	defer stop()
	for {
		var header [2]byte
		if n, err := io.ReadFull(control, header[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			if n != 0 || errors.Is(err, io.ErrUnexpectedEOF) {
				return ErrTunnelFailed
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return ErrTunnelFailed
		}
		size := int(binary.BigEndian.Uint16(header[:]))
		if size == 0 || size > maxDestinationBytes {
			return ErrDestinationDenied
		}
		raw := make([]byte, size)
		if _, err := io.ReadFull(control, raw); err != nil {
			return ErrTunnelFailed
		}
		select {
		case pending <- struct{}{}:
		default:
			if err := sendDenial(control); err != nil {
				return ErrTunnelFailed
			}
			report(ErrCapacity)
			continue
		}
		brokerSide, adapterSide, err := unixStreamPair()
		if err != nil {
			<-pending
			return ErrTunnelFailed
		}
		tunnels.Add(1)
		go func(destination string) {
			defer tunnels.Done()
			defer adapterSide.Close()
			acknowledged := false
			err := b.ServeWithReady(ctx, brokerSide, destination, func(readyCtx context.Context) error {
				if readyCtx.Err() != nil {
					return readyCtx.Err()
				}
				acknowledged = true
				err := sendTunnel(control, adapterSide)
				_ = adapterSide.Close()
				if err != nil {
					_ = control.Close()
				}
				return err
			})
			if !acknowledged && ctx.Err() == nil {
				if sendDenial(control) != nil {
					_ = control.Close()
				}
			}
			<-pending
			if errors.Is(err, ErrDestinationDenied) {
				err = classifyDeniedDestination(destination)
			}
			report(err)
		}(string(raw))
	}
}

func unixStreamPair() (net.Conn, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	brokerFile := os.NewFile(uintptr(fds[0]), "broker-tunnel")
	adapterFile := os.NewFile(uintptr(fds[1]), "adapter-tunnel")
	conn, err := net.FileConn(brokerFile)
	_ = brokerFile.Close()
	if err != nil {
		_ = adapterFile.Close()
		return nil, nil, err
	}
	return conn, adapterFile, nil
}

func sendTunnel(control *net.UnixConn, file *os.File) error {
	n, oobn, err := control.WriteMsgUnix([]byte{1}, unix.UnixRights(int(file.Fd())), nil)
	if err != nil || n != 1 || oobn != len(unix.UnixRights(int(file.Fd()))) {
		return ErrTunnelFailed
	}
	return nil
}

func sendDenial(control *net.UnixConn) error {
	_, err := writeAll(control, []byte{0})
	return err
}

// ControlClient owns a connected private control capability. Calls are
// serialized; cancellation invalidates and closes the capability. Returned
// streams are independently close-on-exec and must be closed by the caller.
type ControlClient struct {
	control *net.UnixConn
	turn    chan struct{}
}

func NewControlClient(control *net.UnixConn) (*ControlClient, error) {
	if control == nil {
		return nil, ErrInvalidConfig
	}
	return &ControlClient{control: control, turn: make(chan struct{}, 1)}, nil
}

func (c *ControlClient) Close() error {
	return c.control.Close()
}

// WaitForPeerClose keeps the control capability alive until the broker has
// observed the adapter response and finished its egress checks.
func (c *ControlClient) WaitForPeerClose(ctx context.Context) error {
	if c == nil || c.control == nil || ctx == nil {
		return ErrTunnelFailed
	}
	raw, err := c.control.SyscallConn()
	if err != nil {
		return ErrTunnelFailed
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var pollErr error
		var events int16
		err := raw.Control(func(fd uintptr) {
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
			_, pollErr = unix.Poll(fds, 100)
			events = fds[0].Revents
		})
		if err != nil || (pollErr != nil && !errors.Is(pollErr, unix.EINTR)) ||
			events&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return ErrTunnelFailed
		}
		if events&(unix.POLLHUP|unix.POLLRDHUP) != 0 {
			return nil
		}
	}
}

func (c *ControlClient) Dial(ctx context.Context, destination string) (net.Conn, error) {
	if c == nil || c.control == nil || ctx == nil || len(destination) == 0 || len(destination) > maxDestinationBytes {
		return nil, ErrDestinationDenied
	}
	select {
	case c.turn <- struct{}{}:
		defer func() { <-c.turn }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := c.control.SetDeadline(deadline); err != nil {
			return nil, ErrTunnelFailed
		}
		defer c.control.SetDeadline(time.Time{})
	}
	stop := context.AfterFunc(ctx, func() { _ = c.control.Close() })
	defer stop()
	request := make([]byte, 2+len(destination))
	binary.BigEndian.PutUint16(request[:2], uint16(len(destination)))
	copy(request[2:], destination)
	if _, err := writeAll(c.control, request); err != nil {
		_ = c.control.Close()
		return nil, ErrTunnelFailed
	}
	fd, err := receiveTunnel(c.control)
	if err != nil {
		if ctx.Err() != nil {
			_ = c.control.Close()
			return nil, ctx.Err()
		}
		if !errors.Is(err, ErrDestinationDenied) {
			_ = c.control.Close()
		}
		return nil, err
	}
	if ctx.Err() != nil {
		_ = unix.Close(fd)
		_ = c.control.Close()
		return nil, ctx.Err()
	}
	file := os.NewFile(uintptr(fd), "provider-tunnel")
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		return nil, ErrTunnelFailed
	}
	return conn, nil
}

func writeAll(w io.Writer, data []byte) (int, error) {
	total := 0
	for len(data) > 0 {
		n, err := w.Write(data)
		if n < 0 || n > len(data) {
			return total, io.ErrShortWrite
		}
		total += n
		data = data[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func receiveTunnel(control *net.UnixConn) (int, error) {
	raw, err := control.SyscallConn()
	if err != nil {
		return -1, ErrTunnelFailed
	}
	var data [1]byte
	oob := make([]byte, unix.CmsgSpace(4))
	var n, oobn, flags int
	var recvErr error
	if err := raw.Read(func(fd uintptr) bool {
		n, oobn, flags, _, recvErr = unix.Recvmsg(int(fd), data[:], oob, unix.MSG_CMSG_CLOEXEC)
		return recvErr != unix.EAGAIN && recvErr != unix.EWOULDBLOCK
	}); err != nil || recvErr != nil {
		return -1, ErrTunnelFailed
	}
	messages, parseErr := unix.ParseSocketControlMessage(oob[:oobn])
	var fds []int
	for _, msg := range messages {
		rights, err := unix.ParseUnixRights(&msg)
		if err != nil {
			parseErr = err
			continue
		}
		fds = append(fds, rights...)
	}
	if parseErr != nil || flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 ||
		n != 1 || data[0] != 1 || len(fds) != 1 {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		if n == 1 && data[0] == 0 && oobn == 0 && flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) == 0 {
			return -1, ErrDestinationDenied
		}
		return -1, ErrTunnelFailed
	}
	return fds[0], nil
}
