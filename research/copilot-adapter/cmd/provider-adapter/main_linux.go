//go:build linux

// provider-adapter is an unwired, network-denied entrypoint for the isolated
// provider process. The trusted launcher must establish confinement first.
package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/ctrlaltdek/ctrlaltdek/research/copilot-adapter/adapter"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
	"golang.org/x/sys/unix"
)

const (
	runtimePath = "/opt/ctrlaltdek/exec-guard"
	stateDir    = "/run/ctrlaltdek"
)

type denyTransport struct{}

func (denyTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("provider egress disabled")
}

func takeUnixFD(fd uintptr) (net.Conn, error) {
	file := os.NewFile(fd, "provider-capability")
	if file == nil {
		return nil, errors.New("provider capability unavailable")
	}
	conn, err := net.FileConn(file)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, errors.New("provider capability unavailable")
	}
	if _, ok := conn.(*net.UnixConn); !ok {
		_ = conn.Close()
		return nil, errors.New("provider capability is not a Unix socket")
	}
	return conn, nil
}

func takeChannels(requestFD, credentialFD int) (net.Conn, net.Conn, error) {
	if requestFD < 3 || credentialFD < 3 || requestFD == credentialFD {
		return nil, nil, errors.New("distinct provider capabilities required")
	}
	closeOriginals := func() {
		_ = unix.Close(requestFD)
		_ = unix.Close(credentialFD)
	}
	var requestInfo, credentialInfo unix.Stat_t
	if unix.Fstat(requestFD, &requestInfo) != nil || unix.Fstat(credentialFD, &credentialInfo) != nil ||
		requestInfo.Mode&unix.S_IFMT != unix.S_IFSOCK || credentialInfo.Mode&unix.S_IFMT != unix.S_IFSOCK ||
		(requestInfo.Dev == credentialInfo.Dev && requestInfo.Ino == credentialInfo.Ino) {
		closeOriginals()
		return nil, nil, errors.New("distinct provider capabilities required")
	}
	for _, fd := range []int{requestFD, credentialFD} {
		kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
		peer, peerErr := unix.Getpeername(fd)
		if _, ok := peer.(*unix.SockaddrUnix); err != nil || kind != unix.SOCK_STREAM || peerErr != nil || !ok {
			closeOriginals()
			return nil, nil, errors.New("connected Unix stream capabilities required")
		}
	}
	request, err := takeUnixFD(uintptr(requestFD))
	if err != nil {
		_ = unix.Close(credentialFD)
		return nil, nil, err
	}
	credential, err := takeUnixFD(uintptr(credentialFD))
	if err != nil {
		_ = request.Close()
		return nil, nil, err
	}
	return request, credential, nil
}

func run(ctx context.Context) error {
	request, credential, err := takeChannels(3, 4)
	if err != nil {
		return err
	}
	return adapter.ServeBoundOne(ctx, request, credential, func() (*copilot.Client, error) {
		options, err := adapter.IsolatedClientOptions(runtimePath, stateDir, denyTransport{})
		if err != nil {
			return nil, err
		}
		runtime, ok := options.Runtime.(copilot.SpawnedStdioConnection)
		if !ok {
			return nil, errors.New("provider runtime configuration unavailable")
		}
		runtime.Env = []string{
			"HOME=" + stateDir, "TMPDIR=" + stateDir, "XDG_CONFIG_HOME=" + stateDir + "/config",
			"XDG_DATA_HOME=" + stateDir + "/data", "XDG_CACHE_HOME=" + stateDir + "/cache",
			"COPILOT_PKG_CACHE_HOME=/opt/ctrlaltdek/cache",
		}
		options.Runtime = runtime
		return copilot.NewClient(options), nil
	})
}

func main() {
	os.Clearenv()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if run(ctx) != nil {
		os.Exit(1)
	}
}
