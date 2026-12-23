//go:build linux

// provider-adapter is an unwired entrypoint for the isolated provider process.
// Its default mode denies egress. Managed mode requires a trusted launcher to
// establish confinement and supply a broker-owned egress capability first.
package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
	"github.com/ctrlaltdek/ctrlaltdek/research/copilot-adapter/adapter"
	copilot "github.com/microsoft/copilot-sdk/go/v2"
	"golang.org/x/sys/unix"
)

const (
	runtimePath   = "/opt/ctrlaltdek/exec-guard"
	stateDir      = "/run/ctrlaltdek"
	inProcessPath = "/opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/index.js"
)

var (
	errManagedChannels = errors.New("managed capability setup failed")
	errManagedProxy    = errors.New("managed proxy setup failed")
	errManagedExchange = errors.New("managed exchange failed")
	errManagedRuntime  = errors.New("managed runtime startup failed")
	errManagedSession  = errors.New("managed session startup failed")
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
	conns, err := takeCapabilities(requestFD, credentialFD)
	if err != nil {
		return nil, nil, err
	}
	return conns[0], conns[1], nil
}

func takeCapabilities(fds ...int) ([]net.Conn, error) {
	for i, fd := range fds {
		if fd < 3 || slices.Contains(fds[:i], fd) {
			return nil, errors.New("distinct provider capabilities required")
		}
	}
	closeOriginals := func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}
	var seen []unix.Stat_t
	for _, fd := range fds {
		var info unix.Stat_t
		if unix.Fstat(fd, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFSOCK {
			closeOriginals()
			return nil, errors.New("distinct provider capabilities required")
		}
		for _, prior := range seen {
			if prior.Dev == info.Dev && prior.Ino == info.Ino {
				closeOriginals()
				return nil, errors.New("distinct provider capabilities required")
			}
		}
		seen = append(seen, info)
		kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
		peer, peerErr := unix.Getpeername(fd)
		if _, ok := peer.(*unix.SockaddrUnix); err != nil || kind != unix.SOCK_STREAM || peerErr != nil || !ok {
			closeOriginals()
			return nil, errors.New("connected Unix stream capabilities required")
		}
	}
	var conns []net.Conn
	for i, fd := range fds {
		conn, err := takeUnixFD(uintptr(fd))
		if err != nil {
			for _, c := range conns {
				_ = c.Close()
			}
			for _, remaining := range fds[i+1:] {
				_ = unix.Close(remaining)
			}
			return nil, err
		}
		conns = append(conns, conn)
	}
	return conns, nil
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
		if err := configureRuntime(options); err != nil {
			return nil, err
		}
		return copilot.NewClient(options), nil
	}, nil, nil)
}

func configureRuntime(options *copilot.ClientOptions) error {
	runtime, ok := options.Runtime.(copilot.SpawnedStdioConnection)
	if !ok {
		return errors.New("provider runtime configuration unavailable")
	}
	runtime.Env = []string{
		"HOME=" + stateDir, "TMPDIR=" + stateDir, "XDG_CONFIG_HOME=" + stateDir + "/config",
		"XDG_DATA_HOME=" + stateDir + "/data", "XDG_CACHE_HOME=" + stateDir + "/cache",
		"COPILOT_PKG_CACHE_HOME=/opt/ctrlaltdek/cache",
	}
	options.Runtime = runtime
	return nil
}

// runManaged is deliberately not selected by the production application.
// A trusted launcher must prove private-network and process confinement first.
func runManaged(ctx context.Context) (resultErr error) {
	conns, err := takeCapabilities(3, 4, 5)
	if err != nil {
		return errManagedChannels
	}
	return serveManaged(ctx, conns, false)
}

func serveManaged(ctx context.Context, conns []net.Conn, inProcess bool) (resultErr error) {
	request, credential := conns[0], conns[1]
	control, err := providerproxy.NewControlClient(conns[2].(*net.UnixConn))
	if err != nil {
		for _, conn := range conns {
			_ = conn.Close()
		}
		return errManagedChannels
	}
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	relayErrors := make(chan struct{}, 1)
	proxy, err := adapter.StartLoopbackProxy(sessionCtx, control, func(error) {
		select {
		case relayErrors <- struct{}{}:
		default:
		}
		cancel()
	})
	if err != nil {
		_ = request.Close()
		_ = credential.Close()
		_ = control.Close()
		return errManagedProxy
	}
	defer func() {
		resultErr = errors.Join(resultErr, proxy.Close())
		select {
		case <-relayErrors:
			resultErr = errors.Join(resultErr, errors.New("managed provider relay failed"))
		default:
		}
	}()
	var failureStage string
	err = adapter.ServeBoundOne(sessionCtx, request, credential, func() (*copilot.Client, error) {
		var options *copilot.ClientOptions
		var err error
		if inProcess {
			options, err = adapter.ManagedInProcessClientOptions(inProcessPath, stateDir, proxy)
		} else {
			options, err = adapter.ManagedClientOptions(runtimePath, stateDir, proxy)
			if err == nil {
				err = configureRuntime(options)
			}
		}
		if err != nil {
			return nil, err
		}
		return copilot.NewClient(options), nil
	}, func(stage string) { failureStage = stage }, proxy.NetworkFailureClass)
	if err != nil {
		return errManagedExchange
	}
	if err := control.WaitForPeerClose(sessionCtx); err != nil {
		return errManagedExchange
	}
	switch failureStage {
	case "runtime":
		return errManagedRuntime
	case "session":
		return errManagedSession
	case "guard-open", "guard-close", "guard-limit", "guard-filter", "guard-exec",
		"runtime-path", "runtime-permission", "runtime-cancelled", "runtime-protocol", "runtime-option", "runtime-process":
		return managedRuntimeStage(failureStage)
	}
	return nil
}

// runManagedInProcess receives capabilities only after the launcher has
// verified the guarded adapter. It does not itself establish that boundary.
func runManagedInProcess(ctx context.Context, control *net.UnixConn) (result error) {
	if ctx == nil || control == nil {
		return errManagedChannels
	}
	defer control.Close()
	status := adapterprotocol.SupervisorStatusHandshake
	defer func() {
		_ = control.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		_, _ = control.Write([]byte{status})
	}()
	handshake, cancel := context.WithTimeout(ctx, time.Minute)
	files, err := adapterprotocol.ReceiveCapabilities(handshake, control)
	cancel()
	if err != nil {
		return errManagedChannels
	}
	defer func() {
		for _, file := range files {
			_ = file.Close()
		}
	}()
	conns := make([]net.Conn, 0, len(files))
	for _, file := range files {
		conn, err := net.FileConn(file)
		if err != nil {
			for _, opened := range conns {
				_ = opened.Close()
			}
			return errManagedChannels
		}
		conns = append(conns, conn)
		_ = file.Close()
	}
	status = adapterprotocol.SupervisorStatusExchange
	err = serveManaged(ctx, conns, true)
	switch {
	case err == nil:
		status = adapterprotocol.SupervisorStatusExited
	case errors.Is(err, errManagedChannels):
		status = adapterprotocol.SupervisorStatusChannels
	case errors.Is(err, errManagedProxy):
		status = adapterprotocol.SupervisorStatusProxy
	case errors.Is(err, errManagedRuntime):
		status = adapterprotocol.SupervisorStatusRuntime
	case errors.Is(err, errManagedSession):
		status = adapterprotocol.SupervisorStatusSession
	default:
		var stage managedRuntimeStage
		if errors.As(err, &stage) {
			status = byte(managedRuntimeExit(string(stage)))
		}
	}
	return err
}

func configureInProcessEnvironment() error {
	for key, value := range map[string]string{
		"HOME": stateDir, "TMPDIR": stateDir, "XDG_CONFIG_HOME": stateDir + "/config",
		"XDG_DATA_HOME": stateDir + "/data", "XDG_CACHE_HOME": stateDir + "/cache",
		"COPILOT_CLI_PATH": inProcessPath,
	} {
		if err := os.Setenv(key, value); err != nil {
			return errManagedRuntime
		}
	}
	return nil
}

type managedRuntimeStage string

func (s managedRuntimeStage) Error() string { return "managed runtime startup failed" }

func managedRuntimeExit(stage string) int {
	switch stage {
	case "guard-open":
		return adapterprotocol.AdapterExitGuardOpen
	case "guard-close":
		return adapterprotocol.AdapterExitGuardClose
	case "guard-limit":
		return adapterprotocol.AdapterExitGuardLimit
	case "guard-filter":
		return adapterprotocol.AdapterExitGuardFilter
	case "guard-exec":
		return adapterprotocol.AdapterExitGuardExec
	case "runtime-path":
		return adapterprotocol.AdapterExitRuntimePath
	case "runtime-permission":
		return adapterprotocol.AdapterExitRuntimePermission
	case "runtime-cancelled":
		return adapterprotocol.AdapterExitRuntimeCancelled
	case "runtime-protocol":
		return adapterprotocol.AdapterExitRuntimeProtocol
	case "runtime-option":
		return adapterprotocol.AdapterExitRuntimeOption
	case "runtime-process":
		return adapterprotocol.AdapterExitRuntimeProcess
	default:
		return adapterprotocol.AdapterExitRuntime
	}
}

func main() {
	os.Clearenv()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	var err error
	switch {
	case len(os.Args) == 1:
		err = run(ctx)
	case len(os.Args) == 2 && os.Args[1] == "--managed-egress":
		err = runManaged(ctx)
	case len(os.Args) == 2 && os.Args[1] == "--managed-inprocess":
		err = configureInProcessEnvironment()
		if err == nil {
			var conn net.Conn
			conn, err = takeUnixFD(0)
			if err == nil {
				err = runManagedInProcess(ctx, conn.(*net.UnixConn))
				<-ctx.Done()
			}
		}
	default:
		err = errors.New("unsupported provider startup mode")
	}
	if err != nil {
		var stage managedRuntimeStage
		if errors.As(err, &stage) {
			os.Exit(managedRuntimeExit(string(stage)))
		}
		switch {
		case errors.Is(err, errManagedChannels):
			os.Exit(adapterprotocol.AdapterExitChannels)
		case errors.Is(err, errManagedProxy):
			os.Exit(adapterprotocol.AdapterExitProxy)
		case errors.Is(err, errManagedExchange):
			os.Exit(adapterprotocol.AdapterExitExchange)
		case errors.Is(err, errManagedRuntime):
			os.Exit(adapterprotocol.AdapterExitRuntime)
		case errors.Is(err, errManagedSession):
			os.Exit(adapterprotocol.AdapterExitSession)
		default:
			os.Exit(1)
		}
	}
}
