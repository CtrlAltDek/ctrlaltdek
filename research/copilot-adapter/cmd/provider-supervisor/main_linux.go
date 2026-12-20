//go:build linux

// provider-supervisor is an unwired systemd-service bootstrap. A trusted
// launcher must verify isolation before sending it any capabilities.
package main

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
)

const adapterPath = "/opt/ctrlaltdek/provider-adapter"

func supervise(ctx context.Context, control *net.UnixConn, path string, args ...string) error {
	if ctx == nil || control == nil {
		return errors.New("supervisor control unavailable")
	}
	defer control.Close()
	handshakeCtx, cancel := context.WithTimeout(ctx, time.Minute)
	files, err := adapterprotocol.ReceiveCapabilities(handshakeCtx, control)
	cancel()
	if err != nil {
		return err
	}
	defer func() {
		for _, file := range files {
			_ = file.Close()
		}
	}()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{}
	cmd.ExtraFiles = files[:]
	if err := cmd.Start(); err != nil {
		return errors.New("provider adapter failed to start")
	}
	for _, file := range files {
		_ = file.Close()
	}
	if err := cmd.Wait(); err != nil {
		return errors.New("provider adapter failed")
	}
	return nil
}

func waitForCleanup(ctx context.Context, err error) error {
	// Keep the verified cgroup present until its manager terminates the unit.
	if ctx != nil {
		<-ctx.Done()
	}
	return err
}

func main() {
	os.Clearenv()
	if len(os.Args) != 1 {
		os.Exit(1)
	}
	file := os.NewFile(0, "supervisor-control")
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		os.Exit(1)
	}
	control, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if waitForCleanup(ctx, supervise(ctx, control, adapterPath, "--managed-egress")) != nil {
		os.Exit(1)
	}
}
