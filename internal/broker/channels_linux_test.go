//go:build linux

package broker_test

import (
	"errors"
	"net"
	"os"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"golang.org/x/sys/unix"
)

func credentialSocketPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	connections := make([]net.Conn, 0, 2)
	for _, fd := range fds {
		file := os.NewFile(uintptr(fd), "synthetic-broker-channel")
		conn, err := net.FileConn(file)
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		connections = append(connections, conn)
	}
	return connections[0], connections[1]
}

func TestCredentialChannelsRejectAliasedUnixSocketsAndUnverifiableIdentity(t *testing.T) {
	cfg := adapterConfig()
	manager := credentialManager(t, &cfg)
	b := newLiveBroker(t, cfg)
	a, _ := b.CopilotAutoTransfer()
	for _, alias := range []bool{true, false} {
		var request, credentials net.Conn
		if alias {
			request, _ = credentialSocketPair(t)
			file, err := request.(*net.UnixConn).File()
			if err != nil {
				t.Fatal(err)
			}
			credentials, err = net.FileConn(file)
			_ = file.Close()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = credentials.Close() })
			if request == credentials {
				t.Fatal("test did not create distinct wrappers of one socket")
			}
		} else {
			request, _ = credentialSocketPair(t)
			credentials, peer := net.Pipe()
			t.Cleanup(func() { _ = peer.Close() })
			if _, err := a.ExchangeWithCredentials(t.Context(), "Synthetic.", request, credentials, manager); !errors.Is(err, broker.ErrTransferDenied) {
				t.Fatalf("unverifiable credential channel accepted: %v", err)
			}
			continue
		}
		if _, err := a.ExchangeWithCredentials(t.Context(), "Synthetic.", request, credentials, manager); !errors.Is(err, broker.ErrTransferDenied) {
			t.Fatalf("aliased credential channel accepted: %v", err)
		}
	}
	if _, ok := b.CopilotAutoTransfer(); !ok {
		t.Fatal("channel identity rejection consumed transfer consent")
	}
	for _, record := range liveAudit(t, cfg).List(100) {
		if record.Kind == "model.transfer" || record.Kind == "model.credential.handoff" {
			t.Fatal("unverified channel identity released or committed a payload")
		}
	}
}
