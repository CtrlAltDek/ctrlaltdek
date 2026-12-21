//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"golang.org/x/sys/unix"
)

func TestManagedRuntimeStagePreservesOnlyFixedCategory(t *testing.T) {
	err := errors.Join(managedRuntimeStage("guard-open"), errors.New("synthetic-private-value"))
	var stage managedRuntimeStage
	if !errors.As(err, &stage) || stage.Error() != "managed runtime startup failed" ||
		managedRuntimeExit(string(stage)) != adapterprotocol.AdapterExitGuardOpen {
		t.Fatal("runtime failure category unavailable")
	}
}

func TestTakeChannelsPreservesSeparateCloseOnExecSockets(t *testing.T) {
	first, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(first[1])
	second, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(second[1])
	request, credential, err := takeChannels(first[0], second[0])
	if err != nil {
		t.Fatal(err)
	}
	defer request.Close()
	defer credential.Close()
	for _, conn := range []net.Conn{request, credential} {
		raw, err := conn.(*net.UnixConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var flags int
		var flagErr error
		if err := raw.Control(func(fd uintptr) {
			flags, flagErr = unix.FcntlInt(fd, unix.F_GETFD, 0)
		}); err != nil || flagErr != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("capability is not close-on-exec")
		}
	}
	for _, tc := range []struct {
		peer int
		conn net.Conn
		text string
	}{{first[1], request, "request"}, {second[1], credential, "credential"}} {
		if _, err := unix.Write(tc.peer, []byte(tc.text)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(tc.text))
		if _, err := io.ReadFull(tc.conn, buf); err != nil || string(buf) != tc.text {
			t.Fatalf("separate capability failed: %v", err)
		}
	}
}

func TestCapabilitiesNotInheritedByChild(t *testing.T) {
	if os.Getenv("CAD_CAPABILITY_CHILD") == "1" {
		wantDev, err1 := strconv.ParseUint(os.Getenv("CAD_CAPABILITY_DEV"), 10, 64)
		wantIno, err2 := strconv.ParseUint(os.Getenv("CAD_CAPABILITY_INO"), 10, 64)
		secondDev, err3 := strconv.ParseUint(os.Getenv("CAD_SECOND_CAPABILITY_DEV"), 10, 64)
		secondIno, err4 := strconv.ParseUint(os.Getenv("CAD_SECOND_CAPABILITY_INO"), 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			t.Fatal("invalid capability identity")
		}
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			fd, err := strconv.Atoi(entry.Name())
			if err != nil || fd < 3 {
				continue
			}
			var info unix.Stat_t
			if unix.Fstat(fd, &info) == nil && ((info.Dev == wantDev && info.Ino == wantIno) ||
				(info.Dev == secondDev && info.Ino == secondIno)) {
				t.Fatal("capability inherited by child")
			}
		}
		return
	}
	first, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(first[1])
	second, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(first[0])
		t.Fatal(err)
	}
	defer unix.Close(second[1])
	var info, secondInfo unix.Stat_t
	if err := unix.Fstat(first[0], &info); err != nil {
		_ = unix.Close(first[0])
		_ = unix.Close(second[0])
		t.Fatal(err)
	}
	if err := unix.Fstat(second[0], &secondInfo); err != nil {
		_ = unix.Close(first[0])
		_ = unix.Close(second[0])
		t.Fatal(err)
	}
	request, credential, err := takeChannels(first[0], second[0])
	if err != nil {
		t.Fatal(err)
	}
	defer request.Close()
	defer credential.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCapabilitiesNotInheritedByChild$")
	cmd.Env = []string{"CAD_CAPABILITY_CHILD=1", fmt.Sprintf("CAD_CAPABILITY_DEV=%d", info.Dev),
		fmt.Sprintf("CAD_CAPABILITY_INO=%d", info.Ino), fmt.Sprintf("CAD_SECOND_CAPABILITY_DEV=%d", secondInfo.Dev),
		fmt.Sprintf("CAD_SECOND_CAPABILITY_INO=%d", secondInfo.Ino)}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child inherited capability: %v: %s", err, output)
	}
}

func TestTakeChannelsRejectsMissingAndAliasedCapabilities(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	if request, credential, err := takeChannels(pair[0], 1<<30); err == nil || request != nil || credential != nil {
		t.Fatal("missing credential capability accepted")
	}
	pair, err = unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	alias, err := unix.FcntlInt(uintptr(pair[0]), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		t.Fatal(err)
	}
	if request, credential, err := takeChannels(pair[0], alias); err == nil || request != nil || credential != nil {
		t.Fatal("aliased capabilities accepted")
	}
}

func TestTakeChannelsRejectsNonStreamSockets(t *testing.T) {
	first, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(first[1])
	second, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(first[0])
		t.Fatal(err)
	}
	defer unix.Close(second[1])
	if request, credential, err := takeChannels(first[0], second[0]); err == nil || request != nil || credential != nil {
		t.Fatal("datagram capability accepted")
	}
}

func TestTakeCapabilitiesRequiresSeparateManagedEgressChannel(t *testing.T) {
	var fds []int
	for range 3 {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}

		fds = append(fds, pair[0])
		defer unix.Close(pair[1])
	}
	conns, err := takeCapabilities(fds...)
	if err != nil {
		t.Fatal(err)
	}
	for _, conn := range conns {
		defer conn.Close()
		raw, err := conn.(*net.UnixConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var flags int
		var flagErr error
		if err := raw.Control(func(fd uintptr) { flags, flagErr = unix.FcntlInt(fd, unix.F_GETFD, 0) }); err != nil ||
			flagErr != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("managed capability is not close-on-exec")
		}
	}

	first, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(first[1])
	second, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(first[0])
		t.Fatal(err)
	}
	defer unix.Close(second[1])
	alias, err := unix.FcntlInt(uintptr(first[0]), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		t.Fatal(err)
	}
	if conns, err := takeCapabilities(first[0], second[0], alias); err == nil || conns != nil {
		t.Fatal("managed egress capability aliases another channel")
	}
}

func TestManagedEntrypointRejectsInvalidRequest(t *testing.T) {
	if os.Getenv("CAD_MANAGED_CHILD") == "1" {
		if err := runManaged(context.Background()); err == nil {
			t.Fatal("invalid request accepted")
		}

		return
	}
	var children []*os.File
	var peers []net.Conn
	for range 3 {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		children = append(children, os.NewFile(uintptr(pair[0]), "adapter-capability"))
		file := os.NewFile(uintptr(pair[1]), "broker-capability")
		conn, err := net.FileConn(file)
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		peers = append(peers, conn)
		defer conn.Close()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestManagedEntrypointRejectsInvalidRequest$")
	cmd.Env = []string{"CAD_MANAGED_CHILD=1"}
	cmd.ExtraFiles = children
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for _, file := range children {
		_ = file.Close()
	}
	if _, err := peers[0].Write([]byte{0, 0, 0, 2, '{', '}'}); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("managed child failed: %v", err)
	}
	for _, peer := range peers {
		if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("capability remained open after invalid request: %v", err)
		}
	}
}

func TestInProcessEntrypointRejectsInvalidRequest(t *testing.T) {
	if os.Getenv("CAD_APEX_GUARDED_ADAPTER_TEST") == "1" {
		if os.Geteuid() == 0 {
			t.Fatal("guarded adapter test requires an unprivileged user")
		}
		_, _, errno := unix.Syscall6(unix.SYS_EXECVE, 0, 0, 0, 0, 0, 0)
		if errno != unix.EPERM {
			t.Fatalf("execution guard is not active: %v", errno)
		}
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err == nil {
			_ = unix.Close(fd)
			t.Fatal("IPv6 unexpectedly allowed")
		}
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	toUnixConn := func(fd int) *net.UnixConn {
		t.Helper()
		file := os.NewFile(uintptr(fd), "control")
		conn, err := net.FileConn(file)
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		return conn.(*net.UnixConn)
	}
	broker, worker := toUnixConn(pair[0]), toUnixConn(pair[1])
	defer broker.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- runManagedInProcess(ctx, worker) }()

	var files [3]*os.File
	var peers [3]net.Conn
	for i := range files {
		peers[i], files[i], err = adapterprotocol.NewPrivateSocketPair()
		if err != nil {
			t.Fatal(err)
		}
		defer peers[i].Close()
		defer files[i].Close()
	}
	if err := adapterprotocol.SendCapabilities(ctx, broker, files); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		_ = file.Close()
	}
	if _, err := peers[0].Write([]byte{0, 0, 0, 2, '{', '}'}); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, errManagedExchange) {
		t.Fatalf("invalid request was not rejected: %v", err)
	}
	var status [1]byte
	if _, err := io.ReadFull(broker, status[:]); err != nil || status[0] != adapterprotocol.SupervisorStatusExchange {
		t.Fatalf("invalid request status: %q, %v", status, err)
	}
	for _, peer := range peers {
		if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("capability remained open after invalid request: %v", err)
		}
	}
}
