//go:build linux

package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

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
