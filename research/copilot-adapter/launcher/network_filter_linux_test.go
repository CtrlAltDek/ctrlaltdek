//go:build linux

package launcher

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"golang.org/x/sys/unix"
)

func TestNetworkFilterKernel(t *testing.T) {
	if os.Getenv("CAD_TEST_FILTER_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestNetworkFilterKernel$")
		cmd.Env = append(os.Environ(), "CAD_TEST_FILTER_CHILD=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated filter test failed: %v: %s", err, output)
		}
		return
	}

	filters, err := networkFilter()
	if err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatalf("set no-new-privileges: %v", err)
	}
	program := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
	_, _, errno := unix.Syscall(unix.SYS_PRCTL, unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)))
	runtime.KeepAlive(filters)
	if errno != 0 {
		t.Fatalf("install filter: %v", errno)
	}
	assertSocketFilter(t)
}

func assertSocketFilter(t *testing.T) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Unix-domain IPC denied: %v", err)
	}
	_ = unix.Close(fd)
	for _, family := range []int{unix.AF_INET, unix.AF_INET6, unix.AF_NETLINK, unix.AF_PACKET, unix.AF_VSOCK} {
		fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err == nil {
			_ = unix.Close(fd)
			t.Fatalf("socket family %d was allowed", family)
		}
		if !errors.Is(err, unix.EPERM) {
			t.Fatalf("socket family %d: got %v, want EPERM", family, err)
		}
	}

	if _, err := unix.Socketpair(unix.AF_INET, unix.SOCK_STREAM, 0); !errors.Is(err, unix.EPERM) {
		t.Fatalf("non-Unix socketpair: got %v, want EPERM", err)
	}
	for _, nr := range []uintptr{unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER, unix.SYS_PIDFD_GETFD} {
		_, _, errno := unix.Syscall(nr, 0, 0, 0)
		if errno != unix.EPERM {
			t.Fatalf("syscall %d: got %v, want EPERM", nr, errno)
		}
	}

}

func TestLauncherFilterChild(t *testing.T) {
	if os.Getenv("HOME") != stateMount {
		t.Skip("only run inside the synthetic launcher probe")
	}
	if os.Getenv("CTRLALTDEK_IPC_FD") != "3" {
		t.Fatal("broker IPC descriptor is missing")
	}
	if kind, err := unix.GetsockoptInt(3, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || kind != unix.SOCK_STREAM {
		t.Fatalf("broker IPC descriptor is not a stream socket: %v", err)
	}
	if kind, err := unix.GetsockoptInt(4, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || kind != unix.SOCK_STREAM {
		t.Fatalf("credential descriptor is not a stream socket: %v", err)
	}
	var control, credential unix.Stat_t
	if unix.Fstat(3, &control) != nil || unix.Fstat(4, &credential) != nil || control.Ino == credential.Ino {
		t.Fatal("control and credential descriptors are not distinct")
	}
	for fd := 5; fd < 128; fd++ {
		target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
		if err == nil && (strings.Contains(target, "TestLauncherCommandFilter") ||
			strings.Contains(target, "ctrlaltdek-network-filter") || strings.HasSuffix(target, "/bwrap")) {
			t.Fatalf("launcher setup descriptor leaked into child: fd %d", fd)
		}
	}
	assertSocketFilter(t)
	if n, err := unix.Write(3, []byte("probe")); err != nil || n != len("probe") {
		t.Fatalf("private IPC write failed: %v", err)
	}
	if n, err := unix.Write(4, []byte("credential")); err != nil || n != len("credential") {
		t.Fatalf("credential IPC write failed: %v", err)
	}
}

func TestLauncherCommandFilter(t *testing.T) {
	if os.Getenv("CAD_TEST_BWRAP") != "1" {
		t.Skip("set CAD_TEST_BWRAP=1 to run the synthetic launcher probe")
	}
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for _, path := range []string{"bin", "run", "tmp", "sys", "dev", "proc"} {
		if err := os.Mkdir(filepath.Join(root, path), 0755); err != nil {
			t.Fatal(err)
		}
	}
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	dst, err := os.OpenFile(filepath.Join(root, "bin", "probe"), os.O_CREATE|os.O_WRONLY, 0755)
	if err != nil {
		_ = src.Close()
		t.Fatal(err)
	}
	_, copyErr := io.Copy(dst, src)
	if err := errors.Join(copyErr, src.Close(), dst.Close()); err != nil {
		t.Fatal(err)
	}
	bwrapFile, err := os.Open(bwrap)
	if err != nil {
		t.Fatal(err)
	}
	defer bwrapFile.Close()
	rootFD, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	rootFile := os.NewFile(uintptr(rootFD), root)
	defer rootFile.Close()
	filter, err := filterFile()
	if err != nil {
		t.Fatal(err)
	}
	defer filter.Close()
	parent, child, err := adapterprotocol.NewPrivateSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	defer child.Close()
	credentialParent, credentialChild, err := adapterprotocol.NewPrivateSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer credentialParent.Close()
	defer credentialChild.Close()
	cfg := Config{BubblewrapPath: bwrap, RuntimeBinary: "bin/probe", ControlSocket: child, CredentialSocket: credentialChild}
	cmd := newCommand(cfg, -1, bwrapFile, rootFile, filter, "-test.run=^TestLauncherFilterChild$")
	// Gaia has no memory controller. Test only the exact bubblewrap command,
	// not cgroup placement or Start's rootfs validation.
	cmd.SysProcAttr = nil
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Run(); err != nil {
		t.Fatalf("launcher command probe failed: %v: %s", err, output.String())
	}
	if err := errors.Join(child.Close(), credentialChild.Close()); err != nil {
		t.Fatal(err)
	}
	if err := parent.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var response [5]byte
	if _, err := io.ReadFull(parent, response[:]); err != nil || string(response[:]) != "probe" {
		t.Fatalf("private IPC did not survive launcher: %q, %v", response, err)
	}
	if err := credentialParent.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var tokenResponse [10]byte
	if _, err := io.ReadFull(credentialParent, tokenResponse[:]); err != nil || string(tokenResponse[:]) != "credential" {
		t.Fatalf("credential IPC did not survive launcher: %q, %v", tokenResponse, err)
	}
	var extra [1]byte
	if _, err := credentialParent.Read(extra[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("credential socket did not close on exit: %v", err)
	}
	if _, err := parent.Read(extra[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("control socket did not close on exit: %v", err)
	}
}
