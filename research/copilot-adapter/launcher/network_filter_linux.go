//go:build linux

package launcher

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// networkFilter denies creation of non-Unix sockets and io_uring, including
// alternate ABI syscalls. It supplements, but does not replace, namespaces.
func networkFilter() ([]unix.SockFilter, error) {
	var arch uint32
	switch runtime.GOARCH {
	case "amd64":
		arch = unix.AUDIT_ARCH_X86_64
	case "arm64":
		arch = unix.AUDIT_ARCH_AARCH64
	default:
		return nil, errors.New("network filter supports only linux amd64 and arm64")
	}
	load := func(offset uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: offset}
	}
	eq := func(value uint32, yes, no uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: yes, Jf: no, K: value}
	}
	ret := func(value uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: value}
	}
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	filters := []unix.SockFilter{
		load(4), // struct seccomp_data.arch
		eq(arch, 1, 0),
		ret(unix.SECCOMP_RET_KILL_PROCESS),
		load(0), // struct seccomp_data.nr
	}
	if runtime.GOARCH == "amd64" {
		filters = append(filters,
			unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jf: 1, K: 0x40000000},
			ret(unix.SECCOMP_RET_KILL_PROCESS),
		)
	}
	for _, nr := range []uint32{unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER, unix.SYS_PIDFD_GETFD} {
		filters = append(filters, eq(nr, 0, 1), ret(deny))
	}
	// Both calls put the socket domain in argument zero.
	filters = append(filters,
		eq(unix.SYS_SOCKET, 1, 0),
		eq(unix.SYS_SOCKETPAIR, 0, 3),
		load(16), // low word of struct seccomp_data.args[0]
		eq(unix.AF_UNIX, 1, 0),
		ret(deny),
		ret(unix.SECCOMP_RET_ALLOW),
	)
	return filters, nil
}

// filterFile supplies bubblewrap's --seccomp option with raw sock_filter
// records. No host files are created; the descriptor is consumed before exec.
func filterFile() (*os.File, error) {
	filters, err := networkFilter()
	if err != nil {
		return nil, err
	}
	fd, err := unix.MemfdCreate("ctrlaltdek-network-filter", unix.MFD_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("create network filter: %w", err)
	}
	file := os.NewFile(uintptr(fd), "network-filter")
	raw := make([]byte, len(filters)*8)
	for i, filter := range filters {
		offset := i * 8
		binary.NativeEndian.PutUint16(raw[offset:], filter.Code)
		raw[offset+2], raw[offset+3] = filter.Jt, filter.Jf
		binary.NativeEndian.PutUint32(raw[offset+4:], filter.K)
	}
	n, err := file.Write(raw)
	if err == nil && n != len(raw) {
		err = errors.New("short network filter write")
	}
	if err == nil {
		_, err = file.Seek(0, 0)
	}
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("prepare network filter: %w", err)
	}
	return file, nil
}
