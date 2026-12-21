//go:build linux

package launcher

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

type apexDescriptor struct {
	number     int
	target     string
	mode       uint32
	access     int
	cpuMatches bool
	stream     bool
	peerPID    int
	peerUID    uint32
}

func validateApexDescriptors(entries []apexDescriptor, cpuPath string, managerPID int, managerUID uint32) error {
	if managerPID <= 1 || managerUID == 0 || cpuPath == "" {
		return errors.New("descriptor authority unavailable")
	}
	stdout, stderr, control, poll, event, cpu := false, false, false, false, false, false
	seen := make(map[int]bool)
	for _, entry := range entries {
		if entry.number < 0 || seen[entry.number] {
			return errors.New("invalid or duplicate descriptor")
		}
		seen[entry.number] = true
		switch {
		case entry.number == 1 || entry.number == 2:
			if entry.target != "/dev/null" || entry.mode&unix.S_IFMT != unix.S_IFCHR ||
				entry.access != unix.O_WRONLY {
				return errors.New("unsafe standard output descriptor")
			}
			if entry.number == 1 {
				stdout = true
			} else {
				stderr = true
			}
		case entry.number < 3:
			return errors.New("unexpected standard input descriptor")
		case entry.target == cpuPath:
			if cpu || !entry.cpuMatches || entry.mode&unix.S_IFMT != unix.S_IFREG || entry.access != unix.O_RDONLY {
				return errors.New("unsafe cgroup descriptor")
			}
			cpu = true
		case entry.target == "anon_inode:[eventpoll]":
			if poll {
				return errors.New("unexpected eventpoll descriptor")
			}
			poll = true
		case entry.target == "anon_inode:[eventfd]":
			if event {
				return errors.New("unexpected eventfd descriptor")
			}
			event = true
		case entry.stream:
			if control || entry.mode&unix.S_IFMT != unix.S_IFSOCK ||
				entry.peerPID != managerPID || entry.peerUID != managerUID {
				return errors.New("unexpected control socket descriptor")
			}
			control = true
		default:
			return errors.New("unexpected inherited or opened descriptor")
		}
	}
	if !stdout || !stderr || !control || !poll || !event {
		return errors.New("required process descriptors unavailable")
	}
	return nil
}

func readApexDescriptorTargets(proc string) (map[int]string, error) {
	dir := filepath.Join(proc, "fd")
	list, err := os.ReadDir(dir)
	if err != nil || len(list) > 16 {
		return nil, errors.New("process descriptor inventory unavailable")
	}
	targets := make(map[int]string, len(list))
	for _, entry := range list {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil || fd < 0 || strconv.Itoa(fd) != entry.Name() {
			return nil, errors.New("invalid process descriptor number")
		}
		target, err := os.Readlink(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, errors.New("process descriptor changed during inspection")
		}
		targets[fd] = target
	}
	return targets, nil
}

// inspectApexDescriptors duplicates only pre-handoff descriptors. The pidfd,
// cgroup and manager identity must already be bound to the trusted lifecycle.
func inspectApexDescriptors(proc string, pidfd int, group *os.File, name string, managerPID int, managerUID uint32) error {
	if err := apexProcessAlive(pidfd); err != nil {
		return err
	}
	targets, err := readApexDescriptorTargets(proc)
	if err != nil {
		return err
	}
	cpuPath := "/sys/fs/cgroup/system.slice/" + name + "/cpu.max"
	var evidence []apexDescriptor
	for number, target := range targets {
		fd, err := unix.PidfdGetfd(pidfd, number, 0)
		if err != nil {
			return errors.New("process descriptor cannot be pinned")
		}
		var stat unix.Stat_t
		statErr := unix.Fstat(fd, &stat)
		flags, flagsErr := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		item := apexDescriptor{number: number, target: target, mode: stat.Mode, access: flags & unix.O_ACCMODE}
		if statErr == nil && stat.Mode&unix.S_IFMT == unix.S_IFCHR && target == "/dev/null" &&
			stat.Rdev != unix.Mkdev(1, 3) {
			statErr = errors.New("standard output is not the null device")
		}
		if statErr == nil && target == cpuPath && group != nil {
			cpuFD, openErr := unix.Openat(int(group.Fd()), "cpu.max", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if openErr == nil {
				var expected unix.Stat_t
				item.cpuMatches = unix.Fstat(cpuFD, &expected) == nil &&
					stat.Dev == expected.Dev && stat.Ino == expected.Ino
				_ = unix.Close(cpuFD)
			}
		}
		if statErr == nil && stat.Mode&unix.S_IFMT == unix.S_IFSOCK {
			kind, kindErr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
			peer, peerErr := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
			address, addrErr := unix.Getpeername(fd)
			_, isUnix := address.(*unix.SockaddrUnix)
			if kindErr == nil && peerErr == nil && addrErr == nil && isUnix && kind == unix.SOCK_STREAM && peer != nil {
				item.stream, item.peerPID, item.peerUID = true, int(peer.Pid), peer.Uid
			}
		}
		_ = unix.Close(fd)
		if statErr != nil || flagsErr != nil {
			return errors.New("process descriptor evidence unavailable")
		}
		evidence = append(evidence, item)
	}
	if err := validateApexDescriptors(evidence, cpuPath, managerPID, managerUID); err != nil {
		return err
	}
	after, err := readApexDescriptorTargets(proc)
	if err != nil || len(after) != len(targets) {
		return errors.New("process descriptors changed during inspection")
	}
	for number, target := range targets {
		if after[number] != target {
			return fmt.Errorf("process descriptor %d changed during inspection", number)
		}
	}
	return apexProcessAlive(pidfd)
}
