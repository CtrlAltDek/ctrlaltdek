//go:build linux

// apex-bootstrap connects to the launcher's private socket before replacing
// itself with the supervisor or guarded experimental adapter.
package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

const (
	controlPath      = "/run/ctrlaltdek/supervisor.sock"
	supervisorPath   = "/opt/ctrlaltdek/provider-supervisor"
	adapterGuardPath = "/opt/ctrlaltdek/adapter-exec-guard"
	bootstrapPath    = "/opt/ctrlaltdek/apex-bootstrap"
	connectMillis    = 5000
)

func main() {
	args := append([]string(nil), os.Args...)
	os.Clearenv()
	if len(args) == 3 && args[1] == "--watchdog" {
		seconds, err := strconv.Atoi(args[2])
		if err != nil || seconds < 1 || seconds > 59 || announceWatchdog(3, 4) != nil ||
			watchSupervisor(3, time.Duration(seconds)*time.Second) != nil {
			os.Exit(1)
		}
		return
	}
	if len(args) != 4 && (len(args) != 5 || args[4] != "--managed-inprocess") {
		os.Exit(1)
	}
	pid, pidErr := strconv.ParseInt(args[1], 10, 32)
	uid, uidErr := strconv.ParseUint(args[2], 10, 32)
	seconds, timeErr := strconv.Atoi(args[3])
	if pidErr != nil || uidErr != nil || timeErr != nil || pid <= 1 || uid == 0 || seconds < 1 || seconds > 59 {
		os.Exit(1)
	}
	if err := startWatchdog(seconds); err != nil {
		os.Exit(1)
	}
	inProcess := len(args) == 5
	if connectAndExecTarget(controlPath, int(pid), uint32(uid), inProcess, unix.Exec) != nil {
		os.Exit(1)
	}
}

func startWatchdog(seconds int) error {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "supervisor-pidfd")
	defer file.Close()
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	defer reader.Close()
	cmd := exec.Command(bootstrapPath, "--watchdog", strconv.Itoa(seconds))
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{file, writer}
	err = cmd.Start()
	_ = writer.Close()
	if err != nil {
		return err
	}
	fail := func(err error) error {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	if err := reader.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return fail(err)
	}
	var ready [1]byte
	if _, err := io.ReadFull(reader, ready[:]); err != nil || ready[0] != 1 {
		return fail(errors.New("watchdog readiness unavailable"))
	}
	return nil
}

func announceWatchdog(pidfd, readyFD int) error {
	if err := unix.PidfdSendSignal(pidfd, 0, nil, 0); err != nil {
		return err
	}
	n, err := unix.Write(readyFD, []byte{1})
	_ = unix.Close(readyFD)
	if err != nil || n != 1 {
		return errors.New("watchdog readiness failed")
	}
	return nil
}

func watchSupervisor(pidfd int, duration time.Duration) error {
	if pidfd < 0 || duration <= 0 || duration > 59*time.Second {
		return errors.New("invalid watchdog configuration")
	}
	deadline := time.Now().Add(duration)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
		}
		poll := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
		millis := int((remaining + time.Millisecond - 1) / time.Millisecond)
		n, err := unix.Poll(poll, millis)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n > 0 && poll[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return errors.New("watchdog process identity unavailable")
		}
		if n > 0 {
			return nil
		}
	}
}

func connectAndExec(path string, managerPID int, managerUID uint32, exec func(string, []string, []string) error) error {
	return connectAndExecTarget(path, managerPID, managerUID, false, exec)
}

func connectAndExecTarget(path string, managerPID int, managerUID uint32, inProcess bool, exec func(string, []string, []string) error) error {
	if path == "" || managerPID <= 1 || exec == nil {
		return errors.New("invalid bootstrap configuration")
	}
	pidfd, err := unix.PidfdOpen(managerPID, 0)
	if err != nil {
		return err
	}
	defer unix.Close(pidfd)
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		if err != unix.EINPROGRESS {
			return err
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		n, err := unix.Poll(fds, connectMillis)
		if err != nil || n != 1 || fds[0].Revents != unix.POLLOUT {
			return errors.New("bootstrap connection failed or timed out")
		}
		socketErr, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
		if err != nil || socketErr != 0 {
			return errors.New("bootstrap connection failed")
		}
	}
	peer, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || peer == nil || int(peer.Pid) != managerPID || peer.Uid != managerUID {
		return errors.New("bootstrap manager identity mismatch")
	}
	poll := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	if n, err := unix.Poll(poll, 0); err != nil || n != 0 {
		return errors.New("bootstrap manager exited")
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		return err
	}
	if fd == 0 {
		if _, err := unix.FcntlInt(0, unix.F_SETFD, 0); err != nil {
			return err
		}
	} else if err := unix.Dup3(fd, 0, 0); err != nil {
		return err
	}
	if inProcess {
		return exec(adapterGuardPath, []string{adapterGuardPath, "--managed-inprocess"}, []string{})
	}
	return exec(supervisorPath, []string{supervisorPath}, []string{})
}
