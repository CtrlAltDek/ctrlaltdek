//go:build linux

// apex-manager is a root-owned, socket-activated helper for the local broker.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/research/copilot-adapter/launcher"
	"golang.org/x/sys/unix"
)

type managerConfig struct {
	BrokerUnit, BrokerExecutable              string
	BrokerUID                                 int
	Root, Manifest, ManifestSHA256, SocketDir string
	SystemdRun, Systemctl                     string
	Limits                                    launcher.Limits
	RuntimeSeconds                            int
	InProcess                                 bool
}

func trustedFile(path string, executable bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("invalid trusted path")
	}
	current := "/"
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return nil, err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		last := i == len(parts)-1
		if !ok || stat.Uid != 0 || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 ||
			(!last && !info.IsDir()) || (last && (!info.Mode().IsRegular() || stat.Nlink != 1)) {
			return nil, errors.New("untrusted path")
		}
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink != 1 || !info.Mode().IsRegular() ||
		info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 ||
		executable && info.Mode().Perm()&0111 == 0 {
		file.Close()
		return nil, errors.New("untrusted file")
	}
	return file, nil
}

func readTrusted(path string, limit int64) ([]byte, error) {
	file, err := trustedFile(path, false)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.New("invalid trusted file")
	}
	return raw, nil
}

func decodeStrict(raw []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func readConfig(path string) (managerConfig, launcher.ApexSystemdConfig, error) {
	var config managerConfig
	raw, err := readTrusted(path, 64<<10)
	if err != nil || decodeStrict(raw, &config) != nil || config.BrokerUID <= 0 ||
		!validServiceName(config.BrokerUnit) || len(config.ManifestSHA256) != 64 {
		return config, launcher.ApexSystemdConfig{}, errors.New("invalid manager configuration")
	}
	manifest, err := readTrusted(config.Manifest, 1<<20)
	sum := sha256.Sum256(manifest)
	if err != nil || hex.EncodeToString(sum[:]) != config.ManifestSHA256 {
		return config, launcher.ApexSystemdConfig{}, errors.New("invalid runtime manifest")
	}
	var files []launcher.RootFile
	if err := decodeStrict(manifest, &files); err != nil {
		return config, launcher.ApexSystemdConfig{}, err
	}
	cfg := launcher.ApexSystemdConfig{Root: config.Root, Manifest: files, Limits: config.Limits,
		SocketDir: config.SocketDir, SystemdRun: config.SystemdRun, Systemctl: config.Systemctl,
		Runtime: time.Duration(config.RuntimeSeconds) * time.Second, ManagedLoopback: true, InProcess: config.InProcess}
	for _, path := range []string{config.BrokerExecutable, config.SystemdRun, config.Systemctl} {
		file, err := trustedFile(path, true)
		if err != nil {
			return config, cfg, err
		}
		file.Close()
	}
	return config, cfg, nil
}

func validServiceName(name string) bool {
	if len(name) < 9 || len(name) > 160 || !strings.HasSuffix(name, ".service") || name[0] == '-' {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

type boundedOutput struct{ bytes.Buffer }

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 64<<10 {
		return 0, errors.New("manager output exceeded limit")
	}
	return b.Buffer.Write(p)
}

func runTrusted(ctx context.Context, path string, args ...string) (string, error) {
	file, err := trustedFile(path, true)
	if err != nil {
		return "", err
	}
	defer file.Close()
	cmd := exec.CommandContext(ctx, fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), file.Fd()), args...)
	cmd.Args[0] = path
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	cmd.WaitDelay = 250 * time.Millisecond
	var output boundedOutput
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return output.String(), nil
}

func authenticatePeer(ctx context.Context, config managerConfig, peer *unix.Ucred) error {
	if peer == nil || peer.Pid <= 1 || int(peer.Uid) != config.BrokerUID {
		return errors.New("invalid manager peer")
	}
	file, err := trustedFile(config.BrokerExecutable, true)
	if err != nil {
		return err
	}
	defer file.Close()
	expected, err := file.Stat()
	if err != nil {
		return err
	}
	actual, err := os.Stat("/proc/" + strconv.Itoa(int(peer.Pid)) + "/exe")
	if err != nil || !os.SameFile(expected, actual) {
		return errors.New("manager peer executable mismatch")
	}
	value, err := runTrusted(ctx, config.Systemctl, "--system", "--no-ask-password", "--no-pager",
		"show", "--property=MainPID", "--value", config.BrokerUnit)
	if err != nil || strings.TrimSpace(value) != strconv.Itoa(int(peer.Pid)) {
		return errors.New("manager peer service mismatch")
	}
	return nil
}

func checkSupervisorSocket(cfg launcher.ApexSystemdConfig, unit string, uid uint32) error {
	directory, err := os.Lstat(cfg.SocketDir)
	if err != nil {
		return err
	}
	dirStat, ok := directory.Sys().(*syscall.Stat_t)
	if !ok || dirStat.Uid != uid || !directory.IsDir() || directory.Mode().Perm()&0022 != 0 ||
		directory.Mode().Perm()&0001 == 0 ||
		directory.Mode()&os.ModeSymlink != 0 {
		return errors.New("invalid supervisor socket directory")
	}
	id := strings.TrimSuffix(strings.TrimPrefix(unit, "ctrlaltdek-apex-"), ".service")
	path := filepath.Join(cfg.SocketDir, "cad-"+id+".sock")
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uid || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("invalid supervisor socket")
	}
	return nil
}

func execute(ctx context.Context, config managerConfig, cfg launcher.ApexSystemdConfig, peer *unix.Ucred, req launcher.ApexManagerRequest) (string, error) {
	switch req.Operation {
	case "run":
		if req.PID != 0 || req.UID != 0 ||
			launcher.ValidateApexManagerStart(cfg, req.Unit, int(peer.Pid), int(peer.Uid), req.Args) != nil ||
			checkSupervisorSocket(cfg, req.Unit, peer.Uid) != nil {
			return "", errors.New("start rejected")
		}
		if err := launcher.PreflightApexRoot(cfg.Root, cfg.Manifest, cfg.Limits); err != nil {
			return "", err
		}
		return runTrusted(ctx, config.SystemdRun, req.Args...)
	case "ctl":
		if req.PID != 0 || req.UID != 0 || launcher.ValidateApexManagerControl(req.Unit, req.Args) != nil {
			return "", errors.New("control rejected")
		}
		return runTrusted(ctx, config.Systemctl, req.Args...)
	case "inspect":
		if len(req.Args) != 0 {
			return "", errors.New("inspection rejected")
		}
		return "", launcher.InspectApexManagedProcess(cfg, req.Unit, req.PID, req.UID, int(peer.Pid), peer.Uid)
	default:
		return "", errors.New("operation rejected")
	}
}

func run(configPath string) error {
	if os.Geteuid() != 0 {
		return errors.New("privileged manager must run as root")
	}
	peer, err := unix.GetsockoptUcred(int(os.Stdin.Fd()), unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return err
	}
	peerFD, err := unix.PidfdOpen(int(peer.Pid), 0)
	if err != nil {
		return err
	}
	defer unix.Close(peerFD)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	config, cfg, err := readConfig(configPath)
	if err != nil || authenticatePeer(ctx, config, peer) != nil {
		return errors.New("manager authentication failed")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10+1))
	var req launcher.ApexManagerRequest
	if err != nil || len(raw) > 64<<10 || decodeStrict(raw, &req) != nil {
		return errors.New("manager request rejected")
	}
	output, err := execute(ctx, config, cfg, peer, req)
	if err == nil {
		err = authenticatePeer(ctx, config, peer)
	}
	if err == nil {
		poll := []unix.PollFd{{Fd: int32(peerFD), Events: unix.POLLIN}}
		if n, pollErr := unix.Poll(poll, 0); pollErr != nil || n != 0 {
			err = errors.New("manager peer exited")
		}
	}
	response := launcher.ApexManagerResponse{OK: err == nil}
	if err == nil {
		response.Output = output
	}
	return json.NewEncoder(os.Stdout).Encode(response)
}

func main() {
	config := flag.String("config", "/etc/ctrlaltdek/apex-manager.json", "root-owned manager configuration")
	flag.Parse()
	if flag.NArg() != 0 || run(*config) != nil {
		os.Exit(1)
	}
}
