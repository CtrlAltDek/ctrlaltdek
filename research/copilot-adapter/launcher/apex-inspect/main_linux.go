//go:build linux && cad_synthetic_apex

// apex-inspect is an explicitly staged, root-run offline diagnostic.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/research/copilot-adapter/launcher"
	"golang.org/x/sys/unix"
)

const guardHash = "34afa9087013a0d104dcf56d86ace869a9d3f4ef3151d0052e55eb2a27746da2"

type request struct {
	unit, root, manifest, digest string
	pid, uid, managerPID         int
}

func parseRequest(args []string) (request, error) {
	var r request
	if len(args) != 7 {
		return r, errors.New("invalid request")
	}
	r.unit, r.root, r.manifest, r.digest = args[0], args[4], args[5], args[6]
	var err error
	if r.pid, err = strconv.Atoi(args[1]); err != nil || r.pid <= 1 {
		return r, errors.New("invalid pid")
	}
	if r.uid, err = strconv.Atoi(args[2]); err != nil || r.uid <= 0 || uint64(r.uid) > uint64(^uint32(0)) {
		return r, errors.New("invalid uid")
	}
	if r.managerPID, err = strconv.Atoi(args[3]); err != nil || r.managerPID <= 1 || r.managerPID == r.pid {
		return r, errors.New("invalid manager")
	}
	const prefix, suffix = "ctrlaltdek-apex-", ".service"
	if !strings.HasPrefix(r.unit, prefix) || !strings.HasSuffix(r.unit, suffix) {
		return r, errors.New("invalid unit")
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.unit, prefix), suffix)
	if len(id) != 32 || id == strings.Repeat("0", 32) || strings.ToLower(id) != id {
		return r, errors.New("invalid unit")
	}
	if _, err := hex.DecodeString(id); err != nil {
		return r, errors.New("invalid unit")
	}
	for _, path := range []string{r.root, r.manifest} {
		if !filepath.IsAbs(path) || path == "/" || filepath.Clean(path) != path || len(path) > 1024 ||
			strings.ContainsAny(path, "\x00\r\n") {
			return r, errors.New("invalid path")
		}
	}
	if len(r.digest) != 64 || strings.ToLower(r.digest) != r.digest {
		return r, errors.New("invalid digest")
	}
	if _, err := hex.DecodeString(r.digest); err != nil {
		return r, errors.New("invalid digest")
	}
	return r, nil
}

func readManifest(path, digest string) ([]launcher.RootFile, error) {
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
		if !ok || stat.Uid != 0 || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid) != 0 || info.Mode().Perm()&0022 != 0 ||
			(last && (!info.Mode().IsRegular() || stat.Nlink != 1 || info.Mode().Perm()&0004 == 0)) ||
			(!last && !info.IsDir()) {
			return nil, errors.New("unsafe manifest")
		}
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "manifest")
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink != 1 || !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 ||
		info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0004 == 0 {
		return nil, errors.New("unsafe manifest")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil || len(raw) > 1<<20 {
		return nil, errors.New("invalid manifest")
	}
	return decodeManifest(raw, digest)
}

func decodeManifest(raw []byte, digest string) ([]launcher.RootFile, error) {
	if len(raw) > 1<<20 {
		return nil, errors.New("invalid manifest")
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != digest {
		return nil, errors.New("manifest mismatch")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var manifest []launcher.RootFile
	if err := decoder.Decode(&manifest); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, errors.New("manifest trailing data")
	}
	found := false
	for _, entry := range manifest {
		if entry.Path == "opt/ctrlaltdek/exec-guard" && entry.Executable && entry.SHA256 == guardHash {
			found = true
		}
	}
	if !found {
		return nil, errors.New("guard missing")
	}
	return manifest, nil
}

func inspect(r request) error {
	if os.Geteuid() != 0 || r.managerPID == os.Getpid() {
		return errors.New("invalid inspector")
	}
	managerFD, err := unix.PidfdOpen(r.managerPID, 0)
	if err != nil {
		return err
	}
	defer unix.Close(managerFD)
	for _, ns := range []string{"net", "cgroup"} {
		a, err := os.Stat("/proc/self/ns/" + ns)
		if err != nil {
			return err
		}
		b, err := os.Stat("/proc/" + strconv.Itoa(r.managerPID) + "/ns/" + ns)
		if err != nil || !os.SameFile(a, b) {
			return errors.New("manager namespace mismatch")
		}
	}
	manifest, err := readManifest(r.manifest, r.digest)
	if err != nil {
		return err
	}
	root, err := unix.Open("/sys/fs/cgroup", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(root)
	fd, err := unix.Openat2(root, "system.slice/"+r.unit, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return err
	}
	group := os.NewFile(uintptr(fd), "synthetic-unit-cgroup")
	defer group.Close()
	limits := launcher.Limits{MemoryBytes: 2 << 30, CPUQuotaUS: 100000, CPUPeriodUS: 100000, PIDs: 128}
	supervisor, err := launcher.InspectApexSupervisor(r.pid, uint32(r.uid), r.root, manifest, group, limits)
	if err != nil {
		return err
	}
	defer supervisor.Close()
	if err := supervisor.Check(); err != nil {
		return err
	}
	fds := []unix.PollFd{{Fd: int32(managerFD), Events: unix.POLLIN}}
	if n, err := unix.Poll(fds, 0); err != nil || n != 0 {
		return errors.New("manager exited")
	}
	return nil
}

func main() {
	timer := time.AfterFunc(20*time.Second, func() { os.Exit(1) })
	defer timer.Stop()
	r, err := parseRequest(os.Args[1:])
	if err != nil || inspect(r) != nil {
		os.Exit(1)
	}
}
