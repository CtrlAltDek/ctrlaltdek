//go:build linux

package launcher

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	maxRootEntries = 100_000
	maxRootBytes   = int64(4 << 30)
	maxRootDepth   = 64
)

// RootFile pins the content hash of a visible regular file in the runtime
// rootfs. Executable files must be explicitly permitted in this manifest.
type RootFile struct {
	Path       string
	SHA256     string
	Executable bool
}

func validateTrustedPath(path string, wantDirectory bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return errors.New("trusted path must be absolute, clean, and not the host root")
	}
	current := string(filepath.Separator)
	parts := strings.Split(strings.TrimPrefix(path, current), current)
	for i, part := range parts {
		if part == "" {
			return errors.New("trusted path contains an empty component")
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		last := i == len(parts)-1
		if err := checkTrustedComponent(info, current, 0, !last || wantDirectory); err != nil {
			return err
		}
		if last && !wantDirectory && !info.Mode().IsRegular() {
			return fmt.Errorf("trusted path %q is not a regular file", current)
		}
	}
	return nil
}

func validateCgroupPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return errors.New("cgroup parent must be an absolute, clean non-root path")
	}
	current := string(filepath.Separator)
	parts := strings.Split(strings.TrimPrefix(path, current), current)
	for i, part := range parts {
		if part == "" {
			return errors.New("cgroup path contains an empty component")
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		uid, ok := fileUID(info)
		if !ok {
			return fmt.Errorf("cannot verify cgroup path owner for %q", current)
		}
		if err := checkTrustedComponent(info, current, uid, true); err != nil {
			return err
		}
		if i < len(parts)-1 && uid != 0 {
			return fmt.Errorf("cgroup path ancestor %q is not root-owned", current)
		}
		if i == len(parts)-1 && uid != 0 && uid != uint32(os.Geteuid()) {
			return errors.New("cgroup parent must be root-owned or delegated to the service user")
		}
	}
	return nil
}

func checkTrustedComponent(info os.FileInfo, path string, expectedUID uint32, wantDirectory bool) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("path component %q is a symlink", path)
	}
	if !ownedBy(info, expectedUID) {
		return fmt.Errorf("path component %q is not owned by uid %d", path, expectedUID)
	}
	if info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("path component %q is group/world writable", path)
	}
	if info.IsDir() != wantDirectory {
		return fmt.Errorf("path component %q has the wrong file type", path)
	}
	return nil
}

func validateRootManifest(entries []RootFile, runtimeBinary string) (map[string]RootFile, error) {
	if len(entries) == 0 || len(entries) > maxRootEntries {
		return nil, fmt.Errorf("runtime root manifest must contain 1–%d entries", maxRootEntries)
	}
	manifest := make(map[string]RootFile, len(entries))
	for _, entry := range entries {
		if err := validateRuntimeBinaryPath(entry.Path); err != nil {
			return nil, fmt.Errorf("invalid root manifest path %q", entry.Path)
		}
		if isMaskedPath(entry.Path) {
			return nil, fmt.Errorf("root manifest path %q is hidden by a private mount", entry.Path)
		}
		if _, exists := manifest[entry.Path]; exists {
			return nil, fmt.Errorf("duplicate root manifest path %q", entry.Path)
		}
		digest, err := hex.DecodeString(entry.SHA256)
		if err != nil || len(digest) != sha256.Size || entry.SHA256 != strings.ToLower(entry.SHA256) {
			return nil, fmt.Errorf("root manifest path %q requires a lowercase SHA-256 digest", entry.Path)
		}
		if entry.Executable && isShellName(filepath.Base(entry.Path)) {
			return nil, fmt.Errorf("shell-like executable %q is not allowed", entry.Path)
		}
		manifest[entry.Path] = entry
	}
	main, ok := manifest[runtimeBinary]
	if !ok || !main.Executable {
		return nil, errors.New("runtime binary must be explicitly listed as executable")
	}
	return manifest, nil
}

func openRuntimeInputs(cfg Config) (*os.File, *os.File, error) {
	bubblewrapFD, err := unix.Open(cfg.BubblewrapPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open bubblewrap executable: %w", err)
	}
	bubblewrapFile := os.NewFile(uintptr(bubblewrapFD), cfg.BubblewrapPath)
	fail := func(cause error) (*os.File, *os.File, error) {
		_ = bubblewrapFile.Close()
		return nil, nil, cause
	}
	bubblewrapInfo, err := bubblewrapFile.Stat()
	if err != nil {
		return fail(err)
	}
	if err := checkExecutableMetadata(bubblewrapInfo); err != nil {
		return fail(fmt.Errorf("bubblewrap executable changed or is unsafe: %w", err))
	}
	if _, err := unix.Fgetxattr(bubblewrapFD, "security.capability", nil); err == nil {
		return fail(errors.New("bubblewrap executable has file capabilities"))
	} else if err != unix.ENODATA && err != unix.EOPNOTSUPP {
		return fail(fmt.Errorf("verify bubblewrap file capabilities: %w", err))
	}

	rootFD, err := unix.Open(cfg.RuntimeRoot, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fail(fmt.Errorf("open runtime root: %w", err))
	}
	rootFile := os.NewFile(uintptr(rootFD), cfg.RuntimeRoot)
	rootInfo, err := rootFile.Stat()
	if err != nil {
		_ = rootFile.Close()
		return fail(err)
	}
	if err := checkMetadata(rootInfo, true, false); err != nil {
		_ = rootFile.Close()
		return fail(fmt.Errorf("runtime root changed or is unsafe: %w", err))
	}
	return bubblewrapFile, rootFile, nil
}

func verifyRootFS(root, runtimeBinary string, entries []RootFile) error {
	manifest, err := validateRootManifest(entries, runtimeBinary)
	if err != nil {
		return err
	}
	if err := requireMountpoints(root); err != nil {
		return err
	}
	count := 0
	var totalBytes int64
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return checkRootOwnedMetadata(path, true, false)
		}
		if strings.Count(filepath.ToSlash(rel), "/")+1 > maxRootDepth {
			return fmt.Errorf("runtime root exceeds maximum depth %d", maxRootDepth)
		}
		if isMountpoint(rel) {
			if err := checkRootOwnedMetadata(path, true, true); err != nil {
				return err
			}
			return filepath.SkipDir
		}
		count++
		if count > maxRootEntries {
			return fmt.Errorf("runtime root exceeds %d visible entries", maxRootEntries)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("runtime root contains symlink %q", rel)
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.IsDir() {
			return checkRootOwnedMetadata(path, true, false)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("runtime root contains non-regular file %q", rel)
		}
		if err := checkRootOwnedMetadata(path, false, false); err != nil {
			return err
		}
		entryManifest, found := manifest[filepath.ToSlash(rel)]
		if !found {
			return fmt.Errorf("runtime root file %q is absent from the manifest", rel)
		}
		executable := info.Mode().Perm()&0111 != 0
		if executable != entryManifest.Executable {
			return fmt.Errorf("runtime root executable mode mismatch for %q", rel)
		}
		if executable && info.Mode().Perm()&0001 == 0 {
			return fmt.Errorf("runtime executable %q is not executable by the sandbox user", rel)
		}
		digest, size, err := hashTrustedFile(path, info)
		if err != nil {
			return err
		}
		totalBytes += size
		if totalBytes > maxRootBytes {
			return fmt.Errorf("runtime root exceeds %d bytes", maxRootBytes)
		}
		if digest != entryManifest.SHA256 {
			return fmt.Errorf("runtime root hash mismatch for %q", rel)
		}
		delete(manifest, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return fmt.Errorf("verify runtime root: %w", err)
	}
	if len(manifest) != 0 {
		for path := range manifest {
			return fmt.Errorf("manifest file %q is missing from runtime root", path)
		}
	}
	return nil
}

func checkRootOwnedMetadata(path string, wantDirectory, maskedMountpoint bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return checkMetadata(info, wantDirectory, maskedMountpoint)
}

func checkMetadata(info os.FileInfo, wantDirectory, maskedMountpoint bool) error {
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() != wantDirectory || !ownedBy(info, 0) {
		return errors.New("path has an unsafe type or owner")
	}
	if !maskedMountpoint && (info.Mode().Perm()&0022 != 0 ||
		info.Mode()&os.ModeSetuid != 0 || info.Mode()&os.ModeSetgid != 0) {
		return errors.New("path is writable or has set-id bits")
	}
	if wantDirectory && info.Mode().Perm()&0001 == 0 {
		return errors.New("runtime directory is not searchable by the service user")
	}
	if !wantDirectory && info.Mode().Perm()&0004 == 0 {
		return errors.New("runtime file is not readable by the service user")
	}
	return nil
}

func checkExecutableMetadata(info os.FileInfo) error {
	if !info.Mode().IsRegular() || !ownedBy(info, 0) ||
		info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0111 == 0 ||
		info.Mode().Perm()&0005 != 0005 ||
		info.Mode()&os.ModeSetuid != 0 || info.Mode()&os.ModeSetgid != 0 {
		return errors.New("must be a service-readable root-owned regular executable without writable or set-id bits")
	}
	return nil
}

func hashTrustedFile(path string, expected os.FileInfo) (string, int64, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", 0, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", 0, err
	}
	expectedStat, expectedOK := expected.Sys().(*syscall.Stat_t)
	actualStat, actualOK := info.Sys().(*syscall.Stat_t)
	if !expectedOK || !actualOK || expectedStat.Dev != actualStat.Dev ||
		expectedStat.Ino != actualStat.Ino || actualStat.Nlink != 1 || !info.Mode().IsRegular() {
		return "", 0, errors.New("runtime root file changed during verification")
	}
	if err := checkMetadata(info, false, false); err != nil {
		return "", 0, fmt.Errorf("runtime root file changed or is unsafe: %w", err)
	}
	if _, err := unix.Fgetxattr(fd, "security.capability", nil); err == nil {
		return "", 0, errors.New("runtime root file has file capabilities")
	} else if err != unix.ENODATA && err != unix.EOPNOTSUPP {
		return "", 0, fmt.Errorf("cannot verify runtime root file capabilities: %w", err)
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, maxRootBytes+1))
	if err != nil {
		return "", n, err
	}
	if n > maxRootBytes {
		return "", n, errors.New("runtime root file exceeds size limit")
	}
	return hex.EncodeToString(hash.Sum(nil)), n, nil
}

func isMountpoint(path string) bool {
	switch filepath.ToSlash(path) {
	case "run", "tmp", "dev", "proc", "sys":
		return true
	default:
		return false
	}
}

func isMaskedPath(path string) bool {
	path = filepath.ToSlash(path)
	for _, mountpoint := range []string{"run", "tmp", "dev", "proc", "sys"} {
		if path == mountpoint || strings.HasPrefix(path, mountpoint+"/") {
			return true
		}
	}
	return false
}

func isShellName(name string) bool {
	switch strings.ToLower(name) {
	case "sh", "bash", "dash", "ash", "busybox", "zsh", "fish", "ksh", "mksh", "csh", "tcsh":
		return true
	default:
		return false
	}
}
