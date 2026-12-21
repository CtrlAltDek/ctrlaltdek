//go:build linux

package launcher

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// ReadApexTrustedFile reads bounded, root-owned configuration without following
// symlinks. It must not be used to read credentials.
func ReadApexTrustedFile(path string, limit int64) ([]byte, error) {
	if limit < 1 || limit > 1<<20 {
		return nil, errors.New("invalid trusted file limit")
	}
	if err := validateTrustedPath(path, false); err != nil {
		return nil, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "trusted-configuration")
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 || !info.Mode().IsRegular() {
		return nil, errors.New("trusted file type or link count invalid")
	}
	if err := checkMetadata(info, false, false); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.New("trusted file unavailable or too large")
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(info, after) || info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) {
		return nil, errors.New("trusted file changed during read")
	}
	return raw, nil
}

func decodeManagedManifest(raw []byte, digest string) ([]RootFile, error) {
	sum := sha256.Sum256(raw)
	if len(raw) > 1<<20 || hex.EncodeToString(sum[:]) != digest {
		return nil, errors.New("manifest digest mismatch or manifest too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var manifest []RootFile
	if err := decoder.Decode(&manifest); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, errors.New("manifest has trailing data")
	}
	return manifest, nil
}

// ReadApexManifest reads a root-owned, digest-bound runtime manifest.
func ReadApexManifest(path, digest string) ([]RootFile, error) {
	raw, err := ReadApexTrustedFile(path, 1<<20)
	if err != nil {
		return nil, err
	}
	return decodeManagedManifest(raw, digest)
}
