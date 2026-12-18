//go:build unix

package privfs

import (
	"os"
	"path/filepath"
	"syscall"
)

func mkdirPrivate(dir string) error {
	if err := os.MkdirAll(filepath.Clean(dir), 0o700); err != nil {
		return err
	}
	return ensurePrivate(dir)
}

func ensurePrivate(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return notPrivate(path, "has no verifiable owner")
	}
	if int(st.Uid) != os.Geteuid() {
		return notPrivate(path, "is owned by uid %d, not the current user", st.Uid)
	}
	want := os.FileMode(0o600)
	if info.IsDir() {
		want = 0o700
	}
	if info.Mode().Perm() != want {
		if err := os.Chmod(path, want); err != nil {
			return err
		}
		if info, err = os.Stat(path); err != nil {
			return err
		}
	}
	if info.Mode().Perm()&0o077 != 0 {
		return notPrivate(path, "has mode %v", info.Mode().Perm())
	}
	return nil
}
