//go:build unix

package privfs

import (
	"os"
	"path/filepath"
	"syscall"
)

func mkdirPrivate(dir string) error {
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return ensurePrivate(dir, true)
}

func ensurePrivate(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.IsDir() != directory || (!directory && !info.Mode().IsRegular()) {
		return notPrivate("unexpected file type")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) {
		return notPrivate("path changed during verification")
	}
	info = opened
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return notPrivate("untrusted owner")
	}
	if !info.IsDir() && st.Nlink != 1 {
		return notPrivate("multiple file links")
	}
	want := os.FileMode(0o600)
	if info.IsDir() {
		want = 0o700
	}
	if info.Mode().Perm() != want {
		if err := f.Chmod(want); err != nil {
			return err
		}
		if info, err = f.Stat(); err != nil {
			return err
		}
	}
	if info.Mode().Perm() != want {
		return notPrivate("unexpected permissions")
	}
	return nil
}
