//go:build unix

package store

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

const stateOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func lockDir(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, "broker.lock"), os.O_CREATE|os.O_RDWR|stateOpenFlags, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("store: runtime directory is in use by another CtrlAltDek broker")
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func defaultDir() (string, error) {
	if x := os.Getenv("XDG_DATA_HOME"); x != "" && filepath.IsAbs(x) {
		return filepath.Join(x, "ctrlaltdek"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if isDarwin {
		return filepath.Join(home, "Library", "Application Support", "CtrlAltDek"), nil
	}
	return filepath.Join(home, ".local", "share", "ctrlaltdek"), nil
}
