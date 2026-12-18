// Package privfs creates and verifies the private, application-owned directories
// and files that hold CtrlAltDek runtime state.
//
// Windows: a new directory is created with a protected DACL that grants access
// only to the current user, SYSTEM and BUILTIN\Administrators, so it never
// inherits broader access from its parent. Files created inside inherit that
// DACL. An existing directory or file is verified, never rewritten: any allow
// entry for another principal, an unexpected owner, a NULL DACL, an unsupported
// entry type or a reparse point fails closed with ErrNotPrivate.
//
// Unix: directories are 0700 and regular files 0600. Tightening uses the
// verified descriptor, never a symlink or a multiply linked file.
package privfs

import (
	"errors"
	"fmt"
	"os"
)

// ErrNotPrivate means a runtime path is, or cannot be shown not to be,
// accessible to principals other than the current user and the platform's
// administrative principals.
var ErrNotPrivate = errors.New("privfs: runtime path is not private")

// MkdirPrivate creates dir, and any missing parents, with the final directory
// private. If dir already exists it must already be private (Windows) or be
// owned by the current user (Unix, where it is tightened to 0700).
func MkdirPrivate(dir string) error { return mkdirPrivate(dir) }

// EnsurePrivate verifies an existing runtime file or directory before use. A
// missing path is not an error. See the package comment for platform rules.
func EnsurePrivate(path string) error {
	return checkExisting(path, false)
}

// EnsurePrivateFile is like EnsurePrivate but rejects directories in file slots.
func EnsurePrivateFile(path string) error {
	return checkExisting(path, true)
}

func checkExisting(path string, fileOnly bool) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fileOnly && !info.Mode().IsRegular() {
		return notPrivate("expected a regular file")
	}
	return ensurePrivate(path, info.IsDir())
}

// WriteNew creates path exclusively inside a private directory, writes data
// and syncs it. It fails with os.ErrExist if the file already exists.
func WriteNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = ensurePrivate(path, false)
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func notPrivate(reason string) error {
	return fmt.Errorf("%w: %s", ErrNotPrivate, reason)
}
