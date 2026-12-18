//go:build windows

package privfs

import (
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func currentUser() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return u.User.Sid, nil
}

// privateSDDL grants full control to the user, SYSTEM and Administrators,
// inherited by subdirectories and files, and blocks inheritance from the parent.
func privateSDDL(user *windows.SID) string {
	return "D:P(A;OICI;FA;;;" + user.String() + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
}

func mkdirPrivate(dir string) error {
	dir = filepath.Clean(dir)
	if info, err := os.Lstat(dir); err == nil {
		if !info.IsDir() {
			return notPrivate("not a directory")
		}
		return ensurePrivate(dir, true)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if parent := filepath.Dir(dir); parent != dir {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
	}
	user, err := currentUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(privateSDDL(user))
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(p, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return &os.PathError{Op: "mkdir", Path: dir, Err: err}
	}
	// Verify what exists now, including a directory another process created first.
	return ensurePrivate(dir, true)
}

func ensurePrivate(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return notPrivate("reparse point (symbolic link or junction)")
	}
	if info.IsDir() != directory || (!directory && !info.Mode().IsRegular()) {
		return notPrivate("unexpected file type")
	}
	user, err := currentUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return notPrivate("unreadable security descriptor")
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return notPrivate("unverifiable owner")
	}
	if !trusted(owner, user) {
		return notPrivate("untrusted owner")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return notPrivate("unreadable DACL")
	}
	if dacl == nil {
		return notPrivate("NULL DACL")
	}
	var privateChildren bool
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return notPrivate("unreadable access entry")
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return notPrivate("unsupported access entry type")
		}
		// SidStart is the first DWORD of the inline variable-length SID.
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		// CREATOR OWNER on an inherit-only entry resolves to the creating (trusted) user.
		creator := ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 && sid.IsWellKnown(windows.WinCreatorOwnerSid)
		if !creator && !trusted(sid, user) {
			return notPrivate("untrusted access grant")
		}
		if (creator || sid.Equals(user)) && ace.Header.AceFlags&windows.OBJECT_INHERIT_ACE != 0 && ace.Mask != 0 {
			privateChildren = true
		}
	}
	// Without a file-inheritable ACE, Windows can use the token's default DACL.
	if info.IsDir() && !privateChildren {
		return notPrivate("missing private file inheritance")
	}
	return nil
}

func trusted(sid, user *windows.SID) bool {
	return sid.Equals(user) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}
