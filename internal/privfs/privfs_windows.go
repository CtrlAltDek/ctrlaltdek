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
			return notPrivate(dir, "is not a directory")
		}
		return ensurePrivate(dir)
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
	return ensurePrivate(dir)
}

func ensurePrivate(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return notPrivate(path, "is a reparse point (symbolic link or junction)")
	}
	user, err := currentUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return notPrivate(path, "has an unreadable security descriptor: %v", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return notPrivate(path, "has no verifiable owner")
	}
	if !trusted(owner, user) {
		return notPrivate(path, "is owned by %s", describe(owner))
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return notPrivate(path, "has an unreadable DACL: %v", err)
	}
	if dacl == nil {
		return notPrivate(path, "has a NULL DACL (everyone has full access)")
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return notPrivate(path, "has an unreadable access entry: %v", err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return notPrivate(path, "has an unsupported access entry type %d", ace.Header.AceType)
		}
		// SidStart is the first DWORD of the inline variable-length SID.
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if trusted(sid, user) {
			continue
		}
		// CREATOR OWNER on an inherit-only entry resolves to the creating (trusted) user.
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 && sid.IsWellKnown(windows.WinCreatorOwnerSid) {
			continue
		}
		return notPrivate(path, "grants access to %s", describe(sid))
	}
	return nil
}

func trusted(sid, user *windows.SID) bool {
	return sid.Equals(user) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

func describe(sid *windows.SID) string {
	if acct, dom, _, err := sid.LookupAccount(""); err == nil && acct != "" {
		if dom != "" {
			acct = dom + `\` + acct
		}
		return acct + " (" + sid.String() + ")"
	}
	return sid.String()
}
