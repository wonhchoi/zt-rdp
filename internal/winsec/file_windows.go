//go:build windows

package winsec

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// Restricted SDDL for private keys, enrollment state, and logs: SYSTEM + Administrators full control.
	SDDLSystemAdminFull = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	// Restricted SDDL for CA public key: SYSTEM + Administrators full control, Authenticated Users read-only.
	SDDLSystemAdminReadAU = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;AU)"

	genericAll      = 0x10000000
	genericWrite    = 0x40000000
	fileWriteData   = 0x0002
	fileAppendData  = 0x0004
	fileWriteEA     = 0x0010
	fileWriteAttrs  = 0x0100
	deleteRight     = 0x00010000
	writeDAC        = 0x00040000
	writeOwner      = 0x00080000
	fileAddFile     = 0x0002
	fileAddSubdir   = 0x0004
	fileDeleteChild = 0x0040

	readMask = 0x0001 | 0x0008 | 0x0080 | 0x80000000 | genericAll // FILE_READ_DATA|EA|ATTRIBUTES|GENERIC_READ|ALL
	writeMask = fileWriteData | fileAppendData | fileWriteEA | fileWriteAttrs |
		fileAddFile | fileAddSubdir | fileDeleteChild |
		deleteRight | writeDAC | writeOwner | genericWrite | genericAll
)

func untrustedSIDs() ([]*windows.SID, error) {
	types := []windows.WELL_KNOWN_SID_TYPE{
		windows.WinWorldSid,
		windows.WinBuiltinUsersSid,
		windows.WinAuthenticatedUserSid,
	}
	out := make([]*windows.SID, 0, len(types))
	for _, t := range types {
		sid, err := windows.CreateWellKnownSid(t)
		if err != nil {
			return nil, err
		}
		out = append(out, sid)
	}
	return out, nil
}

// checkHandleDACL rejects any ACCESS_ALLOWED_ACE granting forbidden rights to untrusted well-known SIDs.
func checkHandleDACL(h windows.Handle, label string, forbidMask uint32) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("GetSecurityInfo %s: %w", label, err)
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil || defaulted {
		return fmt.Errorf("%s has missing or defaulted DACL", label)
	}
	if dacl.AceCount == 0 {
		return nil
	}
	badSIDs, err := untrustedSIDs()
	if err != nil {
		return fmt.Errorf("create well-known SIDs: %w", err)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("GetAce(%d) %s: %w", i, label, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		if uint32(ace.Mask)&forbidMask == 0 {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		for _, bad := range badSIDs {
			if windows.EqualSid(aceSID, bad) {
				return fmt.Errorf("%s grants unsafe NTFS permission mask 0x%08X to non-admin principal", label, uint32(ace.Mask))
			}
		}
	}
	return nil
}

func validateDiskRegularFile(h windows.Handle, label string) error {
	ft, err := windows.GetFileType(h)
	if err != nil {
		return fmt.Errorf("GetFileType %s: %w", label, err)
	}
	if ft != windows.FILE_TYPE_DISK {
		return fmt.Errorf("%s must be a regular disk file", label)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("stat %s: %w", label, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s must not be a symlink or reparse point", label)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return fmt.Errorf("%s must be a regular file", label)
	}
	return nil
}

func securityAttributesFromSDDL(sddl string) (*windows.SecurityAttributes, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, nil
}

func applyHandleSDDL(h windows.Handle, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
}

// OpenRegularNoReparse opens path without following symlinks/reparse points, verifies the
// opened handle is a regular disk non-reparse file, validates its DACL, and reads up to maxBytes.
// When strictPrivate is true, untrusted principals may not have read OR write access.
func OpenRegularNoReparse(path, label string, maxBytes int, strictPrivate bool) ([]byte, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("open %s %q: %w", label, path, err)
	}
	defer windows.CloseHandle(h)

	fullLabel := fmt.Sprintf("%s %q", label, path)
	if err := validateDiskRegularFile(h, fullLabel); err != nil {
		return nil, err
	}
	forbid := uint32(writeMask)
	if strictPrivate {
		forbid |= readMask
	}
	if err := checkHandleDACL(h, fullLabel, forbid); err != nil {
		return nil, err
	}

	var out []byte
	buf := make([]byte, 32*1024)
	for {
		var n uint32
		rErr := windows.ReadFile(h, buf, &n, nil)
		if n > 0 {
			out = append(out, buf[:n]...)
			if len(out) > maxBytes {
				return nil, fmt.Errorf("%s exceeds maximum size of %d bytes", fullLabel, maxBytes)
			}
		}
		if rErr == windows.ERROR_HANDLE_EOF || (rErr == nil && n == 0) {
			break
		}
		if rErr != nil {
			return nil, fmt.Errorf("read %s: %w", fullLabel, rErr)
		}
	}
	return out, nil
}

// EnsureSafeLogFile atomically creates path with a protected SYSTEM+Administrators DACL
// if absent (without relying on GetLastError), or opens an existing regular disk non-reparse
// file and verifies its DACL denies untrusted read/write access.
func EnsureSafeLogFile(path string) error {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	fullLabel := fmt.Sprintf("audit log %q", path)

	// Attempt atomic CREATE_NEW first with the restricted security descriptor so creation
	// never depends on GetLastError and never exposes inherited permissive ACLs.
	sa, err := securityAttributesFromSDDL(SDDLSystemAdminFull)
	if err != nil {
		return fmt.Errorf("build ACL for %s: %w", fullLabel, err)
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		sa,
		windows.CREATE_NEW,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	runtime.KeepAlive(sa)
	if err == nil {
		defer windows.CloseHandle(h)
		if err := validateDiskRegularFile(h, fullLabel); err != nil {
			return err
		}
		return applyHandleSDDL(h, SDDLSystemAdminFull)
	}
	if err != windows.ERROR_FILE_EXISTS && err != windows.ERROR_ALREADY_EXISTS {
		return fmt.Errorf("create %s: %w", fullLabel, err)
	}

	h, err = windows.CreateFile(
		p16,
		windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("open %s: %w", fullLabel, err)
	}
	defer windows.CloseHandle(h)
	if err := validateDiskRegularFile(h, fullLabel); err != nil {
		return err
	}
	return checkHandleDACL(h, fullLabel, writeMask|readMask)
}

// WriteFileRestrictedAtomic creates a temporary file directly with the target protected
// NTFS DACL via SecurityAttributes, writes and flushes it, and atomically replaces path
// via MoveFileEx so no inherited-ACL exposure window or path re-open TOCTOU occurs.
func WriteFileRestrictedAtomic(path string, data []byte, privateOnly bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sddl := SDDLSystemAdminReadAU
	if privateOnly {
		sddl = SDDLSystemAdminFull
	}
	sa, err := securityAttributesFromSDDL(sddl)
	if err != nil {
		return fmt.Errorf("build ACL for %q: %w", path, err)
	}

	var (
		tmpName string
		tmpPtr  *uint16
		th      windows.Handle
		created bool
	)
	for range 16 {
		rnd := make([]byte, 12)
		if _, err := rand.Read(rnd); err != nil {
			return fmt.Errorf("generate temp filename: %w", err)
		}
		tmpName = filepath.Join(dir, ".tmp-"+hex.EncodeToString(rnd))
		tmpPtr, err = windows.UTF16PtrFromString(tmpName)
		if err != nil {
			return err
		}
		th, err = windows.CreateFile(
			tmpPtr,
			windows.GENERIC_WRITE|windows.READ_CONTROL|windows.WRITE_DAC,
			0,
			sa,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		runtime.KeepAlive(sa)
		if err == nil {
			created = true
			break
		}
		if err != windows.ERROR_FILE_EXISTS && err != windows.ERROR_ALREADY_EXISTS {
			return fmt.Errorf("create temp file %q: %w", tmpName, err)
		}
	}
	if !created {
		return fmt.Errorf("create unique temp file in %q: exhausted attempts", dir)
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := applyHandleSDDL(th, sddl); err != nil {
		_ = windows.CloseHandle(th)
		return err
	}
	for off := 0; off < len(data); {
		var written uint32
		if err := windows.WriteFile(th, data[off:], &written, nil); err != nil {
			_ = windows.CloseHandle(th)
			return fmt.Errorf("write temp file %q: %w", tmpName, err)
		}
		if written == 0 {
			_ = windows.CloseHandle(th)
			return fmt.Errorf("write temp file %q: %w", tmpName, io.ErrShortWrite)
		}
		off += int(written)
	}
	if err := windows.FlushFileBuffers(th); err != nil {
		_ = windows.CloseHandle(th)
		return fmt.Errorf("flush temp file %q: %w", tmpName, err)
	}
	if err := windows.CloseHandle(th); err != nil {
		return fmt.Errorf("close temp file %q: %w", tmpName, err)
	}

	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(tmpPtr, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// IsAdminProtectedPath verifies that path and every ancestor directory below the volume root
// are not reparse points and do not grant write/delete/modify access to untrusted principals.
func IsAdminProtectedPath(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	var targets []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			// Skip volume root itself (Windows default grants Users add-subdir on C:\).
			break
		}
		targets = append(targets, cur)
		cur = parent
	}
	for _, target := range targets {
		p16, err := windows.UTF16PtrFromString(target)
		if err != nil {
			return err
		}
		h, err := windows.CreateFile(
			p16,
			windows.READ_CONTROL,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		if err != nil {
			return fmt.Errorf("open %q for ACL check: %w", target, err)
		}
		var info windows.ByHandleFileInformation
		statErr := windows.GetFileInformationByHandle(h, &info)
		if statErr == nil && info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			_ = windows.CloseHandle(h)
			return fmt.Errorf("%q must not be a symlink or reparse point", target)
		}
		if statErr != nil {
			_ = windows.CloseHandle(h)
			return fmt.Errorf("stat %q: %w", target, statErr)
		}
		aclErr := checkHandleDACL(h, fmt.Sprintf("service path %q", target), writeMask)
		_ = windows.CloseHandle(h)
		if aclErr != nil {
			return aclErr
		}
	}
	return nil
}
