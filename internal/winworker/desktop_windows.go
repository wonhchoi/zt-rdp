//go:build windows && (amd64 || arm64)

package winworker

import (
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	uoiName        = 2
	maximumAllowed = 0x02000000
)

var (
	modUser32Desk               = windows.NewLazySystemDLL("user32.dll")
	procOpenInputDesktop        = modUser32Desk.NewProc("OpenInputDesktop")
	procGetUserObjectInfoW      = modUser32Desk.NewProc("GetUserObjectInformationW")
	procGetThreadDesktop        = modUser32Desk.NewProc("GetThreadDesktop")
	procSetThreadDesktop        = modUser32Desk.NewProc("SetThreadDesktop")
	procCloseDesktop            = modUser32Desk.NewProc("CloseDesktop")
	procGetCurrentThreadIDDesk  = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetCurrentThreadId")
)

// DesktopSync keeps the calling locked OS thread attached to the active input desktop
// (Default, Winlogon / Lock Screen, or UAC Secure Desktop).
type DesktopSync struct {
	activeName string
	ownedDesk  uintptr
}

func NewDesktopSync() *DesktopSync {
	return &DesktopSync{activeName: "Default"}
}

// Close releases any previously retained desktop handle.
func (d *DesktopSync) Close() {
	if d.ownedDesk != 0 {
		_, _, _ = procCloseDesktop.Call(d.ownedDesk)
		d.ownedDesk = 0
	}
}

func queryDesktopName(hdesk uintptr) string {
	if hdesk == 0 {
		return ""
	}
	var needed uint32
	_, _, _ = procGetUserObjectInfoW.Call(hdesk, uoiName, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 {
		return ""
	}
	buf := make([]byte, needed)
	r1, _, _ := procGetUserObjectInfoW.Call(hdesk, uoiName, uintptr(unsafe.Pointer(&buf[0])), uintptr(needed), uintptr(unsafe.Pointer(&needed)))
	if r1 == 0 {
		return ""
	}
	u16 := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[0])), needed/2)
	return windows.UTF16ToString(u16)
}

func (d *DesktopSync) Sync() bool {
	input, _, _ := procOpenInputDesktop.Call(0, 0, maximumAllowed)
	if input == 0 {
		return false
	}

	inputName := queryDesktopName(input)
	tid, _, _ := procGetCurrentThreadIDDesk.Call()
	cur, _, _ := procGetThreadDesktop.Call(tid)
	curName := queryDesktopName(cur)

	if inputName != "" && inputName == curName {
		d.activeName = inputName
		_, _, _ = procCloseDesktop.Call(input)
		return true
	}
	r1, _, _ := procSetThreadDesktop.Call(input)
	if r1 == 0 {
		_, _, _ = procCloseDesktop.Call(input)
		return false
	}
	// Only close the previous handle after switching away so CloseDesktop doesn't return ERROR_BUSY.
	if d.ownedDesk != 0 {
		_, _, _ = procCloseDesktop.Call(d.ownedDesk)
	}
	d.ownedDesk = input
	if inputName != "" {
		d.activeName = inputName
	}
	return true
}

func (d *DesktopSync) ActiveName() string {
	return d.activeName
}

func (d *DesktopSync) IsSecureDesktop() bool {
	l := strings.ToLower(d.activeName)
	return l == "winlogon" || l == "screen-saver"
}

var _ = syscall.Errno(0)
