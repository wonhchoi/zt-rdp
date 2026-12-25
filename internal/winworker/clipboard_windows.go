//go:build windows && (amd64 || arm64)

package winworker

import (
	"runtime"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"zt-rdp/internal/protocol"
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	modUser32Clip                  = windows.NewLazySystemDLL("user32.dll")
	modKernel32Clip                = windows.NewLazySystemDLL("kernel32.dll")
	procOpenClipboard              = modUser32Clip.NewProc("OpenClipboard")
	procCloseClipboard             = modUser32Clip.NewProc("CloseClipboard")
	procEmptyClipboard             = modUser32Clip.NewProc("EmptyClipboard")
	procGetClipboardData           = modUser32Clip.NewProc("GetClipboardData")
	procSetClipboardData           = modUser32Clip.NewProc("SetClipboardData")
	procIsClipboardFormatAvailable = modUser32Clip.NewProc("IsClipboardFormatAvailable")
	procGetClipboardSequenceNumber = modUser32Clip.NewProc("GetClipboardSequenceNumber")
	procGlobalAlloc                = modKernel32Clip.NewProc("GlobalAlloc")
	procGlobalFree                 = modKernel32Clip.NewProc("GlobalFree")
	procGlobalLock                 = modKernel32Clip.NewProc("GlobalLock")
	procGlobalUnlock               = modKernel32Clip.NewProc("GlobalUnlock")
	procGlobalSize                 = modKernel32Clip.NewProc("GlobalSize")
)

func clipSeqNum() uint32 {
	r, _, _ := procGetClipboardSequenceNumber.Call()
	return uint32(r)
}

func readClipboardUTF8() string {
	avail, _, _ := procIsClipboardFormatAvailable.Call(cfUnicodeText)
	if avail == 0 {
		return ""
	}
	ok, _, _ := procOpenClipboard.Call(0)
	if ok == 0 {
		return ""
	}
	defer procCloseClipboard.Call()

	h, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return ""
	}
	sz, _, _ := procGlobalSize.Call(h)
	if sz < 2 {
		return ""
	}
	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		return ""
	}
	defer procGlobalUnlock.Call(h)

	// Bound scan to the smaller of MaxClipboardBytes and the actual GlobalAlloc size.
	maxUnits := protocol.MaxClipboardBytes / 2
	if allocUnits := int(sz / 2); allocUnits < maxUnits {
		maxUnits = allocUnits
	}
	u16 := unsafe.Slice((*uint16)(cPtr(ptr)), maxUnits)
	n := 0
	for n < maxUnits && u16[n] != 0 {
		n++
	}
	return windows.UTF16ToString(u16[:n])
}

// ClipboardSync polls CF_UNICODETEXT sequence changes and writes remote text
// with a sequence-number guard so remote updates are never echoed back.
type ClipboardSync struct {
	onChange    func(string)
	suppressSeq atomic.Uint32
	lastSeq     uint32
	stopCh      chan struct{}
	doneCh      chan struct{}
}

func NewClipboardSync(onChange func(string)) *ClipboardSync {
	return &ClipboardSync{
		onChange: onChange,
		lastSeq:  clipSeqNum(),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
}

func (c *ClipboardSync) Start() {
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(c.doneCh)

		desk := NewDesktopSync()
		defer desk.Close()
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-c.stopCh:
				return
			case <-ticker.C:
				desk.Sync()
				if desk.IsSecureDesktop() {
					continue
				}
				seq := clipSeqNum()
				if seq == c.lastSeq {
					continue
				}
				c.lastSeq = seq
				if seq == c.suppressSeq.Load() {
					continue
				}
				txt := readClipboardUTF8()
				if len(txt) > 0 && len(txt) <= protocol.MaxClipboardBytes && c.onChange != nil {
					c.onChange(txt)
				}
			}
		}
	}()
}

func (c *ClipboardSync) Stop() {
	select {
	case <-c.stopCh:
	default:
		close(c.stopCh)
	}
	<-c.doneCh
}

func (c *ClipboardSync) SetText(utf8 string) bool {
	u16, err := windows.UTF16FromString(utf8)
	if err != nil {
		return false
	}
	ok, _, _ := procOpenClipboard.Call(0)
	if ok == 0 {
		return false
	}
	defer procCloseClipboard.Call()

	procEmptyClipboard.Call()
	byteLen := uintptr(len(u16) * 2)
	h, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if h == 0 {
		return false
	}
	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		procGlobalFree.Call(h)
		return false
	}
	dst := unsafe.Slice((*uint16)(cPtr(ptr)), len(u16))
	copy(dst, u16)
	procGlobalUnlock.Call(h)

	res, _, _ := procSetClipboardData.Call(cfUnicodeText, h)
	if res == 0 {
		procGlobalFree.Call(h)
		return false
	}
	c.suppressSeq.Store(clipSeqNum())
	return true
}
