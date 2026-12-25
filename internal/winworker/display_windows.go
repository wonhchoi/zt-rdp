//go:build windows && (amd64 || arm64)

package winworker

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"zt-rdp/internal/protocol"
)

const (
	displayDeviceAttached = 0x00000001
	displayDevicePrimary  = 0x00000004
	enumCurrentSettings   = ^uint32(0) // (DWORD)-1

	dmPelsWidth        = 0x00080000
	dmPelsHeight       = 0x00100000
	dmDisplayFrequency = 0x00400000

	cdsTest              = 0x00000002
	dispChangeSuccessful = 0
)

// Exact 840-byte DISPLAY_DEVICEW.
type displayDeviceW struct {
	CB           uint32
	DeviceName   [32]uint16
	DeviceString [128]uint16
	StateFlags   uint32
	DeviceID     [128]uint16
	DeviceKey    [128]uint16
}

// Exact 220-byte DEVMODEW (display variant).
type devModeW struct {
	DeviceName         [32]uint16
	SpecVersion        uint16
	DriverVersion      uint16
	Size               uint16
	DriverExtra        uint16
	Fields             uint32
	PositionX          int32
	PositionY          int32
	DisplayOrientation uint32
	DisplayFixedOutput uint32
	Color              int16
	Duplex             int16
	YResolution        int16
	TTOption           int16
	Collate            int16
	FormName           [32]uint16
	LogPixels          uint16
	BitsPerPel         uint32
	PelsWidth          uint32
	PelsHeight         uint32
	DisplayFlags       uint32
	DisplayFrequency   uint32
	ICMMethod          uint32
	ICMIntent          uint32
	MediaType          uint32
	DitherType         uint32
	Reserved1          uint32
	Reserved2          uint32
	PanningWidth       uint32
	PanningHeight      uint32
}

var (
	_ [220 - unsafe.Sizeof(devModeW{})]byte
	_ [unsafe.Sizeof(devModeW{}) - 220]byte
	_ [840 - unsafe.Sizeof(displayDeviceW{})]byte
	_ [unsafe.Sizeof(displayDeviceW{}) - 840]byte

	modUser32Disp              = windows.NewLazySystemDLL("user32.dll")
	procEnumDisplayDevicesW    = modUser32Disp.NewProc("EnumDisplayDevicesW")
	procEnumDisplaySettingsExW = modUser32Disp.NewProc("EnumDisplaySettingsExW")
	procChangeDisplaySettingsEx = modUser32Disp.NewProc("ChangeDisplaySettingsExW")
)

func isVirtualDisplayName(s string) bool {
	return strings.Contains(s, "Virtual") ||
		strings.Contains(s, "Idd") ||
		strings.Contains(s, "VDD") ||
		strings.Contains(s, "Indirect")
}

// DisplayManager enumerates monitors, detects Indirect Display Drivers (VDD),
// and applies/restores dynamic resolution matches.
type DisplayManager struct {
	timer        *DisplayRestoreTimer
	overriddenID string
}

func NewDisplayManager(graceMs uint64) *DisplayManager {
	return &DisplayManager{timer: NewDisplayRestoreTimer(graceMs)}
}

func (dm *DisplayManager) Enumerate() []protocol.DisplayInfo {
	var out []protocol.DisplayInfo
	var dd displayDeviceW
	dd.CB = uint32(unsafe.Sizeof(dd))

	for i := uint32(0); ; i++ {
		r, _, _ := procEnumDisplayDevicesW.Call(0, uintptr(i), uintptr(unsafe.Pointer(&dd)), 0)
		if r == 0 {
			break
		}
		if dd.StateFlags&displayDeviceAttached == 0 {
			continue
		}
		var cur devModeW
		cur.Size = uint16(unsafe.Sizeof(cur))
		ok, _, _ := procEnumDisplaySettingsExW.Call(
			uintptr(unsafe.Pointer(&dd.DeviceName[0])),
			uintptr(enumCurrentSettings),
			uintptr(unsafe.Pointer(&cur)),
			0,
		)
		if ok == 0 {
			continue
		}

		name := windows.UTF16ToString(dd.DeviceString[:])
		hz := int(cur.DisplayFrequency)
		if hz <= 0 {
			hz = 60
		}
		entry := protocol.DisplayInfo{
			ID:        windows.UTF16ToString(dd.DeviceName[:]),
			Name:      name,
			X:         int(cur.PositionX),
			Y:         int(cur.PositionY),
			Width:     int(cur.PelsWidth),
			Height:    int(cur.PelsHeight),
			RefreshHz: hz,
			DPI:       96,
			Primary:   (dd.StateFlags & displayDevicePrimary) != 0,
			Virtual:   isVirtualDisplayName(name),
		}

		seen := make(map[protocol.DisplayMode]struct{})
		var mode devModeW
		mode.Size = uint16(unsafe.Sizeof(mode))
		for m := uint32(0); ; m++ {
			ok, _, _ := procEnumDisplaySettingsExW.Call(
				uintptr(unsafe.Pointer(&dd.DeviceName[0])),
				uintptr(m),
				uintptr(unsafe.Pointer(&mode)),
				0,
			)
			if ok == 0 {
				break
			}
			if mode.BitsPerPel < 32 {
				continue
			}
			mhz := int(mode.DisplayFrequency)
			if mhz <= 0 {
				mhz = 60
			}
			pm := protocol.DisplayMode{Width: int(mode.PelsWidth), Height: int(mode.PelsHeight), RefreshHz: mhz}
			if _, dup := seen[pm]; !dup {
				seen[pm] = struct{}{}
				entry.Modes = append(entry.Modes, pm)
				if len(entry.Modes) >= 32 {
					break
				}
			}
		}
		out = append(out, entry)
	}
	return out
}

func (dm *DisplayManager) Find(id string) (protocol.DisplayInfo, winRect, bool) {
	list := dm.Enumerate()
	pick := func(d protocol.DisplayInfo) (protocol.DisplayInfo, winRect, bool) {
		return d, winRect{
			Left:   int32(d.X),
			Top:    int32(d.Y),
			Right:  int32(d.X + d.Width),
			Bottom: int32(d.Y + d.Height),
		}, true
	}
	for _, d := range list {
		if id != "" && d.ID == id {
			return pick(d)
		}
	}
	for _, d := range list {
		if d.Primary {
			return pick(d)
		}
	}
	if len(list) > 0 {
		return pick(list[0])
	}
	return protocol.DisplayInfo{}, winRect{0, 0, getSystemMetric(0), getSystemMetric(1)}, false
}

func (dm *DisplayManager) HasVirtualDisplayDriver() bool {
	var dd displayDeviceW
	dd.CB = uint32(unsafe.Sizeof(dd))
	for i := uint32(0); ; i++ {
		r, _, _ := procEnumDisplayDevicesW.Call(0, uintptr(i), uintptr(unsafe.Pointer(&dd)), 0)
		if r == 0 {
			break
		}
		if isVirtualDisplayName(windows.UTF16ToString(dd.DeviceString[:])) {
			return true
		}
	}
	return false
}

func (dm *DisplayManager) ApplyResolutionMatch(displayID string, targetW, targetH, targetHz int) bool {
	d, _, ok := dm.Find(displayID)
	if !ok {
		return false
	}
	cands := make([]ModeCandidate, len(d.Modes))
	for i, m := range d.Modes {
		cands[i] = ModeCandidate{Width: m.Width, Height: m.Height, RefreshHz: m.RefreshHz}
	}
	idx := SelectBestDisplayMode(cands, targetW, targetH, targetHz)
	if idx < 0 {
		return false
	}
	chosen := cands[idx]
	if chosen.Width == d.Width && chosen.Height == d.Height && chosen.RefreshHz == d.RefreshHz {
		return true
	}
	devPtr, err := windows.UTF16PtrFromString(d.ID)
	if err != nil {
		return false
	}
	var mode devModeW
	mode.Size = uint16(unsafe.Sizeof(mode))
	r, _, _ := procEnumDisplaySettingsExW.Call(uintptr(unsafe.Pointer(devPtr)), uintptr(enumCurrentSettings), uintptr(unsafe.Pointer(&mode)), 0)
	if r == 0 {
		return false
	}
	orig := ModeCandidate{Width: int(mode.PelsWidth), Height: int(mode.PelsHeight), RefreshHz: int(mode.DisplayFrequency)}
	if orig.RefreshHz <= 0 {
		orig.RefreshHz = 60
	}
	mode.PelsWidth = uint32(chosen.Width)
	mode.PelsHeight = uint32(chosen.Height)
	mode.DisplayFrequency = uint32(chosen.RefreshHz)
	mode.Fields = dmPelsWidth | dmPelsHeight | dmDisplayFrequency

	if rc, _, _ := procChangeDisplaySettingsEx.Call(uintptr(unsafe.Pointer(devPtr)), uintptr(unsafe.Pointer(&mode)), 0, cdsTest, 0); int32(rc) != dispChangeSuccessful {
		return false
	}
	if rc, _, _ := procChangeDisplaySettingsEx.Call(uintptr(unsafe.Pointer(devPtr)), uintptr(unsafe.Pointer(&mode)), 0, 0, 0); int32(rc) != dispChangeSuccessful {
		return false
	}
	dm.overriddenID = d.ID
	dm.timer.MarkOverrideActive(orig)
	return true
}

func (dm *DisplayManager) OnDisconnect(nowMs uint64) { dm.timer.OnDisconnect(nowMs) }
func (dm *DisplayManager) OnReconnect()              { dm.timer.OnReconnect() }

func (dm *DisplayManager) TickRestore(nowMs uint64) {
	if dm.timer.ShouldRestore(nowMs) {
		dm.RestoreNow()
	}
}

func (dm *DisplayManager) RestoreNow() {
	if !dm.timer.HasOverride() || dm.overriddenID == "" {
		return
	}
	orig := dm.timer.OriginalMode()
	if devPtr, err := windows.UTF16PtrFromString(dm.overriddenID); err == nil {
		var mode devModeW
		mode.Size = uint16(unsafe.Sizeof(mode))
		if r, _, _ := procEnumDisplaySettingsExW.Call(uintptr(unsafe.Pointer(devPtr)), uintptr(enumCurrentSettings), uintptr(unsafe.Pointer(&mode)), 0); r != 0 {
			mode.PelsWidth = uint32(orig.Width)
			mode.PelsHeight = uint32(orig.Height)
			mode.DisplayFrequency = uint32(orig.RefreshHz)
			mode.Fields = dmPelsWidth | dmPelsHeight | dmDisplayFrequency
			_, _, _ = procChangeDisplaySettingsEx.Call(uintptr(unsafe.Pointer(devPtr)), uintptr(unsafe.Pointer(&mode)), 0, 0, 0)
		}
	}
	dm.timer.ClearOverride()
	dm.overriddenID = ""
}
