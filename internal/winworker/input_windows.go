//go:build windows && (amd64 || arm64)

package winworker

import (
	"encoding/binary"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"zt-rdp/internal/protocol"
)

const (
	inputMouse    = 0
	inputKeyboard = 1

	mouseEventMove        = 0x0001
	mouseEventLeftDown    = 0x0002
	mouseEventLeftUp      = 0x0004
	mouseEventRightDown   = 0x0008
	mouseEventRightUp     = 0x0010
	mouseEventMiddleDown  = 0x0020
	mouseEventMiddleUp    = 0x0040
	mouseEventXDown       = 0x0080
	mouseEventXUp         = 0x0100
	mouseEventWheel       = 0x0800
	mouseEventHWheel      = 0x1000
	mouseEventVirtualDesk = 0x4000
	mouseEventAbsolute    = 0x8000

	xButton1 = 0x0001
	xButton2 = 0x0002

	keyEventExtendedKey = 0x0001
	keyEventKeyUp       = 0x0002
	keyEventScancode    = 0x0008

	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCXVirtualScreen = 78
	smCYVirtualScreen = 79
)

// Exact 40-byte Win64 INPUT struct.
type winInput struct {
	Type uint32
	_    uint32
	Data [32]byte
}

var (
	_ [40 - unsafe.Sizeof(winInput{})]byte
	_ [unsafe.Sizeof(winInput{}) - 40]byte

	modUser32Input       = windows.NewLazySystemDLL("user32.dll")
	procSendInput        = modUser32Input.NewProc("SendInput")
	procGetSystemMetrics = modUser32Input.NewProc("GetSystemMetrics")
)

func getSystemMetric(idx int) int32 {
	r, _, _ := procGetSystemMetrics.Call(uintptr(idx))
	return int32(r)
}

func makeMouseInput(dx, dy int32, mouseData, flags uint32) winInput {
	var in winInput
	in.Type = inputMouse
	binary.LittleEndian.PutUint32(in.Data[0:4], uint32(dx))
	binary.LittleEndian.PutUint32(in.Data[4:8], uint32(dy))
	binary.LittleEndian.PutUint32(in.Data[8:12], mouseData)
	binary.LittleEndian.PutUint32(in.Data[12:16], flags)
	return in
}

func makeKeyInput(scan uint16, flags uint32) winInput {
	var in winInput
	in.Type = inputKeyboard
	// wVk=0 at [0:2], wScan at [2:4], dwFlags at [4:8]
	binary.LittleEndian.PutUint16(in.Data[2:4], scan)
	binary.LittleEndian.PutUint32(in.Data[4:8], flags)
	return in
}

func sendOneInput(in winInput) {
	_, _, _ = procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
}

type winRect struct {
	Left, Top, Right, Bottom int32
}

// InputInjector sends Win32 mouse and scancode keyboard input mapped to the active monitor.
type InputInjector struct {
	mu      sync.Mutex
	bounds  winRect
	pressed map[string]struct{}
}

func NewInputInjector() *InputInjector {
	return &InputInjector{
		bounds:  winRect{0, 0, 1920, 1080},
		pressed: make(map[string]struct{}),
	}
}

func (inj *InputInjector) SetDisplayBounds(r winRect) {
	inj.mu.Lock()
	inj.bounds = r
	inj.mu.Unlock()
}

func (inj *InputInjector) mapXY(normX, normY uint16) (int32, int32) {
	inj.mu.Lock()
	b := inj.bounds
	inj.mu.Unlock()

	vx := float64(getSystemMetric(smXVirtualScreen))
	vy := float64(getSystemMetric(smYVirtualScreen))
	vw := float64(getSystemMetric(smCXVirtualScreen))
	vh := float64(getSystemMetric(smCYVirtualScreen))
	if vw < 2 {
		vw = 2
	}
	if vh < 2 {
		vh = 2
	}
	px := float64(b.Left) + (float64(normX)/65535.0)*float64(b.Right-b.Left-1)
	py := float64(b.Top) + (float64(normY)/65535.0)*float64(b.Bottom-b.Top-1)
	return int32(((px - vx) * 65535.0) / (vw - 1)), int32(((py - vy) * 65535.0) / (vh - 1))
}

func (inj *InputInjector) MouseMove(m protocol.MouseMove) {
	dx, dy := inj.mapXY(m.X, m.Y)
	sendOneInput(makeMouseInput(dx, dy, 0, mouseEventMove|mouseEventAbsolute|mouseEventVirtualDesk))
}

func (inj *InputInjector) MouseButton(m protocol.MouseButton) {
	var flag, data uint32
	switch m.Button {
	case 0:
		if m.Down {
			flag = mouseEventLeftDown
		} else {
			flag = mouseEventLeftUp
		}
	case 1:
		if m.Down {
			flag = mouseEventMiddleDown
		} else {
			flag = mouseEventMiddleUp
		}
	case 2:
		if m.Down {
			flag = mouseEventRightDown
		} else {
			flag = mouseEventRightUp
		}
	case 3:
		if m.Down {
			flag = mouseEventXDown
		} else {
			flag = mouseEventXUp
		}
		data = xButton1
	case 4:
		if m.Down {
			flag = mouseEventXDown
		} else {
			flag = mouseEventXUp
		}
		data = xButton2
	default:
		return
	}
	dx, dy := inj.mapXY(m.X, m.Y)
	sendOneInput(makeMouseInput(dx, dy, data, mouseEventMove|mouseEventAbsolute|mouseEventVirtualDesk|flag))
}

func (inj *InputInjector) MouseWheel(m protocol.MouseWheel) {
	if m.DY != 0 {
		sendOneInput(makeMouseInput(0, 0, uint32(int32(m.DY)), mouseEventWheel))
	}
	if m.DX != 0 {
		sendOneInput(makeMouseInput(0, 0, uint32(int32(m.DX)), mouseEventHWheel))
	}
}

func (inj *InputInjector) KeyEvent(k protocol.KeyEvent) {
	sc, ok := MapW3CCodeToScancode(k.Code)
	if !ok {
		return
	}
	var flags uint32 = keyEventScancode
	if sc.Extended {
		flags |= keyEventExtendedKey
	}
	if !k.Down {
		flags |= keyEventKeyUp
	}
	sendOneInput(makeKeyInput(sc.Scancode, flags))

	inj.mu.Lock()
	if k.Down {
		inj.pressed[k.Code] = struct{}{}
	} else {
		delete(inj.pressed, k.Code)
	}
	inj.mu.Unlock()
}

func (inj *InputInjector) ReleaseAllKeys() {
	inj.mu.Lock()
	codes := make([]string, 0, len(inj.pressed))
	for c := range inj.pressed {
		codes = append(codes, c)
	}
	clear(inj.pressed)
	inj.mu.Unlock()

	for _, c := range codes {
		sc, ok := MapW3CCodeToScancode(c)
		if !ok {
			continue
		}
		var flags uint32 = keyEventScancode | keyEventKeyUp
		if sc.Extended {
			flags |= keyEventExtendedKey
		}
		sendOneInput(makeKeyInput(sc.Scancode, flags))
	}
}
