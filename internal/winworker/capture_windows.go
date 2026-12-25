//go:build windows && (amd64 || arm64)

package winworker

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	d3dDriverTypeHardware = 1
	d3dDriverTypeWarp     = 5
	d3d11SDKVersion       = 7
	d3d11CreateBGRA       = 0x20
	d3d11CreateVideo      = 0x800
	d3d11UsageStaging     = 3
	d3d11CPUAccessRead    = 0x20000
	d3d11MapRead          = 1

	dxgiErrorWaitTimeout     = 0x887A0027
	dxgiErrorAccessLost      = 0x887A0026
	dxgiErrorAccessDenied    = 0x887A002B
	dxgiErrorNotFound        = 0x887A0002
	dxgiErrorSessionDisconn  = 0x887A0028

	srccopy    = 0x00CC0020
	captureBlt = 0x40000000
	dibRGB     = 0
)

type d3d11Texture2DDesc struct {
	Width          uint32
	Height         uint32
	MipLevels      uint32
	ArraySize      uint32
	Format         uint32
	SampleCount    uint32
	SampleQuality  uint32
	Usage          uint32
	BindFlags      uint32
	CPUAccessFlags uint32
	MiscFlags      uint32
}

type d3d11MappedSubresource struct {
	Data       uintptr
	RowPitch   uint32
	DepthPitch uint32
}

type dxgiOutputDesc struct {
	DeviceName         [32]uint16
	DesktopCoordinates winRect
	AttachedToDesktop  int32
	Rotation           uint32
	Monitor            uintptr
}

type dxgiOutDuplFrameInfo struct {
	LastPresentTime           int64
	LastMouseUpdateTime       int64
	AccumulatedFrames         uint32
	RectsCoalesced            int32
	ProtectedContentMaskedOut int32
	PointerPositionX          int32
	PointerPositionY          int32
	PointerPositionVisible    int32
	TotalMetadataBufferSize   uint32
	PointerShapeBufferSize    uint32
}

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

var (
	modD3D11              = windows.NewLazySystemDLL("d3d11.dll")
	modGDI32              = windows.NewLazySystemDLL("gdi32.dll")
	modUser32Cap          = windows.NewLazySystemDLL("user32.dll")
	procD3D11CreateDevice = modD3D11.NewProc("D3D11CreateDevice")
	procGetDC             = modUser32Cap.NewProc("GetDC")
	procReleaseDC         = modUser32Cap.NewProc("ReleaseDC")
	procCreateCompatDC    = modGDI32.NewProc("CreateCompatibleDC")
	procDeleteDC          = modGDI32.NewProc("DeleteDC")
	procCreateDIBSection  = modGDI32.NewProc("CreateDIBSection")
	procSelectObject      = modGDI32.NewProc("SelectObject")
	procDeleteObject      = modGDI32.NewProc("DeleteObject")
	procBitBlt            = modGDI32.NewProc("BitBlt")
)

// ScreenCapture captures a monitor via DXGI 1.2 Desktop Duplication (pure COM vtables)
// with automatic GDI BitBlt fallback on Winlogon/UAC secure desktops or headless adapters.
type ScreenCapture struct {
	device   uintptr
	ctx      uintptr
	dupl     uintptr
	staging  uintptr
	stagingW uint32
	stagingH uint32
	bounds   winRect
	width    int
	height   int
	usingGDI bool
	buf      []byte
}

func (c *ScreenCapture) Width() int     { return c.width }
func (c *ScreenCapture) Height() int    { return c.height }
func (c *ScreenCapture) Mode() string {
	if c.usingGDI {
		return "gdi_bitblt"
	}
	return "dxgi_dupl"
}

func (c *ScreenCapture) Release() {
	comRelease(c.staging)
	comRelease(c.dupl)
	comRelease(c.ctx)
	comRelease(c.device)
	c.staging, c.dupl, c.ctx, c.device = 0, 0, 0, 0
	c.stagingW, c.stagingH = 0, 0
}

func (c *ScreenCapture) Init(displayID string, dm *DisplayManager) bool {
	c.Release()
	if _, r, ok := dm.Find(displayID); ok {
		c.bounds = r
	} else {
		c.bounds = winRect{0, 0, 1920, 1080}
	}
	c.width = int(c.bounds.Right - c.bounds.Left)
	c.height = int(c.bounds.Bottom - c.bounds.Top)
	if c.width <= 0 || c.height <= 0 {
		c.width, c.height = 1920, 1080
	}

	levels := [2]uint32{0xb100, 0xb000} // D3D_FEATURE_LEVEL_11_1, 11_0
	var chosen uint32
	hr, _, _ := procD3D11CreateDevice.Call(
		0, d3dDriverTypeHardware, 0, d3d11CreateBGRA|d3d11CreateVideo,
		uintptr(unsafe.Pointer(&levels[0])), 2, d3d11SDKVersion,
		uintptr(unsafe.Pointer(&c.device)), uintptr(unsafe.Pointer(&chosen)), uintptr(unsafe.Pointer(&c.ctx)),
	)
	if int32(hr) < 0 {
		hr, _, _ = procD3D11CreateDevice.Call(
			0, d3dDriverTypeWarp, 0, d3d11CreateBGRA,
			uintptr(unsafe.Pointer(&levels[0])), 2, d3d11SDKVersion,
			uintptr(unsafe.Pointer(&c.device)), uintptr(unsafe.Pointer(&chosen)), uintptr(unsafe.Pointer(&c.ctx)),
		)
		if int32(hr) < 0 {
			c.usingGDI = true
			return true
		}
	}

	if mt, err := comQueryInterface(c.device, &iidID3D10Multithread); err == nil {
		comCall(mt, 5, 1) // SetMultithreadProtected(TRUE)
		comRelease(mt)
	}

	if c.initDuplication(displayID) {
		c.usingGDI = false
	} else {
		c.usingGDI = true
	}
	return true
}

func (c *ScreenCapture) initDuplication(displayID string) bool {
	dxgiDev, err := comQueryInterface(c.device, &iidIDXGIDevice)
	if err != nil {
		return false
	}
	defer comRelease(dxgiDev)

	var adapter uintptr
	if err := hrErr(comCall(dxgiDev, 7, uintptr(unsafe.Pointer(&adapter))), "GetAdapter"); err != nil {
		return false
	}
	defer comRelease(adapter)

	var matched uintptr
	for i := uint32(0); ; i++ {
		var out uintptr
		hr := comCall(adapter, 7, uintptr(i), uintptr(unsafe.Pointer(&out))) // EnumOutputs
		if uint32(hr) == dxgiErrorNotFound || int32(hr) < 0 {
			break
		}
		var desc dxgiOutputDesc
		if int32(comCall(out, 7, uintptr(unsafe.Pointer(&desc)))) < 0 { // GetDesc
			comRelease(out)
			continue
		}
		name := windows.UTF16ToString(desc.DeviceName[:])
		if displayID != "" && name == displayID {
			if matched != 0 {
				comRelease(matched)
			}
			matched = out
			c.bounds = desc.DesktopCoordinates
			break
		}
		if displayID == "" && matched == 0 {
			matched = out
			c.bounds = desc.DesktopCoordinates
			continue
		}
		comRelease(out)
	}
	if matched == 0 {
		return false
	}
	defer comRelease(matched)

	c.width = int(c.bounds.Right - c.bounds.Left)
	c.height = int(c.bounds.Bottom - c.bounds.Top)

	out1, err := comQueryInterface(matched, &iidIDXGIOutput1)
	if err != nil {
		return false
	}
	defer comRelease(out1)

	if err := hrErr(comCall(out1, 22, c.device, uintptr(unsafe.Pointer(&c.dupl))), "DuplicateOutput"); err != nil {
		c.dupl = 0
		return false
	}
	return true
}

func (c *ScreenCapture) Acquire(timeoutMs uint32, preferGDI bool) (bgra []byte, stride, w, h int, needReinit, ok bool) {
	if preferGDI || c.dupl == 0 || c.device == 0 || c.ctx == 0 {
		c.usingGDI = true
		return c.acquireGDI()
	}

	var info dxgiOutDuplFrameInfo
	var res uintptr
	hr := comCall(c.dupl, 8, uintptr(timeoutMs), uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&res))) // AcquireNextFrame
	code := uint32(hr)
	if code == dxgiErrorWaitTimeout {
		return nil, 0, 0, 0, false, false
	}
	if code == dxgiErrorAccessDenied {
		comRelease(c.dupl)
		c.dupl = 0
		c.usingGDI = true
		b, s, gw, gh, _, gok := c.acquireGDI()
		return b, s, gw, gh, true, gok
	}
	if code == dxgiErrorAccessLost || code == dxgiErrorSessionDisconn || int32(hr) < 0 || res == 0 {
		comRelease(c.dupl)
		c.dupl = 0
		return nil, 0, 0, 0, true, false
	}
	defer comRelease(res)
	defer comCall(c.dupl, 14) // ReleaseFrame

	tex, err := comQueryInterface(res, &iidID3D11Texture2D)
	if err != nil {
		return nil, 0, 0, 0, true, false
	}
	defer comRelease(tex)

	var desc d3d11Texture2DDesc
	comCall(tex, 10, uintptr(unsafe.Pointer(&desc))) // GetDesc

	if c.staging == 0 || c.stagingW != desc.Width || c.stagingH != desc.Height {
		comRelease(c.staging)
		c.staging = 0
		sdesc := desc
		sdesc.Usage = d3d11UsageStaging
		sdesc.BindFlags = 0
		sdesc.CPUAccessFlags = d3d11CPUAccessRead
		sdesc.MiscFlags = 0
		if err := hrErr(comCall(c.device, 5, uintptr(unsafe.Pointer(&sdesc)), 0, uintptr(unsafe.Pointer(&c.staging))), "CreateTexture2D"); err != nil {
			return nil, 0, 0, 0, true, false
		}
		c.stagingW = desc.Width
		c.stagingH = desc.Height
	}

	comCall(c.ctx, 47, c.staging, tex) // CopyResource
	var mapped d3d11MappedSubresource
	if err := hrErr(comCall(c.ctx, 14, c.staging, 0, d3d11MapRead, 0, uintptr(unsafe.Pointer(&mapped))), "Map"); err != nil {
		return nil, 0, 0, 0, false, false
	}
	defer comCall(c.ctx, 15, c.staging, 0) // Unmap

	need := int(mapped.RowPitch) * int(desc.Height)
	if cap(c.buf) < need {
		c.buf = make([]byte, need)
	}
	c.buf = c.buf[:need]
	src := unsafe.Slice((*byte)(cPtr(mapped.Data)), need)
	copy(c.buf, src)
	return c.buf, int(mapped.RowPitch), int(desc.Width), int(desc.Height), false, true
}

func (c *ScreenCapture) acquireGDI() (bgra []byte, stride, w, h int, needReinit, ok bool) {
	if c.width <= 0 || c.height <= 0 {
		return nil, 0, 0, 0, false, false
	}
	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		return nil, 0, 0, 0, false, false
	}
	defer procReleaseDC.Call(0, screenDC)

	memDC, _, _ := procCreateCompatDC.Call(screenDC)
	if memDC == 0 {
		return nil, 0, 0, 0, false, false
	}
	defer procDeleteDC.Call(memDC)

	bih := bitmapInfoHeader{
		Size:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		Width:       int32(c.width),
		Height:      -int32(c.height), // top-down
		Planes:      1,
		BitCount:    32,
		Compression: 0, // BI_RGB
	}
	var bits uintptr
	bmp, _, _ := procCreateDIBSection.Call(memDC, uintptr(unsafe.Pointer(&bih)), dibRGB, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 || bits == 0 {
		if bmp != 0 {
			procDeleteObject.Call(bmp)
		}
		return nil, 0, 0, 0, false, false
	}
	defer procDeleteObject.Call(bmp)

	old, _, _ := procSelectObject.Call(memDC, bmp)
	ret, _, _ := procBitBlt.Call(
		memDC, 0, 0, uintptr(c.width), uintptr(c.height),
		screenDC, uintptr(c.bounds.Left), uintptr(c.bounds.Top), srccopy|captureBlt,
	)
	procSelectObject.Call(memDC, old)
	if ret == 0 {
		return nil, 0, 0, 0, false, false
	}

	stride = c.width * 4
	need := stride * c.height
	if cap(c.buf) < need {
		c.buf = make([]byte, need)
	}
	c.buf = c.buf[:need]
	copy(c.buf, unsafe.Slice((*byte)(cPtr(bits)), need))
	return c.buf, stride, c.width, c.height, false, true
}
