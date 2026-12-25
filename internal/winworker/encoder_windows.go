//go:build windows && (amd64 || arm64)

package winworker

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	mfVersion        = 0x00020070 // MF_VERSION (Win7+)
	mfStartupNoSock  = 0x1
	mftEnumFlagSync  = 0x00000001
	mftEnumFlagAsync = 0x00000002
	mftEnumFlagHW    = 0x00000004
	mftEnumFlagSort  = 0x00000040

	mftMsgFlush       = 0x00000000
	mftMsgNotifyBegin = 0x10000000
	mftMsgNotifyEnd   = 0x10000001
	mftMsgNotifyStart = 0x10000003

	mfETransformNeedMoreInput = 0xC00D6D72
	mfOutputProvidesSamples   = 0x00000100
	mfInterlaceProgressive    = 2
	rateControlCBR            = 0
	meTransformNeedInput      = 601
	meTransformHaveOutput     = 602
	mfEventFlagNoWait         = 0x00000001
	mfENoEventsAvailable      = 0xC00D3E8C
)

type mftRegisterTypeInfo struct {
	MajorType windows.GUID
	Subtype   windows.GUID
}

type mftOutputStreamInfo struct {
	Flags     uint32
	Size      uint32
	Alignment uint32
}

type mftOutputDataBuffer struct {
	StreamID uint32
	Sample   uintptr
	Status   uint32
	Events   uintptr
}

var (
	modOle32                  = windows.NewLazySystemDLL("ole32.dll")
	modMFPlat                 = windows.NewLazySystemDLL("mfplat.dll")
	procCoInitializeEx        = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize        = modOle32.NewProc("CoUninitialize")
	procCoTaskMemFree         = modOle32.NewProc("CoTaskMemFree")
	procMFStartup             = modMFPlat.NewProc("MFStartup")
	procMFShutdown            = modMFPlat.NewProc("MFShutdown")
	procMFTEnumEx             = modMFPlat.NewProc("MFTEnumEx")
	procMFCreateMediaType     = modMFPlat.NewProc("MFCreateMediaType")
	procMFCreateMemoryBuffer  = modMFPlat.NewProc("MFCreateMemoryBuffer")
	procMFCreateSample        = modMFPlat.NewProc("MFCreateSample")
)

// EncodedUnit is a single Annex-B encoded video frame.
type EncodedUnit struct {
	Data        []byte
	Keyframe    bool
	TimestampUs uint64
}

// VideoEncoder wraps Windows Media Foundation MFT encoders (pure COM vtables, zero cgo)
// with hardware HEVC -> hardware H.264 -> software H.264 fallback.
type VideoEncoder struct {
	mft        uintptr
	codecAPI   uintptr
	eventGen   uintptr
	psCache    *ParameterSetCache
	isHEVC         bool
	isHardware     bool
	isAsync         bool
	needInputCount  int
	haveOutputCount int
	stopCheck       func() bool
	mfStarted       bool
	coInit         bool
	name       string
	width      uint32
	height     uint32
	fps        uint32
	bitrateBps uint32
}

func (e *VideoEncoder) IsHEVC() bool     { return e.isHEVC }
func (e *VideoEncoder) IsHardware() bool { return e.isHardware }
func (e *VideoEncoder) Name() string     { return e.name }
func (e *VideoEncoder) Width() uint32    { return e.width }
func (e *VideoEncoder) Height() uint32   { return e.height }
func (e *VideoEncoder) FPS() uint32      { return e.fps }
func (e *VideoEncoder) CodecString() string {
	if e.psCache == nil {
		return "avc1.42E01F"
	}
	return e.psCache.WebCodecsString()
}
func (e *VideoEncoder) ExtraData() []byte {
	if e.psCache == nil {
		return nil
	}
	return e.psCache.ExtraData()
}

func (e *VideoEncoder) SetStopCheck(fn func() bool) { e.stopCheck = fn }

func (e *VideoEncoder) Release() {
	if e.mft != 0 {
		comCall(e.mft, 23, mftMsgFlush, 0)     // ProcessMessage
		comCall(e.mft, 23, mftMsgNotifyEnd, 0) // MFT_MESSAGE_NOTIFY_END_OF_STREAM
	}
	comRelease(e.eventGen)
	comRelease(e.codecAPI)
	comRelease(e.mft)
	e.eventGen, e.codecAPI, e.mft = 0, 0, 0
	e.needInputCount = 0
	e.haveOutputCount = 0
	e.isAsync = false
	if e.mfStarted {
		_, _, _ = procMFShutdown.Call()
		e.mfStarted = false
	}
	if e.coInit {
		_, _, _ = procCoUninitialize.Call()
		e.coInit = false
	}
}

func (e *VideoEncoder) Init(width, height, fps, bitrateBps uint32, preferHEVC bool) error {
	e.Release()
	e.width = width &^ 1
	e.height = height &^ 1
	if fps == 0 {
		fps = 60
	}
	if bitrateBps == 0 {
		bitrateBps = 12_000_000
	}
	e.fps = fps
	e.bitrateBps = bitrateBps

	if hr, _, _ := procCoInitializeEx.Call(0, 0); int32(hr) >= 0 { // COINIT_MULTITHREADED
		e.coInit = true
	}
	if hr, _, _ := procMFStartup.Call(mfVersion, mfStartupNoSock); int32(hr) < 0 {
		return fmt.Errorf("MFStartup failed: 0x%08X", uint32(hr))
	}
	e.mfStarted = true

	type candidate struct {
		subtype windows.GUID
		hevc    bool
		hw      bool
		label   string
	}
	order := []candidate{
		{mfVideoFormatH264, false, true, "h264_mf_hardware"},
		{mfVideoFormatH264, false, false, "h264_mf_software"},
	}
	if preferHEVC {
		order = append([]candidate{{mfVideoFormatHEVC, true, true, "hevc_mf_hardware"}}, order...)
	}

	for _, c := range order {
		e.isHEVC = c.hevc
		e.isHardware = c.hw
		e.psCache = NewParameterSetCache(c.hevc)
		if e.tryCreateMFT(c.subtype, c.hw) && e.configureMFT(c.subtype) {
			e.name = c.label
			return nil
		}
		comRelease(e.eventGen)
		comRelease(e.codecAPI)
		comRelease(e.mft)
		e.eventGen, e.codecAPI, e.mft = 0, 0, 0
		e.needInputCount = 0
		e.haveOutputCount = 0
		e.isAsync = false
	}
	return fmt.Errorf("no usable Media Foundation video encoder found")
}

func (e *VideoEncoder) tryCreateMFT(subtype windows.GUID, hardware bool) bool {
	outInfo := mftRegisterTypeInfo{MajorType: mfMediaTypeVideo, Subtype: subtype}
	flags := uint32(mftEnumFlagSync | mftEnumFlagSort)
	if hardware {
		flags = mftEnumFlagHW | mftEnumFlagAsync | mftEnumFlagSync | mftEnumFlagSort
	}

	var activates uintptr
	var count uint32
	// Per Win64 ABI, GUID (>8 bytes) is passed by pointer.
	hr, _, _ := procMFTEnumEx.Call(
		uintptr(unsafe.Pointer(&mftCategoryVideoEncoder)),
		uintptr(flags),
		0,
		uintptr(unsafe.Pointer(&outInfo)),
		uintptr(unsafe.Pointer(&activates)),
		uintptr(unsafe.Pointer(&count)),
	)
	if int32(hr) < 0 || count == 0 || activates == 0 {
		if activates != 0 {
			procCoTaskMemFree.Call(activates)
		}
		return false
	}
	defer procCoTaskMemFree.Call(activates)

	ptrs := unsafe.Slice((*uintptr)(cPtr(activates)), count)
	found := false
	for _, act := range ptrs {
		if !found && act != 0 {
			var obj uintptr
			// IMFActivate::ActivateObject = slot 33
			if int32(comCall(act, 33, uintptr(unsafe.Pointer(&iidIMFTransform)), uintptr(unsafe.Pointer(&obj)))) >= 0 && obj != 0 {
				e.mft = obj
				e.codecAPI, _ = comQueryInterface(obj, &iidICodecAPI)
				e.unlockIfAsync()
				found = true
			}
		}
		comRelease(act)
	}
	return found
}

func (e *VideoEncoder) unlockIfAsync() {
	var attrs uintptr
	if int32(comCall(e.mft, 8, uintptr(unsafe.Pointer(&attrs)))) < 0 || attrs == 0 { // GetAttributes
		return
	}
	defer comRelease(attrs)

	var asyncVal uint32
	// IMFAttributes::GetUINT32 = slot 7
	if int32(comCall(attrs, 7, uintptr(unsafe.Pointer(&mfTransformAsync)), uintptr(unsafe.Pointer(&asyncVal)))) >= 0 && asyncVal != 0 {
		// IMFAttributes::SetUINT32 = slot 21
		comCall(attrs, 21, uintptr(unsafe.Pointer(&mfTransformAsyncUnlock)), 1)
		e.eventGen, _ = comQueryInterface(e.mft, &iidIMFMediaEventGenerator)
		e.isAsync = e.eventGen != 0
	}
}

func setMediaTypeGUID(mt uintptr, key, val *windows.GUID) error {
	// IMFAttributes::SetGUID = slot 24
	return hrErr(comCall(mt, 24, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(val))), "SetGUID")
}

func setMediaTypeUINT32(mt uintptr, key *windows.GUID, val uint32) error {
	return hrErr(comCall(mt, 21, uintptr(unsafe.Pointer(key)), uintptr(val)), "SetUINT32")
}

func setMediaTypeUINT64(mt uintptr, key *windows.GUID, hi, lo uint32) error {
	packed := (uint64(hi) << 32) | uint64(lo)
	// IMFAttributes::SetUINT64 = slot 22
	return hrErr(comCall(mt, 22, uintptr(unsafe.Pointer(key)), uintptr(packed)), "SetUINT64")
}

func (e *VideoEncoder) configureMFT(subtype windows.GUID) bool {
	if e.codecAPI != 0 {
		vBool := makeVariantBool(true)
		comCall(e.codecAPI, 9, uintptr(unsafe.Pointer(&codecAPIAVLowLatencyMode)), uintptr(unsafe.Pointer(&vBool)))
		vRC := makeVariantUI4(rateControlCBR)
		comCall(e.codecAPI, 9, uintptr(unsafe.Pointer(&codecAPIAVEncCommonRateControlMode)), uintptr(unsafe.Pointer(&vRC)))
		vBR := makeVariantUI4(e.bitrateBps)
		comCall(e.codecAPI, 9, uintptr(unsafe.Pointer(&codecAPIAVEncCommonMeanBitRate)), uintptr(unsafe.Pointer(&vBR)))
		vGOP := makeVariantUI4(e.fps * 2)
		comCall(e.codecAPI, 9, uintptr(unsafe.Pointer(&codecAPIAVEncMPVGOPSize)), uintptr(unsafe.Pointer(&vGOP)))
	}

	var outMT uintptr
	if hr, _, _ := procMFCreateMediaType.Call(uintptr(unsafe.Pointer(&outMT))); int32(hr) < 0 || outMT == 0 {
		return false
	}
	defer comRelease(outMT)
	_ = setMediaTypeGUID(outMT, &mfMTMajorType, &mfMediaTypeVideo)
	_ = setMediaTypeGUID(outMT, &mfMTSubtype, &subtype)
	_ = setMediaTypeUINT32(outMT, &mfMTAvgBitrate, e.bitrateBps)
	_ = setMediaTypeUINT64(outMT, &mfMTFrameSize, e.width, e.height)
	_ = setMediaTypeUINT64(outMT, &mfMTFrameRate, e.fps, 1)
	_ = setMediaTypeUINT32(outMT, &mfMTInterlaceMode, mfInterlaceProgressive)
	if int32(comCall(e.mft, 16, 0, outMT, 0)) < 0 { // SetOutputType
		return false
	}

	var inMT uintptr
	if hr, _, _ := procMFCreateMediaType.Call(uintptr(unsafe.Pointer(&inMT))); int32(hr) < 0 || inMT == 0 {
		return false
	}
	defer comRelease(inMT)
	_ = setMediaTypeGUID(inMT, &mfMTMajorType, &mfMediaTypeVideo)
	_ = setMediaTypeGUID(inMT, &mfMTSubtype, &mfVideoFormatNV12)
	_ = setMediaTypeUINT64(inMT, &mfMTFrameSize, e.width, e.height)
	_ = setMediaTypeUINT64(inMT, &mfMTFrameRate, e.fps, 1)
	_ = setMediaTypeUINT32(inMT, &mfMTInterlaceMode, mfInterlaceProgressive)
	if int32(comCall(e.mft, 15, 0, inMT, 0)) < 0 { // SetInputType
		return false
	}

	comCall(e.mft, 23, mftMsgNotifyBegin, 0)
	comCall(e.mft, 23, mftMsgNotifyStart, 0)
	return true
}

func (e *VideoEncoder) SetBitrate(bps uint32) {
	e.bitrateBps = bps
	if e.codecAPI != 0 {
		v := makeVariantUI4(bps)
		comCall(e.codecAPI, 9, uintptr(unsafe.Pointer(&codecAPIAVEncCommonMeanBitRate)), uintptr(unsafe.Pointer(&v)))
	}
}

func (e *VideoEncoder) nextAsyncEvent() (uint32, bool) {
	if e.eventGen == 0 {
		return 0, false
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	for {
		if e.stopCheck != nil && e.stopCheck() {
			return 0, false
		}
		var ev uintptr
		// IMFMediaEventGenerator::GetEvent = slot 3 (non-blocking poll with MF_EVENT_FLAG_NO_WAIT).
		hr := uint32(comCall(e.eventGen, 3, mfEventFlagNoWait, uintptr(unsafe.Pointer(&ev))))
		if int32(hr) >= 0 && ev != 0 {
			var met uint32
			// IMFMediaEvent::GetType = slot 33
			comCall(ev, 33, uintptr(unsafe.Pointer(&met)))
			comRelease(ev)
			return met, true
		}
		if hr != mfENoEventsAvailable {
			return 0, false
		}
		if time.Now().After(deadline) {
			return 0, false
		}
		time.Sleep(time.Millisecond)
	}
}

func (e *VideoEncoder) waitNeedInput() bool {
	if e.needInputCount > 0 {
		e.needInputCount--
		return true
	}
	for range 16 {
		met, ok := e.nextAsyncEvent()
		if !ok {
			return false
		}
		if met == meTransformNeedInput {
			return true
		}
		if met == meTransformHaveOutput {
			e.haveOutputCount++
		}
	}
	return false
}

func (e *VideoEncoder) waitHaveOutput() bool {
	if e.haveOutputCount > 0 {
		e.haveOutputCount--
		return true
	}
	for range 16 {
		met, ok := e.nextAsyncEvent()
		if !ok {
			return false
		}
		if met == meTransformHaveOutput {
			return true
		}
		if met == meTransformNeedInput {
			// MFT wants more buffered input before producing output; do not deadlock.
			e.needInputCount++
			return false
		}
	}
	return false
}

func (e *VideoEncoder) EncodeNV12(nv12 []byte, tsUs uint64, forceKeyframe bool) (EncodedUnit, bool) {
	if e.mft == 0 || len(nv12) == 0 {
		return EncodedUnit{}, false
	}
	if forceKeyframe && e.codecAPI != 0 {
		v := makeVariantUI4(1)
		comCall(e.codecAPI, 9, uintptr(unsafe.Pointer(&codecAPIAVEncVideoForceKeyFrame)), uintptr(unsafe.Pointer(&v)))
	}
	if e.isAsync && !e.waitNeedInput() {
		return EncodedUnit{}, false
	}

	var buf uintptr
	if hr, _, _ := procMFCreateMemoryBuffer.Call(uintptr(len(nv12)), uintptr(unsafe.Pointer(&buf))); int32(hr) < 0 || buf == 0 {
		return EncodedUnit{}, false
	}
	defer comRelease(buf)

	var ptr uintptr
	if int32(comCall(buf, 3, uintptr(unsafe.Pointer(&ptr)), 0, 0)) < 0 || ptr == 0 { // Lock
		return EncodedUnit{}, false
	}
	copy(unsafe.Slice((*byte)(cPtr(ptr)), len(nv12)), nv12)
	comCall(buf, 4) // Unlock
	comCall(buf, 6, uintptr(len(nv12))) // SetCurrentLength

	var sample uintptr
	if hr, _, _ := procMFCreateSample.Call(uintptr(unsafe.Pointer(&sample))); int32(hr) < 0 || sample == 0 {
		return EncodedUnit{}, false
	}
	defer comRelease(sample)
	comCall(sample, 42, buf)                                            // AddBuffer
	comCall(sample, 36, uintptr(tsUs*10))                               // SetSampleTime
	comCall(sample, 38, uintptr(uint64(10_000_000)/uint64(e.fps)))      // SetSampleDuration

	if int32(comCall(e.mft, 24, 0, sample, 0)) < 0 { // ProcessInput
		return EncodedUnit{}, false
	}
	if e.isAsync && !e.waitHaveOutput() {
		return EncodedUnit{}, false
	}

	var streamInfo mftOutputStreamInfo
	if int32(comCall(e.mft, 7, 0, uintptr(unsafe.Pointer(&streamInfo)))) < 0 { // GetOutputStreamInfo
		return EncodedUnit{}, false
	}

	var outBuf mftOutputDataBuffer
	var outSample, outMem uintptr
	provides := (streamInfo.Flags & mfOutputProvidesSamples) != 0
	if !provides {
		if hr, _, _ := procMFCreateSample.Call(uintptr(unsafe.Pointer(&outSample))); int32(hr) < 0 || outSample == 0 {
			return EncodedUnit{}, false
		}
		defer comRelease(outSample)
		capBytes := streamInfo.Size
		if capBytes == 0 {
			capBytes = uint32(len(nv12))
		}
		if hr, _, _ := procMFCreateMemoryBuffer.Call(uintptr(capBytes), uintptr(unsafe.Pointer(&outMem))); int32(hr) < 0 || outMem == 0 {
			return EncodedUnit{}, false
		}
		defer comRelease(outMem)
		comCall(outSample, 42, outMem)
		outBuf.Sample = outSample
	}

	var status uint32
	hr := comCall(e.mft, 25, 0, 1, uintptr(unsafe.Pointer(&outBuf)), uintptr(unsafe.Pointer(&status))) // ProcessOutput
	if outBuf.Events != 0 {
		comRelease(outBuf.Events)
	}
	if uint32(hr) == mfETransformNeedMoreInput || int32(hr) < 0 || outBuf.Sample == 0 {
		return EncodedUnit{}, false
	}
	if provides {
		defer comRelease(outBuf.Sample)
	}

	var encBuf uintptr
	if int32(comCall(outBuf.Sample, 41, uintptr(unsafe.Pointer(&encBuf)))) < 0 || encBuf == 0 { // ConvertToContiguousBuffer
		return EncodedUnit{}, false
	}
	defer comRelease(encBuf)

	var encPtr uintptr
	var encLen uint32
	if int32(comCall(encBuf, 3, uintptr(unsafe.Pointer(&encPtr)), 0, uintptr(unsafe.Pointer(&encLen)))) < 0 || encPtr == 0 || encLen == 0 {
		return EncodedUnit{}, false
	}
	defer comCall(encBuf, 4)

	raw := unsafe.Slice((*byte)(cPtr(encPtr)), encLen)
	e.psCache.UpdateFromAnnexB(raw)
	kf := IsAnnexBKeyframe(raw, e.isHEVC)
	return EncodedUnit{
		Data:        e.psCache.EnsureKeyframeHeaders(raw, kf),
		Keyframe:    kf,
		TimestampUs: tsUs,
	}, true
}
