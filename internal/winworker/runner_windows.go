//go:build windows && (amd64 || arm64)

package winworker

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"zt-rdp/internal/protocol"
)

const dpiAwarenessPerMonitorV2 = ^uintptr(3) // (DPI_AWARENESS_CONTEXT)-4

var procSetProcessDpiAwarenessContext = windows.NewLazySystemDLL("user32.dll").NewProc("SetProcessDpiAwarenessContext")

func cancelAndDrainOverlapped(h windows.Handle, ol *windows.Overlapped) {
	_ = windows.CancelIoEx(h, ol)
	var transferred uint32
	_ = windows.GetOverlappedResult(h, ol, &transferred, true)
}

// overlappedPipeConn allows concurrent Read and Write on a Windows Named Pipe
// handle opened with FILE_FLAG_OVERLAPPED so blocked reads never starve video/clipboard writes.
type overlappedPipeConn struct {
	h    windows.Handle
	done <-chan struct{}
}

func (p *overlappedPipeConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	evt, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(evt)

	ol := &windows.Overlapped{HEvent: evt}
	var n uint32
	err = windows.ReadFile(p.h, b, &n, ol)
	if err == nil {
		return int(n), nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
			return 0, io.EOF
		}
		return 0, err
	}
	for {
		w, err := windows.WaitForSingleObject(evt, 100)
		if w == windows.WAIT_OBJECT_0 {
			if err := windows.GetOverlappedResult(p.h, ol, &n, false); err != nil {
				if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
					return 0, io.EOF
				}
				return 0, err
			}
			if n == 0 {
				return 0, io.EOF
			}
			return int(n), nil
		}
		if w != uint32(windows.WAIT_TIMEOUT) {
			cancelAndDrainOverlapped(p.h, ol)
			return 0, fmt.Errorf("WaitForSingleObject failed: %w", err)
		}
		select {
		case <-p.done:
			cancelAndDrainOverlapped(p.h, ol)
			return 0, io.EOF
		default:
		}
	}
}

func (p *overlappedPipeConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	evt, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(evt)

	ol := &windows.Overlapped{HEvent: evt}
	var n uint32
	err = windows.WriteFile(p.h, b, &n, ol)
	if err == nil {
		return int(n), nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	for {
		w, err := windows.WaitForSingleObject(evt, 100)
		if w == windows.WAIT_OBJECT_0 {
			if err := windows.GetOverlappedResult(p.h, ol, &n, false); err != nil {
				return 0, err
			}
			return int(n), nil
		}
		if w != uint32(windows.WAIT_TIMEOUT) {
			cancelAndDrainOverlapped(p.h, ol)
			return 0, fmt.Errorf("WaitForSingleObject failed: %w", err)
		}
		select {
		case <-p.done:
			cancelAndDrainOverlapped(p.h, ol)
			return 0, io.ErrClosedPipe
		default:
		}
	}
}

// Run executes the pure-Go Windows desktop worker inside the active console session,
// connecting back to the Session-0 zt-rdp service over the dedicated Named Pipe.
func Run(pipeName string, sessionID uint32, agentVersion string, log *slog.Logger) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if log == nil {
		log = slog.Default()
	}
	if agentVersion == "" {
		agentVersion = "dev"
	}
	if pipeName == "" {
		return fmt.Errorf("missing -pipe argument")
	}

	_, _, _ = procSetProcessDpiAwarenessContext.Call(dpiAwarenessPerMonitorV2)

	pipePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		pipePtr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0,
	)
	if err != nil {
		return fmt.Errorf("open worker pipe %q: %w", pipeName, err)
	}
	defer windows.CloseHandle(h)

	doneCh := make(chan struct{})
	pc := &overlappedPipeConn{h: h, done: doneCh}
	var writeMu sync.Mutex
	sendFrame := func(f protocol.Frame) bool {
		writeMu.Lock()
		defer writeMu.Unlock()
		return protocol.WriteFrame(pc, f) == nil
	}

	desk := NewDesktopSync()
	defer desk.Close()
	displays := NewDisplayManager(3000)
	input := NewInputInjector()

	var (
		running       atomic.Bool
		forceKeyframe atomic.Bool
		needReconfig  atomic.Bool
		preferHEVC    atomic.Bool
		targetFPS     atomic.Uint32
		bitrateBps    atomic.Uint32
		dispMu        sync.Mutex
		activeDispID  string
	)
	running.Store(true)
	forceKeyframe.Store(true)
	needReconfig.Store(true)
	preferHEVC.Store(true)
	targetFPS.Store(60)
	bitrateBps.Store(12_000_000)

	if d, bounds, ok := displays.Find(""); ok {
		activeDispID = d.ID
		input.SetDisplayBounds(bounds)
	}

	clip := NewClipboardSync(func(text string) {
		if f, err := protocol.EncodeClipboardSet(text); err == nil {
			sendFrame(f)
		}
	})
	clip.Start()
	defer clip.Stop()

	startTime := time.Now()
	helloCh := make(chan struct{})
	var helloOnce sync.Once
	mediaDone := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(mediaDone)

		select {
		case <-helloCh:
		case <-doneCh:
			return
		}

		mDesk := NewDesktopSync()
		defer mDesk.Close()
		var cap ScreenCapture
		var enc VideoEncoder
		enc.SetStopCheck(func() bool { return !running.Load() })
		defer cap.Release()
		defer enc.Release()

		var nv12 []byte
		var framesSent uint64
		configSent := false
		lastCodecStr := ""
		lastStats := time.Now()

		for running.Load() {
			mDesk.Sync()
			dispMu.Lock()
			dispID := activeDispID
			dispMu.Unlock()

			if needReconfig.Swap(false) {
				if _, b, ok := displays.Find(dispID); ok {
					input.SetDisplayBounds(b)
				}
				cap.Init(dispID, displays)
				if err := enc.Init(uint32(cap.Width()), uint32(cap.Height()), targetFPS.Load(), bitrateBps.Load(), preferHEVC.Load()); err != nil {
					log.Error("encoder init failed", "error", err)
					time.Sleep(500 * time.Millisecond)
					needReconfig.Store(true)
					continue
				}
				configSent = false
				lastCodecStr = ""
				forceKeyframe.Store(true)
			}

			fps := targetFPS.Load()
			if fps == 0 {
				fps = 60
			}
			waitMs := 1000 / fps
			bgra, stride, w, h, needReinit, ok := cap.Acquire(waitMs, mDesk.IsSecureDesktop())
			if !ok {
				if needReinit {
					needReconfig.Store(true)
				}
				continue
			}
			if uint32(w&^1) != enc.Width() || uint32(h&^1) != enc.Height() {
				needReconfig.Store(true)
				continue
			}

			nv12 = BGRAToNV12(bgra, stride, w, h, nv12)
			tsUs := uint64(time.Since(startTime).Microseconds())
			t0 := time.Now()
			unit, encOK := enc.EncodeNV12(nv12, tsUs, forceKeyframe.Swap(false))
			encodeMs := float64(time.Since(t0).Microseconds()) / 1000.0
			if !encOK {
				continue
			}

			curCodecStr := enc.CodecString()
			if !configSent || curCodecStr != lastCodecStr {
				var codecID uint8 = protocol.CodecH264
				if enc.IsHEVC() {
					codecID = protocol.CodecH265
				}
				if vcf, err := protocol.EncodeVideoConfig(protocol.VideoConfig{
					Codec:       codecID,
					Width:       uint16(enc.Width()),
					Height:      uint16(enc.Height()),
					FPS:         uint8(enc.FPS()),
					CodecString: curCodecStr,
					ExtraData:   enc.ExtraData(),
				}); err == nil {
					sendFrame(vcf)
					configSent = true
					lastCodecStr = curCodecStr
				}
			}

			var flags uint8
			if unit.Keyframe {
				flags |= protocol.FlagKeyframe
			}
			if enc.IsHEVC() {
				flags |= protocol.FlagCodecH265
			}
			if vf, err := protocol.EncodeVideoFrame(protocol.VideoFrame{
				Flags:       flags,
				TimestampUs: unit.TimestampUs,
				Data:        unit.Data,
			}); err == nil {
				sendFrame(vf)
				framesSent++
			}

			if time.Since(lastStats) >= time.Second {
				lastStats = time.Now()
				codec := "h264"
				if enc.IsHEVC() {
					codec = "h265"
				}
				if sf, err := protocol.EncodeJSON(protocol.MsgStats, protocol.StatsPayload{
					Encoder:     enc.Name(),
					Codec:       codec,
					Width:       int(enc.Width()),
					Height:      int(enc.Height()),
					FPS:         float64(enc.FPS()),
					BitrateBps:  uint64(bitrateBps.Load()),
					EncodeMs:    encodeMs,
					FramesSent:  framesSent,
					Desktop:     mDesk.ActiveName(),
					CaptureMode: cap.Mode(),
				}); err == nil {
					sendFrame(sf)
				}
			}
		}
	}()

	hostname, _ := os.Hostname()
	log.Info("pure-Go Windows worker started", "session_id", sessionID, "version", agentVersion)

	for running.Load() {
		f, err := protocol.ReadFrame(pc)
		if err != nil {
			break
		}
		desk.Sync()

		switch f.Type {
		case protocol.MsgHello:
			var hello protocol.HelloPayload
			_ = protocol.DecodeJSON(f, &hello)
			wantsHEVC := len(hello.PreferredCodecs) == 0
			for _, c := range hello.PreferredCodecs {
				lc := strings.ToLower(c)
				if lc == "h265" || lc == "hevc" {
					wantsHEVC = true
				}
			}
			preferHEVC.Store(wantsHEVC)
			if hello.FPS > 0 && hello.FPS <= 120 {
				targetFPS.Store(uint32(hello.FPS))
			}
			if hello.MaxBitrateMbps > 0 && hello.MaxBitrateMbps <= 100 {
				bitrateBps.Store(uint32(hello.MaxBitrateMbps) * 1_000_000)
			}
			if hello.DisplayID != "" {
				dispMu.Lock()
				activeDispID = hello.DisplayID
				dispMu.Unlock()
			}
			dispMu.Lock()
			activeID := activeDispID
			dispMu.Unlock()
			if hello.MatchResolution && hello.Width > 0 && hello.Height > 0 {
				displays.ApplyResolutionMatch(activeID, hello.Width, hello.Height, int(targetFPS.Load()))
			}
			if info, err := protocol.EncodeJSON(protocol.MsgServerInfo, protocol.ServerInfoPayload{
				Hostname:              hostname,
				AgentVersion:          agentVersion,
				OS:                    "windows/" + runtime.GOARCH,
				ActiveDesktop:         desk.ActiveName(),
				VirtualDisplaySupport: displays.HasVirtualDisplayDriver(),
				SASSupported:          true,
				ActiveDisplayID:       activeID,
				Displays:              displays.Enumerate(),
			}); err == nil {
				sendFrame(info)
			}
			needReconfig.Store(true)
			helloOnce.Do(func() { close(helloCh) })

		case protocol.MsgStreamConfig:
			var sc protocol.StreamConfigPayload
			if err := protocol.DecodeJSON(f, &sc); err == nil {
				if sc.DisplayID != "" {
					dispMu.Lock()
					activeDispID = sc.DisplayID
					dispMu.Unlock()
					needReconfig.Store(true)
				}
				if sc.Codec != "" {
					lc := strings.ToLower(sc.Codec)
					preferHEVC.Store(lc == "h265" || lc == "hevc")
					needReconfig.Store(true)
				}
				if sc.FPS > 0 && sc.FPS <= 120 {
					targetFPS.Store(uint32(sc.FPS))
					needReconfig.Store(true)
				}
				if sc.MaxBitrateMbps > 0 && sc.MaxBitrateMbps <= 100 {
					bitrateBps.Store(uint32(sc.MaxBitrateMbps) * 1_000_000)
					needReconfig.Store(true)
				}
				dispMu.Lock()
				activeID := activeDispID
				dispMu.Unlock()
				if sc.MatchResolution != nil {
					if *sc.MatchResolution && sc.TargetWidth > 0 && sc.TargetHeight > 0 {
						if displays.ApplyResolutionMatch(activeID, sc.TargetWidth, sc.TargetHeight, int(targetFPS.Load())) {
							needReconfig.Store(true)
						}
					} else if !*sc.MatchResolution {
						displays.RestoreNow()
						needReconfig.Store(true)
					}
				}
				if dl, err := protocol.EncodeJSON(protocol.MsgDisplayList, protocol.DisplayListPayload{
					ActiveDisplayID: activeID,
					Displays:        displays.Enumerate(),
				}); err == nil {
					sendFrame(dl)
				}
			}

		case protocol.MsgRequestKeyframe:
			forceKeyframe.Store(true)

		case protocol.MsgPing:
			if ts, err := protocol.DecodePingPong(f); err == nil {
				sendFrame(protocol.EncodePingPong(protocol.MsgPong, ts))
			}

		case protocol.MsgMouseMove:
			if m, err := protocol.DecodeMouseMove(f); err == nil {
				input.MouseMove(m)
			}

		case protocol.MsgMouseButton:
			if m, err := protocol.DecodeMouseButton(f); err == nil {
				input.MouseButton(m)
			}

		case protocol.MsgMouseWheel:
			if m, err := protocol.DecodeMouseWheel(f); err == nil {
				input.MouseWheel(m)
			}

		case protocol.MsgKeyEvent:
			if k, err := protocol.DecodeKeyEvent(f); err == nil {
				input.KeyEvent(k)
			}

		case protocol.MsgReleaseAllKeys:
			input.ReleaseAllKeys()

		case protocol.MsgClipboardSet:
			if txt, err := protocol.DecodeClipboardSet(f); err == nil {
				clip.SetText(txt)
			}
		}
	}

	running.Store(false)
	close(doneCh)
	_ = windows.CancelIoEx(h, nil)
	input.ReleaseAllKeys()
	displays.RestoreNow()
	<-mediaDone
	return nil
}
