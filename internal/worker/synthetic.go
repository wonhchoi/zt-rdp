package worker

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"zt-rdp/internal/protocol"
)

// Minimal valid Annex-B H.264 Baseline Level 3.1 SPS/PPS (16x16 dummy stream) used
// by the synthetic backend so protocol/dev-bastion pipelines carry real NAL units.
var syntheticH264SPS = []byte{
	0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x1F, 0xDA, 0x05, 0x82, 0x51,
}

var syntheticH264PPS = []byte{
	0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80,
}

var syntheticH264IDR = []byte{
	0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00, 0x33, 0xFF,
}

// SyntheticBackend provides a cross-platform simulated desktop worker for unit tests,
// CI, and local macOS/Linux dev-bastion runs without Windows DXGI/Media Foundation.
type SyntheticBackend struct {
	Version  string
	SASCount atomic.Int64
	mu       sync.Mutex
	closed   bool
	active   *syntheticStream
	displays []protocol.DisplayInfo
	// FrameInterval controls how often synthetic video frames are emitted (0 disables auto-ticking).
	FrameInterval time.Duration
}

// NewSyntheticBackend creates a SyntheticBackend with two simulated monitors.
func NewSyntheticBackend(version string) *SyntheticBackend {
	return &SyntheticBackend{
		Version:       version,
		FrameInterval: 100 * time.Millisecond,
		displays: []protocol.DisplayInfo{
			{
				ID:        `\\.\DISPLAY1`,
				Name:      "Synthetic Primary Monitor",
				X:         0,
				Y:         0,
				Width:     1920,
				Height:    1080,
				RefreshHz: 60,
				DPI:       96,
				Primary:   true,
				Modes: []protocol.DisplayMode{
					{Width: 1920, Height: 1080, RefreshHz: 60},
					{Width: 1280, Height: 720, RefreshHz: 60},
				},
			},
			{
				ID:        `\\.\DISPLAY2`,
				Name:      "Synthetic Secondary Monitor",
				X:         1920,
				Y:         0,
				Width:     1280,
				Height:    720,
				RefreshHz: 60,
				DPI:       96,
				Primary:   false,
				Modes: []protocol.DisplayMode{
					{Width: 1280, Height: 720, RefreshHz: 60},
				},
			},
		},
	}
}

func (b *SyntheticBackend) Open(_ context.Context) (Stream, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, errors.New("synthetic backend is closed")
	}
	if b.active != nil {
		_ = b.active.Close()
	}
	s := newSyntheticStream(b)
	b.active = s
	return s, nil
}

func (b *SyntheticBackend) SendSAS(_ context.Context) error {
	b.SASCount.Add(1)
	return nil
}

func (b *SyntheticBackend) Close() error {
	b.mu.Lock()
	b.closed = true
	active := b.active
	b.active = nil
	b.mu.Unlock()
	if active != nil {
		return active.Close()
	}
	return nil
}

type syntheticStream struct {
	backend         *SyntheticBackend
	out             chan protocol.Frame
	done            chan struct{}
	closeOnce       sync.Once
	mu              sync.Mutex
	activeDisplayID string
	fps             int
	codec           uint8
	framesSent      uint64
	clipboard       string
	lastKeysDown    map[string]bool
	wg              sync.WaitGroup
}

func newSyntheticStream(b *SyntheticBackend) *syntheticStream {
	s := &syntheticStream{
		backend:         b,
		out:             make(chan protocol.Frame, 64),
		done:            make(chan struct{}),
		activeDisplayID: b.displays[0].ID,
		fps:             60,
		codec:           protocol.CodecH264,
		lastKeysDown:    make(map[string]bool),
	}
	if b.FrameInterval > 0 {
		s.wg.Add(1)
		go s.tickLoop()
	}
	return s
}

func (s *syntheticStream) emit(f protocol.Frame) {
	select {
	case s.out <- f:
	case <-s.done:
	default:
	}
}

func (s *syntheticStream) tickLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.backend.FrameInterval)
	defer ticker.Stop()
	statsTicker := time.NewTicker(1 * time.Second)
	defer statsTicker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			s.emitVideoFrame(false)
		case <-statsTicker.C:
			s.mu.Lock()
			d := s.currentDisplayLocked()
			frames := s.framesSent
			fps := float64(s.fps)
			s.mu.Unlock()
			if sf, err := protocol.EncodeJSON(protocol.MsgStats, protocol.StatsPayload{
				Encoder:       "synthetic_h264",
				Codec:         "h264",
				Width:         d.Width,
				Height:        d.Height,
				FPS:           fps,
				BitrateBps:    2500000,
				EncodeMs:      0.5,
				FramesSent:    frames,
				Desktop:       "Default",
				CaptureMode:   "synthetic",
			}); err == nil {
				s.emit(sf)
			}
		}
	}
}

func (s *syntheticStream) currentDisplayLocked() protocol.DisplayInfo {
	for _, d := range s.backend.displays {
		if d.ID == s.activeDisplayID {
			return d
		}
	}
	return s.backend.displays[0]
}

func (s *syntheticStream) emitVideoConfig() {
	s.mu.Lock()
	d := s.currentDisplayLocked()
	fps := s.fps
	s.mu.Unlock()
	extra := append(append([]byte{}, syntheticH264SPS...), syntheticH264PPS...)
	f, err := protocol.EncodeVideoConfig(protocol.VideoConfig{
		Codec:       protocol.CodecH264,
		Width:       uint16(d.Width),
		Height:      uint16(d.Height),
		FPS:         uint8(fps),
		CodecString: "avc1.42E01F",
		ExtraData:   extra,
	})
	if err == nil {
		s.emit(f)
	}
}

func (s *syntheticStream) emitVideoFrame(keyframe bool) {
	s.mu.Lock()
	s.framesSent++
	isKey := keyframe || s.framesSent == 1 || (s.framesSent%60 == 0)
	s.mu.Unlock()
	var data []byte
	var flags uint8
	if isKey {
		flags = protocol.FlagKeyframe
		data = append(data, syntheticH264SPS...)
		data = append(data, syntheticH264PPS...)
		data = append(data, syntheticH264IDR...)
	} else {
		data = append(data, 0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x24)
	}
	vf, err := protocol.EncodeVideoFrame(protocol.VideoFrame{
		Flags:       flags,
		TimestampUs: uint64(time.Now().UnixMicro()),
		Data:        data,
	})
	if err == nil {
		s.emit(vf)
	}
}

func (s *syntheticStream) ReadFrame(ctx context.Context) (protocol.Frame, error) {
	select {
	case f, ok := <-s.out:
		if !ok {
			return protocol.Frame{}, io.EOF
		}
		return f, nil
	case <-s.done:
		return protocol.Frame{}, io.EOF
	case <-ctx.Done():
		return protocol.Frame{}, ctx.Err()
	}
}

func (s *syntheticStream) WriteFrame(_ context.Context, f protocol.Frame) error {
	select {
	case <-s.done:
		return io.ErrClosedPipe
	default:
	}

	switch f.Type {
	case protocol.MsgHello:
		var hello protocol.HelloPayload
		if len(f.Payload) > 0 {
			_ = protocol.DecodeJSON(f, &hello)
		}
		s.mu.Lock()
		if hello.FPS > 0 && hello.FPS <= 120 {
			s.fps = hello.FPS
		}
		if hello.DisplayID != "" {
			s.activeDisplayID = hello.DisplayID
		}
		activeID := s.activeDisplayID
		s.mu.Unlock()

		host, _ := os.Hostname()
		info, err := protocol.EncodeJSON(protocol.MsgServerInfo, protocol.ServerInfoPayload{
			Hostname:              host,
			AgentVersion:          s.backend.Version,
			OS:                    runtime.GOOS + "/" + runtime.GOARCH,
			ActiveDesktop:         "Default",
			Encoder:               "synthetic_h264",
			Codec:                 "h264",
			HardwareEncoder:       false,
			VirtualDisplaySupport: true,
			SASSupported:          true,
			ActiveDisplayID:       activeID,
			Displays:              s.backend.displays,
		})
		if err == nil {
			s.emit(info)
		}
		s.emitVideoConfig()
		s.emitVideoFrame(true)

	case protocol.MsgStreamConfig:
		var cfg protocol.StreamConfigPayload
		if err := protocol.DecodeJSON(f, &cfg); err != nil {
			return nil
		}
		s.mu.Lock()
		if cfg.DisplayID != "" {
			s.activeDisplayID = cfg.DisplayID
		}
		if cfg.FPS > 0 && cfg.FPS <= 120 {
			s.fps = cfg.FPS
		}
		activeID := s.activeDisplayID
		s.mu.Unlock()
		if dl, err := protocol.EncodeJSON(protocol.MsgDisplayList, protocol.DisplayListPayload{
			ActiveDisplayID: activeID,
			Displays:        s.backend.displays,
		}); err == nil {
			s.emit(dl)
		}
		s.emitVideoConfig()
		s.emitVideoFrame(true)

	case protocol.MsgRequestKeyframe:
		s.emitVideoFrame(true)

	case protocol.MsgPing:
		if ts, err := protocol.DecodePingPong(f); err == nil {
			s.emit(protocol.EncodePingPong(protocol.MsgPong, ts))
		}

	case protocol.MsgKeyEvent:
		if ke, err := protocol.DecodeKeyEvent(f); err == nil {
			s.mu.Lock()
			if ke.Down {
				s.lastKeysDown[ke.Code] = true
			} else {
				delete(s.lastKeysDown, ke.Code)
			}
			s.mu.Unlock()
		}

	case protocol.MsgReleaseAllKeys:
		s.mu.Lock()
		clear(s.lastKeysDown)
		s.mu.Unlock()

	case protocol.MsgClipboardSet:
		if txt, err := protocol.DecodeClipboardSet(f); err == nil {
			s.mu.Lock()
			s.clipboard = txt
			s.mu.Unlock()
		}

	case protocol.MsgVirtualDisplay:
		var vd protocol.VirtualDisplayPayload
		if err := protocol.DecodeJSON(f, &vd); err != nil {
			return nil
		}
		s.mu.Lock()
		if vd.Action == "add" {
			w, h, hz := vd.Width, vd.Height, vd.RefreshHz
			if w <= 0 {
				w = 1920
			}
			if h <= 0 {
				h = 1080
			}
			if hz <= 0 {
				hz = 60
			}
			id := vd.ID
			if id == "" {
				id = `\\.\DISPLAY_VDD1`
			}
			s.backend.displays = append(s.backend.displays, protocol.DisplayInfo{
				ID:        id,
				Name:      "Synthetic Virtual Display",
				Width:     w,
				Height:    h,
				RefreshHz: hz,
				Virtual:   true,
			})
		} else if vd.Action == "remove" && vd.ID != "" {
			filtered := s.backend.displays[:0]
			for _, d := range s.backend.displays {
				if d.ID != vd.ID {
					filtered = append(filtered, d)
				}
			}
			s.backend.displays = filtered
		}
		activeID := s.activeDisplayID
		displays := append([]protocol.DisplayInfo(nil), s.backend.displays...)
		s.mu.Unlock()
		if dl, err := protocol.EncodeJSON(protocol.MsgDisplayList, protocol.DisplayListPayload{
			ActiveDisplayID: activeID,
			Displays:        displays,
		}); err == nil {
			s.emit(dl)
		}
	}
	return nil
}

func (s *syntheticStream) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.wg.Wait()
	})
	return nil
}
