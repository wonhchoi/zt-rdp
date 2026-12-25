package protocol

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// HeaderSize is the 5-byte envelope header: 4-byte BE length (type + payload) + 1-byte type.
	// Note: Wait — let's keep the envelope unambiguous:
	// [4-byte BE uint32 payloadLen][1-byte uint8 type][payloadLen bytes of payload]
	HeaderSize        = 5
	MaxPayloadBytes   = 8 * 1024 * 1024 // 8 MiB
	MaxClipboardBytes = 1 * 1024 * 1024 // 1 MiB
	MaxKeyCodeBytes   = 64
	MaxCodecStrBytes  = 64
)

// Message type identifiers.
const (
	// Control (JSON payloads)
	MsgHello           uint8 = 0x01
	MsgServerInfo      uint8 = 0x02
	MsgStreamConfig    uint8 = 0x03
	MsgRequestKeyframe uint8 = 0x04
	MsgDisplayList     uint8 = 0x05
	MsgSendSAS         uint8 = 0x06
	MsgPing            uint8 = 0x07
	MsgPong            uint8 = 0x08
	MsgError           uint8 = 0x09
	MsgStats           uint8 = 0x0A
	MsgVirtualDisplay  uint8 = 0x0B

	// Media (binary payloads)
	MsgVideoConfig uint8 = 0x10
	MsgVideoFrame  uint8 = 0x11

	// Input (binary payloads)
	MsgMouseMove      uint8 = 0x20
	MsgMouseButton    uint8 = 0x21
	MsgMouseWheel     uint8 = 0x22
	MsgKeyEvent       uint8 = 0x23
	MsgReleaseAllKeys uint8 = 0x24

	// Clipboard (UTF-8 payload)
	MsgClipboardSet uint8 = 0x30
)

// Codec IDs.
const (
	CodecH264 uint8 = 1
	CodecH265 uint8 = 2
)

// VideoFrame flags.
const (
	FlagKeyframe  uint8 = 1 << 0
	FlagCodecH265 uint8 = 1 << 1
)

var (
	ErrFrameTooLarge = errors.New("protocol frame exceeds maximum payload size")
	ErrInvalidLength = errors.New("protocol payload has invalid length")
	ErrInvalidValue  = errors.New("protocol payload has invalid field value")
)

// Frame is a single typed wire message.
type Frame struct {
	Type    uint8
	Payload []byte
}

// ReadFrame reads one envelope [4-byte BE uint32 payloadLen][1-byte uint8 type][payload].
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	payloadLen := binary.BigEndian.Uint32(hdr[0:4])
	if payloadLen > MaxPayloadBytes {
		return Frame{}, fmt.Errorf("%w: %d bytes (max %d)", ErrFrameTooLarge, payloadLen, MaxPayloadBytes)
	}
	typ := hdr[4]
	var payload []byte
	if payloadLen > 0 {
		payload = make([]byte, payloadLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Frame{Type: typ, Payload: payload}, nil
}

// WriteFrame writes one envelope [4-byte BE uint32 payloadLen][1-byte uint8 type][payload].
func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxPayloadBytes {
		return fmt.Errorf("%w: %d bytes (max %d)", ErrFrameTooLarge, len(f.Payload), MaxPayloadBytes)
	}
	var hdr [HeaderSize]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(len(f.Payload)))
	hdr[4] = f.Type
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(f.Payload) > 0 {
		if _, err := w.Write(f.Payload); err != nil {
			return err
		}
	}
	return nil
}

// MarshalFrame serializes a frame into a single contiguous byte slice (useful for WebSocket binary messages).
func MarshalFrame(f Frame) ([]byte, error) {
	if len(f.Payload) > MaxPayloadBytes {
		return nil, fmt.Errorf("%w: %d bytes (max %d)", ErrFrameTooLarge, len(f.Payload), MaxPayloadBytes)
	}
	buf := make([]byte, HeaderSize+len(f.Payload))
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(f.Payload)))
	buf[4] = f.Type
	copy(buf[HeaderSize:], f.Payload)
	return buf, nil
}

// UnmarshalFrame parses a single contiguous byte slice produced by MarshalFrame.
func UnmarshalFrame(data []byte) (Frame, error) {
	if len(data) < HeaderSize {
		return Frame{}, ErrInvalidLength
	}
	payloadLen := binary.BigEndian.Uint32(data[0:4])
	if payloadLen > MaxPayloadBytes {
		return Frame{}, fmt.Errorf("%w: %d bytes (max %d)", ErrFrameTooLarge, payloadLen, MaxPayloadBytes)
	}
	if uint64(len(data)-HeaderSize) != uint64(payloadLen) {
		return Frame{}, fmt.Errorf("%w: header=%d actual=%d", ErrInvalidLength, payloadLen, len(data)-HeaderSize)
	}
	var payload []byte
	if payloadLen > 0 {
		payload = make([]byte, payloadLen)
		copy(payload, data[HeaderSize:])
	}
	return Frame{Type: data[4], Payload: payload}, nil
}

// EncodeJSON marshals v as JSON inside a Frame of type typ.
func EncodeJSON(typ uint8, v any) (Frame, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return Frame{}, err
	}
	if len(b) > MaxPayloadBytes {
		return Frame{}, ErrFrameTooLarge
	}
	return Frame{Type: typ, Payload: b}, nil
}

// DecodeJSON unmarshals a Frame's JSON payload into dst.
func DecodeJSON(f Frame, dst any) error {
	if len(f.Payload) == 0 {
		return ErrInvalidLength
	}
	return json.Unmarshal(f.Payload, dst)
}

// --- JSON Control Payloads ---

// HelloPayload is sent by the viewer after the SSH/WS session opens.
type HelloPayload struct {
	ClientVersion   string   `json:"client_version,omitempty"`
	PreferredCodecs []string `json:"preferred_codecs,omitempty"`
	DisplayID       string   `json:"display_id,omitempty"`
	Width           int      `json:"width,omitempty"`
	Height          int      `json:"height,omitempty"`
	FPS             int      `json:"fps,omitempty"`
	MaxBitrateMbps  int      `json:"max_bitrate_mbps,omitempty"`
	MatchResolution bool     `json:"match_resolution,omitempty"`
}

// DisplayMode describes a supported monitor resolution and refresh rate.
type DisplayMode struct {
	Width     int `json:"width"`
	Height    int `json:"height"`
	RefreshHz int `json:"refresh_hz"`
}

// DisplayInfo describes a physical or virtual monitor.
type DisplayInfo struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	X         int           `json:"x"`
	Y         int           `json:"y"`
	Width     int           `json:"width"`
	Height    int           `json:"height"`
	RefreshHz int           `json:"refresh_hz"`
	DPI       int           `json:"dpi,omitempty"`
	Primary   bool          `json:"primary"`
	Virtual   bool          `json:"virtual,omitempty"`
	Modes     []DisplayMode `json:"modes,omitempty"`
}

// ServerInfoPayload is sent by the worker in response to MsgHello.
type ServerInfoPayload struct {
	Hostname              string        `json:"hostname"`
	AgentVersion          string        `json:"agent_version"`
	OS                    string        `json:"os"`
	ActiveDesktop         string        `json:"active_desktop,omitempty"`
	Encoder               string        `json:"encoder,omitempty"`
	Codec                 string        `json:"codec,omitempty"`
	HardwareEncoder       bool          `json:"hardware_encoder"`
	VirtualDisplaySupport bool          `json:"virtual_display_support"`
	SASSupported          bool          `json:"sas_supported"`
	ActiveDisplayID       string        `json:"active_display_id"`
	Displays              []DisplayInfo `json:"displays"`
}

// StreamConfigPayload adjusts display, codec, FPS, bitrate, or resolution matching.
type StreamConfigPayload struct {
	DisplayID       string `json:"display_id,omitempty"`
	Codec           string `json:"codec,omitempty"`
	FPS             int    `json:"fps,omitempty"`
	MaxBitrateMbps  int    `json:"max_bitrate_mbps,omitempty"`
	MatchResolution *bool  `json:"match_resolution,omitempty"`
	TargetWidth     int    `json:"target_width,omitempty"`
	TargetHeight    int    `json:"target_height,omitempty"`
}

// DisplayListPayload reports updated monitor topology.
type DisplayListPayload struct {
	ActiveDisplayID string        `json:"active_display_id"`
	Displays        []DisplayInfo `json:"displays"`
}

// ErrorPayload reports a structured control or session error.
type ErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// StatsPayload reports live encoding and capture metrics.
type StatsPayload struct {
	Encoder       string  `json:"encoder"`
	Codec         string  `json:"codec"`
	Width         int     `json:"width"`
	Height        int     `json:"height"`
	FPS           float64 `json:"fps"`
	BitrateBps    uint64  `json:"bitrate_bps"`
	EncodeMs      float64 `json:"encode_ms"`
	FramesSent    uint64  `json:"frames_sent"`
	FramesDropped uint64  `json:"frames_dropped"`
	Desktop       string  `json:"desktop,omitempty"`
	CaptureMode   string  `json:"capture_mode,omitempty"`
}

// VirtualDisplayPayload requests creating, resizing, or removing a virtual monitor.
type VirtualDisplayPayload struct {
	Action    string `json:"action"` // "add", "remove", "status"
	ID        string `json:"id,omitempty"`
	Width     int    `json:"width,omitempty"`
	Height    int    `json:"height,omitempty"`
	RefreshHz int    `json:"refresh_hz,omitempty"`
}

// --- Binary Media Payloads ---

// VideoConfig describes the active video stream decoder configuration.
// Wire layout: [codec u8][width u16 BE][height u16 BE][fps u8][codecStrLen u8][codecStr bytes][extraData...]
type VideoConfig struct {
	Codec       uint8
	Width       uint16
	Height      uint16
	FPS         uint8
	CodecString string
	ExtraData   []byte
}

func EncodeVideoConfig(cfg VideoConfig) (Frame, error) {
	if cfg.Codec != CodecH264 && cfg.Codec != CodecH265 {
		return Frame{}, fmt.Errorf("%w: codec=%d", ErrInvalidValue, cfg.Codec)
	}
	if len(cfg.CodecString) > MaxCodecStrBytes {
		return Frame{}, fmt.Errorf("%w: codec string too long", ErrInvalidValue)
	}
	total := 1 + 2 + 2 + 1 + 1 + len(cfg.CodecString) + len(cfg.ExtraData)
	if total > MaxPayloadBytes {
		return Frame{}, ErrFrameTooLarge
	}
	p := make([]byte, total)
	p[0] = cfg.Codec
	binary.BigEndian.PutUint16(p[1:3], cfg.Width)
	binary.BigEndian.PutUint16(p[3:5], cfg.Height)
	p[5] = cfg.FPS
	p[6] = uint8(len(cfg.CodecString))
	copy(p[7:7+len(cfg.CodecString)], cfg.CodecString)
	copy(p[7+len(cfg.CodecString):], cfg.ExtraData)
	return Frame{Type: MsgVideoConfig, Payload: p}, nil
}

func DecodeVideoConfig(f Frame) (VideoConfig, error) {
	p := f.Payload
	if len(p) < 7 {
		return VideoConfig{}, ErrInvalidLength
	}
	codec := p[0]
	if codec != CodecH264 && codec != CodecH265 {
		return VideoConfig{}, fmt.Errorf("%w: codec=%d", ErrInvalidValue, codec)
	}
	csLen := int(p[6])
	if csLen > MaxCodecStrBytes || len(p) < 7+csLen {
		return VideoConfig{}, ErrInvalidLength
	}
	var extra []byte
	if len(p) > 7+csLen {
		extra = make([]byte, len(p)-(7+csLen))
		copy(extra, p[7+csLen:])
	}
	return VideoConfig{
		Codec:       codec,
		Width:       binary.BigEndian.Uint16(p[1:3]),
		Height:      binary.BigEndian.Uint16(p[3:5]),
		FPS:         p[5],
		CodecString: string(p[7 : 7+csLen]),
		ExtraData:   extra,
	}, nil
}

// VideoFrame carries one encoded Annex-B access unit.
// Wire layout: [flags u8][timestampUs u64 BE][annexB bytes...]
type VideoFrame struct {
	Flags       uint8
	TimestampUs uint64
	Data        []byte
}

func EncodeVideoFrame(vf VideoFrame) (Frame, error) {
	total := 1 + 8 + len(vf.Data)
	if total > MaxPayloadBytes {
		return Frame{}, ErrFrameTooLarge
	}
	p := make([]byte, total)
	p[0] = vf.Flags
	binary.BigEndian.PutUint64(p[1:9], vf.TimestampUs)
	copy(p[9:], vf.Data)
	return Frame{Type: MsgVideoFrame, Payload: p}, nil
}

func DecodeVideoFrame(f Frame) (VideoFrame, error) {
	if len(f.Payload) < 9 {
		return VideoFrame{}, ErrInvalidLength
	}
	return VideoFrame{
		Flags:       f.Payload[0],
		TimestampUs: binary.BigEndian.Uint64(f.Payload[1:9]),
		Data:        f.Payload[9:],
	}, nil
}

// IsKeyframe reports whether a raw MsgVideoFrame payload has FlagKeyframe set.
func IsKeyframe(f Frame) bool {
	return f.Type == MsgVideoFrame && len(f.Payload) >= 9 && (f.Payload[0]&FlagKeyframe) != 0
}

// --- Binary Input Payloads ---

// MouseMove encodes normalized coordinates (0..65535) within the active display.
// Wire layout: [x u16 BE][y u16 BE]
type MouseMove struct {
	X uint16
	Y uint16
}

func EncodeMouseMove(m MouseMove) Frame {
	var p [4]byte
	binary.BigEndian.PutUint16(p[0:2], m.X)
	binary.BigEndian.PutUint16(p[2:4], m.Y)
	return Frame{Type: MsgMouseMove, Payload: p[:]}
}

func DecodeMouseMove(f Frame) (MouseMove, error) {
	if len(f.Payload) != 4 {
		return MouseMove{}, ErrInvalidLength
	}
	return MouseMove{
		X: binary.BigEndian.Uint16(f.Payload[0:2]),
		Y: binary.BigEndian.Uint16(f.Payload[2:4]),
	}, nil
}

// MouseButton encodes button press/release (0=left,1=middle,2=right,3=x1,4=x2).
// Wire layout: [button u8][down u8][x u16 BE][y u16 BE]
type MouseButton struct {
	Button uint8
	Down   bool
	X      uint16
	Y      uint16
}

func EncodeMouseButton(m MouseButton) (Frame, error) {
	if m.Button > 4 {
		return Frame{}, fmt.Errorf("%w: button=%d", ErrInvalidValue, m.Button)
	}
	var p [6]byte
	p[0] = m.Button
	if m.Down {
		p[1] = 1
	}
	binary.BigEndian.PutUint16(p[2:4], m.X)
	binary.BigEndian.PutUint16(p[4:6], m.Y)
	return Frame{Type: MsgMouseButton, Payload: p[:]}, nil
}

func DecodeMouseButton(f Frame) (MouseButton, error) {
	if len(f.Payload) != 6 {
		return MouseButton{}, ErrInvalidLength
	}
	if f.Payload[0] > 4 || f.Payload[1] > 1 {
		return MouseButton{}, ErrInvalidValue
	}
	return MouseButton{
		Button: f.Payload[0],
		Down:   f.Payload[1] == 1,
		X:      binary.BigEndian.Uint16(f.Payload[2:4]),
		Y:      binary.BigEndian.Uint16(f.Payload[4:6]),
	}, nil
}

// MouseWheel encodes scroll deltas (positive dx=right, positive dy=up).
// Wire layout: [dx i16 BE][dy i16 BE][x u16 BE][y u16 BE]
type MouseWheel struct {
	DX int16
	DY int16
	X  uint16
	Y  uint16
}

func EncodeMouseWheel(m MouseWheel) Frame {
	var p [8]byte
	binary.BigEndian.PutUint16(p[0:2], uint16(m.DX))
	binary.BigEndian.PutUint16(p[2:4], uint16(m.DY))
	binary.BigEndian.PutUint16(p[4:6], m.X)
	binary.BigEndian.PutUint16(p[6:8], m.Y)
	return Frame{Type: MsgMouseWheel, Payload: p[:]}
}

func DecodeMouseWheel(f Frame) (MouseWheel, error) {
	if len(f.Payload) != 8 {
		return MouseWheel{}, ErrInvalidLength
	}
	return MouseWheel{
		DX: int16(binary.BigEndian.Uint16(f.Payload[0:2])),
		DY: int16(binary.BigEndian.Uint16(f.Payload[2:4])),
		X:  binary.BigEndian.Uint16(f.Payload[4:6]),
		Y:  binary.BigEndian.Uint16(f.Payload[6:8]),
	}, nil
}

// KeyEvent encodes a W3C KeyboardEvent.code press/release.
// Wire layout: [down u8][codeLen u8][code ASCII bytes]
type KeyEvent struct {
	Down bool
	Code string
}

func EncodeKeyEvent(k KeyEvent) (Frame, error) {
	if len(k.Code) == 0 || len(k.Code) > MaxKeyCodeBytes {
		return Frame{}, fmt.Errorf("%w: key code len=%d", ErrInvalidValue, len(k.Code))
	}
	p := make([]byte, 2+len(k.Code))
	if k.Down {
		p[0] = 1
	}
	p[1] = uint8(len(k.Code))
	copy(p[2:], k.Code)
	return Frame{Type: MsgKeyEvent, Payload: p}, nil
}

func DecodeKeyEvent(f Frame) (KeyEvent, error) {
	if len(f.Payload) < 3 {
		return KeyEvent{}, ErrInvalidLength
	}
	if f.Payload[0] > 1 {
		return KeyEvent{}, ErrInvalidValue
	}
	n := int(f.Payload[1])
	if n == 0 || n > MaxKeyCodeBytes || len(f.Payload) != 2+n {
		return KeyEvent{}, ErrInvalidLength
	}
	return KeyEvent{
		Down: f.Payload[0] == 1,
		Code: string(f.Payload[2 : 2+n]),
	}, nil
}

// --- Ping / Pong ---

// EncodePingPong creates a MsgPing or MsgPong carrying an 8-byte BE timestamp in milliseconds.
func EncodePingPong(typ uint8, timestampMs uint64) Frame {
	var p [8]byte
	binary.BigEndian.PutUint64(p[0:8], timestampMs)
	return Frame{Type: typ, Payload: p[:]}
}

func DecodePingPong(f Frame) (uint64, error) {
	if len(f.Payload) != 8 {
		return 0, ErrInvalidLength
	}
	return binary.BigEndian.Uint64(f.Payload[0:8]), nil
}

// --- Clipboard ---

// EncodeClipboardSet validates and wraps UTF-8 clipboard text.
func EncodeClipboardSet(text string) (Frame, error) {
	if len(text) > MaxClipboardBytes {
		return Frame{}, fmt.Errorf("%w: clipboard %d bytes (max %d)", ErrFrameTooLarge, len(text), MaxClipboardBytes)
	}
	return Frame{Type: MsgClipboardSet, Payload: []byte(text)}, nil
}

func DecodeClipboardSet(f Frame) (string, error) {
	if len(f.Payload) > MaxClipboardBytes {
		return "", ErrFrameTooLarge
	}
	return string(f.Payload), nil
}
