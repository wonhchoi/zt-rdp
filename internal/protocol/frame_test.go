package protocol

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestFrameEnvelopeRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	orig := Frame{Type: MsgPing, Payload: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	if err := WriteFrame(&buf, orig); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	// Exact wire bytes: 00 00 00 08 07 01 02 03 04 05 06 07 08
	wantHex := "00000008070102030405060708"
	if got := hex.EncodeToString(buf.Bytes()); got != wantHex {
		t.Fatalf("wire hex mismatch: got %s want %s", got, wantHex)
	}

	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if got.Type != orig.Type || !bytes.Equal(got.Payload, orig.Payload) {
		t.Fatalf("round-trip mismatch: got %+v want %+v", got, orig)
	}
}

func TestMarshalUnmarshalFrame(t *testing.T) {
	orig := Frame{Type: MsgReleaseAllKeys}
	raw, err := MarshalFrame(orig)
	if err != nil {
		t.Fatalf("MarshalFrame: %v", err)
	}
	if len(raw) != HeaderSize {
		t.Fatalf("expected %d bytes, got %d", HeaderSize, len(raw))
	}
	got, err := UnmarshalFrame(raw)
	if err != nil {
		t.Fatalf("UnmarshalFrame: %v", err)
	}
	if got.Type != orig.Type || len(got.Payload) != 0 {
		t.Fatalf("unexpected frame: %+v", got)
	}

	if _, err := UnmarshalFrame(raw[:2]); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("expected ErrInvalidLength, got %v", err)
	}
	if _, err := UnmarshalFrame(append(raw, 0xFF)); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("expected ErrInvalidLength for trailing byte, got %v", err)
	}
}

func TestFrameTooLargeRejected(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{0x01, 0x00, 0x00, 0x00, MsgVideoFrame}) // 16 MiB > 8 MiB
	if _, err := ReadFrame(&buf); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
	oversized := Frame{Type: MsgVideoFrame, Payload: make([]byte, MaxPayloadBytes+1)}
	if err := WriteFrame(&buf, oversized); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge on write, got %v", err)
	}
}

func TestVideoConfigAndFrameRoundTrip(t *testing.T) {
	vc := VideoConfig{
		Codec:       CodecH265,
		Width:       1920,
		Height:      1080,
		FPS:         60,
		CodecString: "hvc1.1.6.L120.B0",
		ExtraData:   []byte{0, 0, 0, 1, 0x40, 0x01},
	}
	f, err := EncodeVideoConfig(vc)
	if err != nil {
		t.Fatalf("EncodeVideoConfig: %v", err)
	}
	got, err := DecodeVideoConfig(f)
	if err != nil {
		t.Fatalf("DecodeVideoConfig: %v", err)
	}
	if got.Codec != vc.Codec || got.Width != vc.Width || got.Height != vc.Height ||
		got.FPS != vc.FPS || got.CodecString != vc.CodecString || !bytes.Equal(got.ExtraData, vc.ExtraData) {
		t.Fatalf("VideoConfig mismatch: got %+v want %+v", got, vc)
	}

	vf := VideoFrame{
		Flags:       FlagKeyframe | FlagCodecH265,
		TimestampUs: 1234567890123,
		Data:        []byte{0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1f},
	}
	ff, err := EncodeVideoFrame(vf)
	if err != nil {
		t.Fatalf("EncodeVideoFrame: %v", err)
	}
	if !IsKeyframe(ff) {
		t.Fatal("expected IsKeyframe=true")
	}
	gotF, err := DecodeVideoFrame(ff)
	if err != nil {
		t.Fatalf("DecodeVideoFrame: %v", err)
	}
	if gotF.Flags != vf.Flags || gotF.TimestampUs != vf.TimestampUs || !bytes.Equal(gotF.Data, vf.Data) {
		t.Fatalf("VideoFrame mismatch: got %+v want %+v", gotF, vf)
	}
}

func TestInputRoundTripsAndWireParity(t *testing.T) {
	// MouseMove exact bytes: X=0x1234, Y=0xABCD
	mm := EncodeMouseMove(MouseMove{X: 0x1234, Y: 0xABCD})
	if got := hex.EncodeToString(mm.Payload); got != "1234abcd" {
		t.Fatalf("MouseMove hex=%s want 1234abcd", got)
	}
	mmOut, err := DecodeMouseMove(mm)
	if err != nil || mmOut.X != 0x1234 || mmOut.Y != 0xABCD {
		t.Fatalf("DecodeMouseMove failed: %+v %v", mmOut, err)
	}

	// MouseButton exact bytes: button=2 (right), down=true, X=100, Y=200
	mb, err := EncodeMouseButton(MouseButton{Button: 2, Down: true, X: 100, Y: 200})
	if err != nil {
		t.Fatalf("EncodeMouseButton: %v", err)
	}
	if got := hex.EncodeToString(mb.Payload); got != "0201006400c8" {
		t.Fatalf("MouseButton hex=%s want 0201006400c8", got)
	}
	mbOut, err := DecodeMouseButton(mb)
	if err != nil || mbOut.Button != 2 || !mbOut.Down || mbOut.X != 100 || mbOut.Y != 200 {
		t.Fatalf("DecodeMouseButton failed: %+v %v", mbOut, err)
	}
	if _, err := EncodeMouseButton(MouseButton{Button: 9}); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("expected ErrInvalidValue for button=9, got %v", err)
	}

	// MouseWheel exact bytes: dx=-120, dy=120, x=0, y=65535
	mw := EncodeMouseWheel(MouseWheel{DX: -120, DY: 120, X: 0, Y: 65535})
	if got := hex.EncodeToString(mw.Payload); got != "ff8800780000ffff" {
		t.Fatalf("MouseWheel hex=%s want ff8800780000ffff", got)
	}
	mwOut, err := DecodeMouseWheel(mw)
	if err != nil || mwOut.DX != -120 || mwOut.DY != 120 || mwOut.X != 0 || mwOut.Y != 65535 {
		t.Fatalf("DecodeMouseWheel failed: %+v %v", mwOut, err)
	}

	// KeyEvent exact bytes: down=true, "KeyA"
	ke, err := EncodeKeyEvent(KeyEvent{Down: true, Code: "KeyA"})
	if err != nil {
		t.Fatalf("EncodeKeyEvent: %v", err)
	}
	if got := hex.EncodeToString(ke.Payload); got != "01044b657941" {
		t.Fatalf("KeyEvent hex=%s want 01044b657941", got)
	}
	keOut, err := DecodeKeyEvent(ke)
	if err != nil || !keOut.Down || keOut.Code != "KeyA" {
		t.Fatalf("DecodeKeyEvent failed: %+v %v", keOut, err)
	}
	if _, err := EncodeKeyEvent(KeyEvent{Down: true, Code: ""}); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("expected ErrInvalidValue for empty key code, got %v", err)
	}
}

func TestJSONAndClipboardRoundTrip(t *testing.T) {
	hello := HelloPayload{
		ClientVersion:   "0.1.0",
		PreferredCodecs: []string{"h265", "h264"},
		FPS:             60,
		MaxBitrateMbps:  25,
		MatchResolution: true,
	}
	f, err := EncodeJSON(MsgHello, hello)
	if err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	var got HelloPayload
	if err := DecodeJSON(f, &got); err != nil {
		t.Fatalf("DecodeJSON: %v", err)
	}
	if got.FPS != 60 || !got.MatchResolution || len(got.PreferredCodecs) != 2 {
		t.Fatalf("unexpected decoded hello: %+v", got)
	}

	cf, err := EncodeClipboardSet("hello zero-trust world")
	if err != nil {
		t.Fatalf("EncodeClipboardSet: %v", err)
	}
	txt, err := DecodeClipboardSet(cf)
	if err != nil || txt != "hello zero-trust world" {
		t.Fatalf("DecodeClipboardSet: %q %v", txt, err)
	}
}

func TestPingPongRoundTrip(t *testing.T) {
	f := EncodePingPong(MsgPong, 987654321)
	ts, err := DecodePingPong(f)
	if err != nil || ts != 987654321 {
		t.Fatalf("DecodePingPong: %d %v", ts, err)
	}
}
