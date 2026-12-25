package worker

import (
	"context"
	"testing"
	"time"

	"zt-rdp/internal/protocol"
)

func TestSyntheticBackendHandshakeAndControls(t *testing.T) {
	b := NewSyntheticBackend("0.1.0")
	b.FrameInterval = 0
	defer b.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	st, err := b.Open(ctx)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	hello, err := protocol.EncodeJSON(protocol.MsgHello, protocol.HelloPayload{FPS: 60})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WriteFrame(ctx, hello); err != nil {
		t.Fatal(err)
	}

	// Expect ServerInfo, VideoConfig, VideoFrame(keyframe).
	f1, err := st.ReadFrame(ctx)
	if err != nil || f1.Type != protocol.MsgServerInfo {
		t.Fatalf("expected MsgServerInfo, got %+v err=%v", f1, err)
	}
	f2, err := st.ReadFrame(ctx)
	if err != nil || f2.Type != protocol.MsgVideoConfig {
		t.Fatalf("expected MsgVideoConfig, got %+v err=%v", f2, err)
	}
	f3, err := st.ReadFrame(ctx)
	if err != nil || !protocol.IsKeyframe(f3) {
		t.Fatalf("expected keyframe MsgVideoFrame, got %+v err=%v", f3, err)
	}

	// Ping/Pong
	if err := st.WriteFrame(ctx, protocol.EncodePingPong(protocol.MsgPing, 42)); err != nil {
		t.Fatal(err)
	}
	pong, err := st.ReadFrame(ctx)
	if err != nil || pong.Type != protocol.MsgPong {
		t.Fatalf("expected MsgPong, got %+v err=%v", pong, err)
	}
	if ts, _ := protocol.DecodePingPong(pong); ts != 42 {
		t.Fatalf("unexpected pong ts: %d", ts)
	}

	// SAS
	if err := b.SendSAS(ctx); err != nil {
		t.Fatal(err)
	}
	if b.SASCount.Load() != 1 {
		t.Fatalf("expected SASCount=1, got %d", b.SASCount.Load())
	}
}
