package worker

import (
	"context"

	"zt-rdp/internal/protocol"
)

// Stream represents a bidirectional framed session stream to the desktop worker.
type Stream interface {
	ReadFrame(ctx context.Context) (protocol.Frame, error)
	WriteFrame(ctx context.Context, f protocol.Frame) error
	Close() error
}

// Backend supplies desktop capture/input worker sessions and privileged Session-0 operations.
type Backend interface {
	Open(ctx context.Context) (Stream, error)
	SendSAS(ctx context.Context) error
	Close() error
}
