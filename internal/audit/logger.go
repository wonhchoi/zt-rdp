package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"gopkg.in/natefinch/lumberjack.v2"
)

const (
	EventSessionStart    = "session_start"
	EventSessionEnd      = "session_end"
	EventAuthFailure     = "auth_failure"
	EventDisplaySwitch   = "display_switch"
	EventResolutionMatch = "resolution_match"
	EventSASTriggered    = "sas_triggered"
	EventClipboardSync   = "clipboard_sync"
	EventVirtualDisplay  = "virtual_display"
	EventWorkerRestart   = "worker_restart"
)

// AuditMeta captures bastion-attested identity and connection context for each event.
type AuditMeta struct {
	SessionID   string `json:"session_id"`
	SSOUser     string `json:"sso_user"`
	SSOGroups   string `json:"sso_groups,omitempty"`
	Principal   string `json:"principal"`
	SourceIP    string `json:"source_ip"`
	BastionAddr string `json:"bastion_addr,omitempty"`
	KeyID       string `json:"key_id,omitempty"`
}

// AuditEvent is one NDJSON line written to the rotating audit log.
// TS is intentionally first so Splunk's TIME_PREFIX = "ts":" matches cleanly.
type AuditEvent struct {
	TS    string    `json:"ts"`
	Event string    `json:"event"`
	Meta  AuditMeta `json:"meta"`
	Data  any       `json:"data,omitempty"`
}

// Options configures the rotating NDJSON audit logger.
type Options struct {
	Filename   string
	MaxSizeMB  int
	MaxBackups int
	MaxAgeDays int
}

// Logger is a thread-safe rotating NDJSON audit logger.
type Logger struct {
	mu      sync.Mutex
	rotator *lumberjack.Logger
	enc     *json.Encoder
	closed  bool
}

// NewLogger validates and opens the rotating NDJSON audit log safely on Unix and Windows.
func NewLogger(opts Options) (*Logger, error) {
	if opts.Filename == "" {
		return nil, errors.New("audit log filename is required")
	}

	dir := filepath.Dir(opts.Filename)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create audit log directory %q: %w", dir, err)
	}

	if err := ensureSafeLogFile(opts.Filename); err != nil {
		return nil, err
	}

	rotator := &lumberjack.Logger{
		Filename:   opts.Filename,
		MaxSize:    opts.MaxSizeMB,
		MaxBackups: opts.MaxBackups,
		MaxAge:     opts.MaxAgeDays,
		Compress:   false,
	}

	enc := json.NewEncoder(rotator)
	enc.SetEscapeHTML(false)

	return &Logger{
		rotator: rotator,
		enc:     enc,
	}, nil
}

// Log writes a single AuditEvent line under the mutex.
func (l *Logger) Log(event string, meta AuditMeta, data any) error {
	ev := AuditEvent{
		TS:    time.Now().UTC().Format(time.RFC3339Nano),
		Event: event,
		Meta:  meta,
		Data:  data,
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return errors.New("audit logger is closed")
	}
	if err := l.enc.Encode(ev); err != nil {
		return fmt.Errorf("write audit event %q: %w", event, err)
	}
	return nil
}

// Close flushes and closes the underlying rotating log file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil
	}
	l.closed = true
	return l.rotator.Close()
}
