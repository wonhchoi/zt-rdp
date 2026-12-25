package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditLoggerWritesValidNDJSON(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.ndjson")

	logger, err := NewLogger(Options{
		Filename:   logPath,
		MaxSizeMB:  10,
		MaxBackups: 2,
		MaxAgeDays: 7,
	})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}

	meta := AuditMeta{
		SessionID:   "sess-123",
		SSOUser:     "alice@corp.local",
		SSOGroups:   "sre,admins",
		Principal:   "win-alice",
		SourceIP:    "203.0.113.10",
		BastionAddr: "10.100.0.1:44444",
		KeyID:       "bastion:alice@corp.local:sess-123",
	}
	if err := logger.Log(EventSessionStart, meta, map[string]any{"codec": "h265"}); err != nil {
		t.Fatalf("Log: %v", err)
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := logger.Log(EventSessionEnd, meta, nil); err == nil {
		t.Fatal("expected error logging to closed logger")
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(line, `{"ts":"`) {
		t.Fatalf("expected ts as first JSON field, got: %s", line)
	}
	var ev AuditEvent
	if err := json.Unmarshal([]byte(line), &ev); err != nil {
		t.Fatalf("unmarshal NDJSON: %v", err)
	}
	if ev.Event != EventSessionStart || ev.Meta.Principal != "win-alice" {
		t.Fatalf("unexpected event: %+v", ev)
	}
}

func TestAuditLoggerRejectsPermissiveFile(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.ndjson")
	if err := os.WriteFile(logPath, []byte(""), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(logPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewLogger(Options{Filename: logPath, MaxSizeMB: 10}); err == nil {
		t.Fatal("expected error for world-readable audit log")
	}
}

func TestAuditLoggerRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.ndjson")
	if err := os.WriteFile(target, []byte(""), 0o640); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "audit.ndjson")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if _, err := NewLogger(Options{Filename: link, MaxSizeMB: 10}); err == nil {
		t.Fatal("expected error for symlink audit log")
	}
}
