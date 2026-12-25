package rdpserver

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrGenerateHostKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ssh_host_ed25519_key")

	s1, err := LoadOrGenerateHostKey(path)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	s2, err := LoadOrGenerateHostKey(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if string(s1.PublicKey().Marshal()) != string(s2.PublicKey().Marshal()) {
		t.Fatal("reloaded host key differs from generated key")
	}

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrGenerateHostKey(path); err == nil {
		t.Fatal("expected error for permissive host key file")
	}
}
