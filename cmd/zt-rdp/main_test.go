package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"zt-rdp/internal/config"
)

func TestBootstrapAndRunAgentSmoke(t *testing.T) {
	dir := t.TempDir()
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caSigner.PublicKey())))

	// Mock bastion returning direct loopback enrollment.
	bastion := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"server_id":           "srv-smoke",
			"server_name":         "smoke-host",
			"registration_status": "approved",
			"connection_mode":     "direct",
			"assigned_host":       "127.0.0.1",
			"port":                17443,
			"user_ca_pub":         caPub,
			"max_cert_ttl":        "300s",
			"required_extensions": config.DefaultRequiredExtensions,
		})
	}))
	defer bastion.Close()

	cfgPath := filepath.Join(dir, "config.yaml")
	yaml := `bootstrap:
  bastion_url: "` + bastion.URL + `"
  key: "ztb_smoke"
  hostname: "smoke-host"
  port: 17443
  wg_private_key_path: "` + filepath.Join(dir, "wg.key") + `"
  state_path: "` + filepath.Join(dir, "enrolled.yaml") + `"
user_ca_path: "` + filepath.Join(dir, "user_ca.pub") + `"
host_key_path: "` + filepath.Join(dir, "host_key") + `"
audit_log_path: "` + filepath.Join(dir, "audit.ndjson") + `"
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := runAgent(ctx, cfgPath, true, log, nil); err != nil {
		t.Fatalf("runAgent: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "enrolled.yaml")); err != nil {
		t.Fatalf("expected enrolled.yaml to be written: %v", err)
	}
}
