package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"zt-rdp/internal/config"
)

func genCAPub(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
}

func TestEnsureEnrolledWireGuardAndReload(t *testing.T) {
	caPub := genCAPub(t)
	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/api/v1/bootstrap/register" || r.Method != http.MethodPost {
			http.Error(w, "bad route", http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer ztb_test_key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req registerRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Tags["agent"] != "zt-rdp" || req.Tags["protocol"] != "rdp" {
			http.Error(w, "missing default rdp tags", http.StatusBadRequest)
			return
		}
		if req.Tags["env"] != "lab" {
			http.Error(w, "missing custom tag", http.StatusBadRequest)
			return
		}
		if req.WGPublicKey == "" || req.SSHHostKey == "" {
			http.Error(w, "missing keys", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"server_id":           "srv-1",
			"server_name":         req.Hostname,
			"registration_status": "quarantined",
			"connection_mode":     "wireguard",
			"assigned_host":       "10.100.0.42",
			"port":                7443,
			"user_ca_pub":         caPub,
			"max_cert_ttl":        "300s",
			"required_extensions": config.DefaultRequiredExtensions,
			"wireguard": map[string]any{
				"address":              "10.100.0.42",
				"port":                 7443,
				"peer_public_key":      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				"endpoint":             "127.0.0.1:51820",
				"allowed_ips":          []string{"10.100.0.1/32"},
				"persistent_keepalive": 25,
				"mtu":                  1420,
			},
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := config.Default()
	cfg.UserCAPath = filepath.Join(dir, "user_ca.pub")
	cfg.HostKeyPath = filepath.Join(dir, "host_key")
	cfg.AuditLogPath = filepath.Join(dir, "audit.ndjson")
	cfg.Bootstrap = &config.BootstrapConfig{
		BastionURL:       srv.URL,
		Key:              "ztb_test_key",
		Hostname:         "win-desk-01",
		WGPrivateKeyPath: filepath.Join(dir, "wg_private.key"),
		StatePath:        filepath.Join(dir, "enrolled.yaml"),
		Tags:             map[string]string{"env": "lab"},
	}

	if err := EnsureEnrolled(context.Background(), &cfg, "0.1.0", nil); err != nil {
		t.Fatalf("first EnsureEnrolled: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 HTTP call, got %d", calls.Load())
	}
	if cfg.WireGuard == nil || cfg.WireGuard.Address != "10.100.0.42" || cfg.MaxCertTTL != "300s" {
		t.Fatalf("unexpected enrolled config: %+v", cfg.WireGuard)
	}
	gotCA, err := os.ReadFile(cfg.UserCAPath)
	if err != nil || strings.TrimSpace(string(gotCA)) != caPub {
		t.Fatalf("unexpected user_ca.pub: %q err=%v", string(gotCA), err)
	}

	// Second call reloads enrolled.yaml offline without hitting bastion.
	cfg2 := config.Default()
	cfg2.UserCAPath = cfg.UserCAPath
	cfg2.HostKeyPath = cfg.HostKeyPath
	cfg2.AuditLogPath = cfg.AuditLogPath
	cfg2.Bootstrap = &config.BootstrapConfig{
		BastionURL:       srv.URL,
		WGPrivateKeyPath: cfg.Bootstrap.WGPrivateKeyPath,
		StatePath:        cfg.Bootstrap.StatePath,
	}
	if err := EnsureEnrolled(context.Background(), &cfg2, "0.1.0", nil); err != nil {
		t.Fatalf("reload EnsureEnrolled: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected cached reload (still 1 HTTP call), got %d", calls.Load())
	}
	if cfg2.WireGuard == nil || cfg2.WireGuard.Address != "10.100.0.42" {
		t.Fatalf("unexpected reloaded WireGuard config: %+v", cfg2.WireGuard)
	}
}

func TestEnsureEnrolledErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"connection_mode": "direct",
			"assigned_host":   "127.0.0.1",
			"port":            7443,
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := config.Default()
	cfg.UserCAPath = filepath.Join(dir, "ca.pub")
	cfg.HostKeyPath = filepath.Join(dir, "hk")
	cfg.AuditLogPath = filepath.Join(dir, "a.ndjson")
	cfg.Bootstrap = &config.BootstrapConfig{
		BastionURL:       srv.URL + "/bad",
		Key:              "k",
		Hostname:         "h",
		WGPrivateKeyPath: filepath.Join(dir, "wg.key"),
		StatePath:        filepath.Join(dir, "enrolled.yaml"),
	}
	if err := EnsureEnrolled(context.Background(), &cfg, "0.1.0", nil); err == nil {
		t.Fatal("expected error for HTTP 401")
	}

	// Missing user_ca_pub
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"server_id": "1"})
	}))
	defer srv2.Close()
	cfg.Bootstrap.BastionURL = srv2.URL
	if err := EnsureEnrolled(context.Background(), &cfg, "0.1.0", nil); err == nil {
		t.Fatal("expected error for missing user_ca_pub")
	}

	// Invalid CA must NOT write user_ca.pub or enrolled.yaml
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"server_id":       "1",
			"connection_mode": "direct",
			"assigned_host":   "127.0.0.1",
			"port":            7443,
			"user_ca_pub":     "not-a-valid-ssh-key",
		})
	}))
	defer srv3.Close()
	cfg.Bootstrap.BastionURL = srv3.URL
	if err := EnsureEnrolled(context.Background(), &cfg, "0.1.0", nil); err == nil {
		t.Fatal("expected error for invalid user_ca_pub")
	}
	if _, err := os.Stat(cfg.UserCAPath); err == nil {
		t.Fatal("user_ca.pub must not be written when CA is invalid")
	}
	if _, err := os.Stat(cfg.Bootstrap.StatePath); err == nil {
		t.Fatal("enrolled.yaml must not be written when CA is invalid")
	}

	// Invalid WireGuard allowed_ips (0.0.0.0/0) must NOT write user_ca.pub or enrolled.yaml
	caPub := genCAPub(t)
	srv4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"server_id":       "1",
			"connection_mode": "wireguard",
			"assigned_host":   "10.100.0.42",
			"port":            7443,
			"user_ca_pub":     caPub,
			"wireguard": map[string]any{
				"address":         "10.100.0.42",
				"port":            7443,
				"peer_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				"endpoint":        "127.0.0.1:51820",
				"allowed_ips":     []string{"0.0.0.0/0"},
				"mtu":             1420,
			},
		})
	}))
	defer srv4.Close()
	cfg.Bootstrap.BastionURL = srv4.URL
	if err := EnsureEnrolled(context.Background(), &cfg, "0.1.0", nil); err == nil {
		t.Fatal("expected error for default route allowed_ips")
	}
	if _, err := os.Stat(cfg.UserCAPath); err == nil {
		t.Fatal("user_ca.pub must not be written when WireGuard config is invalid")
	}
	if _, err := os.Stat(cfg.Bootstrap.StatePath); err == nil {
		t.Fatal("enrolled.yaml must not be written when WireGuard config is invalid")
	}
}
