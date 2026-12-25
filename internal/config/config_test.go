package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDirectAndDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := `listen_addr: "127.0.0.1:7443"
media:
  preferred_codec: "h264"
  default_fps: 30
  max_bitrate_mbps: 20
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:7443" {
		t.Fatalf("unexpected listen_addr: %s", cfg.ListenAddr)
	}
	if cfg.Media.PreferredCodec != "h264" || cfg.Media.DefaultFPS != 30 || cfg.Media.MaxBitrateMbps != 20 {
		t.Fatalf("unexpected media config: %+v", cfg.Media)
	}
	if len(cfg.RequiredExtensions) != 3 {
		t.Fatalf("expected 3 required extensions, got %v", cfg.RequiredExtensions)
	}
}

func TestRejectUnknownFieldAndBadConfigs(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Unknown field
	if _, err := Load(write("unk.yaml", "listen_addr: 127.0.0.1:7443\nbogus_field: 1\n")); err == nil {
		t.Fatal("expected error for unknown field")
	}

	// Wildcard bind
	if _, err := Load(write("wild.yaml", "listen_addr: 0.0.0.0:7443\n")); err == nil {
		t.Fatal("expected error for wildcard bind")
	}
	if _, err := Load(write("emptyhost.yaml", "listen_addr: ':7443'\n")); err == nil {
		t.Fatal("expected error for empty host bind")
	}

	// Both wireguard and listen_addr
	both := `listen_addr: 127.0.0.1:7443
wireguard:
  private_key_path: /tmp/k
  address: 10.100.0.10
  peer_public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
  endpoint: 127.0.0.1:51820
  allowed_ips: ["10.100.0.1/32"]
`
	if _, err := Load(write("both.yaml", both)); err == nil {
		t.Fatal("expected error when both listen_addr and wireguard are set")
	}

	// Default route in allowed_ips
	defRoute := `wireguard:
  private_key_path: /tmp/k
  address: 10.100.0.10
  peer_public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
  endpoint: 127.0.0.1:51820
  allowed_ips: ["0.0.0.0/0"]
`
	if _, err := Load(write("defroute.yaml", defRoute)); err == nil {
		t.Fatal("expected error for default route in allowed_ips")
	}

	// Removing mandatory extension
	noExt := `listen_addr: 127.0.0.1:7443
required_extensions: ["source-ip@corp.local"]
`
	if _, err := Load(write("noext.yaml", noExt)); err == nil {
		t.Fatal("expected error when mandatory extension removed")
	}

	// Invalid codec
	badCodec := `listen_addr: 127.0.0.1:7443
media:
  preferred_codec: "vp9"
`
	if _, err := Load(write("badcodec.yaml", badCodec)); err == nil {
		t.Fatal("expected error for unsupported codec")
	}
}

func TestBootstrapConfigAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "boot.yaml")
	content := `bootstrap:
  bastion_url: "https://bastion.corp.local/"
  state_path: "` + filepath.Join(dir, "enrolled.yaml") + `"
  wg_private_key_path: "` + filepath.Join(dir, "wg.key") + `"
`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZT_RDP_BOOTSTRAP_KEY", "ztb_secret_from_env")
	t.Setenv("ZT_RDP_REQUIRED_EXTENSIONS", "source-ip@corp.local,sso-user@corp.local,session-id@corp.local,custom@corp.local")

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Bootstrap.Key != "ztb_secret_from_env" {
		t.Fatalf("expected env bootstrap key, got %q", cfg.Bootstrap.Key)
	}
	if cfg.Bootstrap.BastionURL != "https://bastion.corp.local" {
		t.Fatalf("expected trimmed bastion URL, got %q", cfg.Bootstrap.BastionURL)
	}
	if cfg.Bootstrap.Port != DefaultPort {
		t.Fatalf("expected default port %d, got %d", DefaultPort, cfg.Bootstrap.Port)
	}
	if len(cfg.RequiredExtensions) != 4 {
		t.Fatalf("expected 4 extensions, got %v", cfg.RequiredExtensions)
	}

	t.Setenv("ZT_RDP_REQUIRED_EXTENSIONS", "only-one@corp.local")
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "mandatory extension") {
		t.Fatalf("expected mandatory extension error, got %v", err)
	}
}
