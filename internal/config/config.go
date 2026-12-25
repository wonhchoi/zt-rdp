package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultPort                = 7443
	DefaultWireGuardKeepalive  = 25
	DefaultWireGuardMTU        = 1420
	DefaultMaxCertTTL          = "15m"
	DefaultLogMaxSizeMB        = 100
	DefaultLogMaxBackups       = 5
	DefaultLogMaxAgeDays       = 7
	DefaultPreferredCodec      = "h265"
	DefaultFPS                 = 60
	DefaultMaxBitrateMbps      = 50
	DefaultRestoreDisplayGrace = "3s"
	wireGuardKeyDecodedLenByte = 32
)

var DefaultRequiredExtensions = []string{
	"source-ip@corp.local",
	"sso-user@corp.local",
	"session-id@corp.local",
}

// DefaultPaths returns OS-appropriate default paths for config, keys, state, and audit logs.
func DefaultPaths() (configDir, logDir string) {
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if strings.TrimSpace(base) == "" {
			base = `C:\ProgramData`
		}
		dir := filepath.Join(base, "zt-rdp")
		return dir, filepath.Join(dir, "logs")
	}
	return "/etc/zt-rdp", "/var/log/zt-rdp"
}

// DefaultConfigPath returns the OS-appropriate default config.yaml path.
func DefaultConfigPath() string {
	cfgDir, _ := DefaultPaths()
	return filepath.Join(cfgDir, "config.yaml")
}

// WireGuardConfig configures an embedded userspace WireGuard tunnel that dials
// outbound to the bastion with no OS adapter/Wintun and no OS listening TCP port.
type WireGuardConfig struct {
	PrivateKeyPath      string   `yaml:"private_key_path"`
	PresharedKeyPath    string   `yaml:"preshared_key_path,omitempty"`
	Address             string   `yaml:"address"`
	Port                int      `yaml:"port"`
	PeerPublicKey       string   `yaml:"peer_public_key"`
	Endpoint            string   `yaml:"endpoint"`
	AllowedIPs          []string `yaml:"allowed_ips"`
	PersistentKeepalive *int     `yaml:"persistent_keepalive,omitempty"`
	MTU                 int      `yaml:"mtu"`
}

// BootstrapConfig configures one-time host enrollment with zt-sshd-bastion.
type BootstrapConfig struct {
	BastionURL       string            `yaml:"bastion_url"`
	Key              string            `yaml:"key,omitempty"`
	KeyPath          string            `yaml:"key_path,omitempty"`
	Hostname         string            `yaml:"hostname,omitempty"`
	Port             int               `yaml:"port,omitempty"`
	ListenAddr       string            `yaml:"listen_addr,omitempty"`
	WGPrivateKeyPath string            `yaml:"wg_private_key_path,omitempty"`
	StatePath        string            `yaml:"state_path,omitempty"`
	Tags             map[string]string `yaml:"tags,omitempty"`
	InsecureSkipTLS  bool              `yaml:"insecure_skip_tls,omitempty"`
}

// MediaConfig configures remote desktop capture, encoding, and worker behavior.
type MediaConfig struct {
	PreferredCodec      string `yaml:"preferred_codec,omitempty"`
	DefaultFPS          int    `yaml:"default_fps,omitempty"`
	MaxBitrateMbps      int    `yaml:"max_bitrate_mbps,omitempty"`
	RestoreDisplayGrace string `yaml:"restore_display_grace,omitempty"`
	SyntheticWorker     bool   `yaml:"synthetic_worker,omitempty"`
}

// Config holds runtime settings for zt-rdp.
type Config struct {
	ListenAddr         string           `yaml:"listen_addr,omitempty"`
	WireGuard          *WireGuardConfig `yaml:"wireguard,omitempty"`
	Bootstrap          *BootstrapConfig `yaml:"bootstrap,omitempty"`
	UserCAPath         string           `yaml:"user_ca_path"`
	HostKeyPath        string           `yaml:"host_key_path"`
	AuditLogPath       string           `yaml:"audit_log_path"`
	LogMaxSizeMB       int              `yaml:"log_max_size_mb"`
	LogMaxBackups      int              `yaml:"log_max_backups"`
	LogMaxAgeDays      int              `yaml:"log_max_age_days"`
	MaxCertTTL         string           `yaml:"max_cert_ttl,omitempty"`
	AllowedPrincipals  []string         `yaml:"allowed_principals,omitempty"`
	RequiredExtensions []string         `yaml:"required_extensions"`
	Media              MediaConfig      `yaml:"media,omitempty"`
}

// Default returns a Config populated with OS-appropriate defaults.
func Default() Config {
	cfgDir, logDir := DefaultPaths()
	exts := make([]string, len(DefaultRequiredExtensions))
	copy(exts, DefaultRequiredExtensions)
	return Config{
		UserCAPath:         filepath.Join(cfgDir, "user_ca.pub"),
		HostKeyPath:        filepath.Join(cfgDir, "ssh_host_ed25519_key"),
		AuditLogPath:       filepath.Join(logDir, "audit.ndjson"),
		LogMaxSizeMB:       DefaultLogMaxSizeMB,
		LogMaxBackups:      DefaultLogMaxBackups,
		LogMaxAgeDays:      DefaultLogMaxAgeDays,
		MaxCertTTL:         DefaultMaxCertTTL,
		RequiredExtensions: exts,
		Media: MediaConfig{
			PreferredCodec:      DefaultPreferredCodec,
			DefaultFPS:          DefaultFPS,
			MaxBitrateMbps:      DefaultMaxBitrateMbps,
			RestoreDisplayGrace: DefaultRestoreDisplayGrace,
		},
	}
}

// MaxCertTTLDuration parses MaxCertTTL into a time.Duration.
func (c Config) MaxCertTTLDuration() (time.Duration, error) {
	raw := strings.TrimSpace(c.MaxCertTTL)
	if raw == "" {
		raw = DefaultMaxCertTTL
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid max_cert_ttl %q: %w", c.MaxCertTTL, err)
	}
	if d < time.Second {
		return 0, fmt.Errorf("max_cert_ttl must be >= 1s, got %s", d)
	}
	return d, nil
}

// RestoreDisplayGraceDuration parses Media.RestoreDisplayGrace into a time.Duration.
func (m MediaConfig) RestoreDisplayGraceDuration() (time.Duration, error) {
	raw := strings.TrimSpace(m.RestoreDisplayGrace)
	if raw == "" {
		raw = DefaultRestoreDisplayGrace
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid media.restore_display_grace %q: %w", m.RestoreDisplayGrace, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("media.restore_display_grace must be >= 0, got %s", d)
	}
	return d, nil
}

// Load reads configuration from a YAML file, applies defaults and env overrides, and validates it.
func Load(path string) (Config, error) {
	cfg := Default()

	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}

	if len(bytes.TrimSpace(data)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
			return Config{}, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	for i, ext := range cfg.RequiredExtensions {
		cfg.RequiredExtensions[i] = strings.TrimSpace(ext)
	}
	for i, p := range cfg.AllowedPrincipals {
		cfg.AllowedPrincipals[i] = strings.TrimSpace(p)
	}

	if cfg.WireGuard != nil {
		cfg.WireGuard.ApplyDefaults()
	}
	if cfg.Bootstrap != nil {
		cfg.Bootstrap.ApplyDefaults()
	}
	cfg.Media.ApplyDefaults()

	if err := cfg.ApplyEnv(); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("invalid config: %w", err)
	}
	return cfg, nil
}

// ApplyDefaults fills unset optional MediaConfig fields.
func (m *MediaConfig) ApplyDefaults() {
	m.PreferredCodec = strings.ToLower(strings.TrimSpace(m.PreferredCodec))
	if m.PreferredCodec == "" {
		m.PreferredCodec = DefaultPreferredCodec
	}
	if m.DefaultFPS == 0 {
		m.DefaultFPS = DefaultFPS
	}
	if m.MaxBitrateMbps == 0 {
		m.MaxBitrateMbps = DefaultMaxBitrateMbps
	}
	if strings.TrimSpace(m.RestoreDisplayGrace) == "" {
		m.RestoreDisplayGrace = DefaultRestoreDisplayGrace
	}
}

// ApplyDefaults fills unset optional BootstrapConfig fields.
func (b *BootstrapConfig) ApplyDefaults() {
	cfgDir, _ := DefaultPaths()
	b.BastionURL = strings.TrimRight(strings.TrimSpace(b.BastionURL), "/")
	if b.Port == 0 {
		b.Port = DefaultPort
	}
	if strings.TrimSpace(b.WGPrivateKeyPath) == "" {
		b.WGPrivateKeyPath = filepath.Join(cfgDir, "wg_private.key")
	}
	if strings.TrimSpace(b.StatePath) == "" {
		b.StatePath = filepath.Join(cfgDir, "enrolled.yaml")
	}
}

// ApplyDefaults fills unset optional WireGuardConfig fields.
func (w *WireGuardConfig) ApplyDefaults() {
	if w.Port == 0 {
		w.Port = DefaultPort
	}
	if w.PersistentKeepalive == nil {
		k := DefaultWireGuardKeepalive
		w.PersistentKeepalive = &k
	}
	if w.MTU == 0 {
		w.MTU = DefaultWireGuardMTU
	}
}

// ParseAddress parses Address as an IP ("10.100.0.10") or CIDR ("10.100.0.10/32").
func (w WireGuardConfig) ParseAddress() (netip.Addr, error) {
	raw := strings.TrimSpace(w.Address)
	if raw == "" {
		return netip.Addr{}, errors.New("wireguard.address is required")
	}
	if strings.Contains(raw, "/") {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("wireguard.address %q is invalid: %w", w.Address, err)
		}
		return prefix.Addr(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("wireguard.address %q is invalid: %w", w.Address, err)
	}
	return addr, nil
}

// ApplyEnv overrides configuration fields with ZT_RDP_* environment variables.
func (c *Config) ApplyEnv() error {
	if v := strings.TrimSpace(os.Getenv("ZT_RDP_LISTEN_ADDR")); v != "" {
		c.ListenAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("ZT_RDP_USER_CA_PATH")); v != "" {
		c.UserCAPath = v
	}
	if v := strings.TrimSpace(os.Getenv("ZT_RDP_HOST_KEY_PATH")); v != "" {
		c.HostKeyPath = v
	}
	if v := strings.TrimSpace(os.Getenv("ZT_RDP_AUDIT_LOG_PATH")); v != "" {
		c.AuditLogPath = v
	}
	if v := strings.TrimSpace(os.Getenv("ZT_RDP_BOOTSTRAP_KEY")); v != "" && c.Bootstrap != nil {
		c.Bootstrap.Key = v
	}
	if v := strings.TrimSpace(os.Getenv("ZT_RDP_LOG_MAX_SIZE_MB")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid ZT_RDP_LOG_MAX_SIZE_MB %q: %w", v, err)
		}
		c.LogMaxSizeMB = n
	}
	if v := strings.TrimSpace(os.Getenv("ZT_RDP_LOG_MAX_BACKUPS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid ZT_RDP_LOG_MAX_BACKUPS %q: %w", v, err)
		}
		c.LogMaxBackups = n
	}
	if v := strings.TrimSpace(os.Getenv("ZT_RDP_LOG_MAX_AGE_DAYS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid ZT_RDP_LOG_MAX_AGE_DAYS %q: %w", v, err)
		}
		c.LogMaxAgeDays = n
	}
	if v, ok := os.LookupEnv("ZT_RDP_REQUIRED_EXTENSIONS"); ok {
		parts := strings.Split(v, ",")
		exts := make([]string, 0, len(parts))
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				exts = append(exts, trimmed)
			}
		}
		if err := validateRequiredExtensions(exts); err != nil {
			return fmt.Errorf("ZT_RDP_REQUIRED_EXTENSIONS: %w", err)
		}
		c.RequiredExtensions = exts
	}
	return nil
}

// Validate checks that all settings are complete and safe.
func (c Config) Validate() error {
	hasListen := strings.TrimSpace(c.ListenAddr) != ""
	hasWG := c.WireGuard != nil
	hasBootstrap := c.Bootstrap != nil

	if hasWG && hasListen {
		return errors.New("listen_addr cannot be set when wireguard is enabled")
	}
	if hasBootstrap && !hasWG && !hasListen {
		if err := c.Bootstrap.Validate(); err != nil {
			return err
		}
	} else if !hasWG && !hasListen {
		return errors.New("either wireguard configuration, listen_addr, or bootstrap configuration is required")
	}

	if hasListen {
		host, portStr, err := net.SplitHostPort(c.ListenAddr)
		if err != nil {
			return fmt.Errorf("listen_addr %q must be host:port: %w", c.ListenAddr, err)
		}
		if strings.TrimSpace(host) == "" {
			return fmt.Errorf("listen_addr %q must bind to an explicit IP address (not wildcard)", c.ListenAddr)
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
			return fmt.Errorf("listen_addr %q must not bind to unspecified address %s", c.ListenAddr, ip)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("listen_addr %q has invalid port %q", c.ListenAddr, portStr)
		}
	}

	if hasWG {
		if err := c.WireGuard.Validate(); err != nil {
			return err
		}
	}

	if strings.TrimSpace(c.UserCAPath) == "" {
		return errors.New("user_ca_path is required")
	}
	if strings.TrimSpace(c.HostKeyPath) == "" {
		return errors.New("host_key_path is required")
	}
	if strings.TrimSpace(c.AuditLogPath) == "" {
		return errors.New("audit_log_path is required")
	}
	if c.LogMaxSizeMB <= 0 {
		return fmt.Errorf("log_max_size_mb must be > 0, got %d", c.LogMaxSizeMB)
	}
	if c.LogMaxBackups < 0 {
		return fmt.Errorf("log_max_backups must be >= 0, got %d", c.LogMaxBackups)
	}
	if c.LogMaxAgeDays < 0 {
		return fmt.Errorf("log_max_age_days must be >= 0, got %d", c.LogMaxAgeDays)
	}
	if _, err := c.MaxCertTTLDuration(); err != nil {
		return err
	}
	if err := validateRequiredExtensions(c.RequiredExtensions); err != nil {
		return fmt.Errorf("required_extensions: %w", err)
	}
	if err := c.Media.Validate(); err != nil {
		return err
	}
	return nil
}

// Validate checks MediaConfig fields.
func (m MediaConfig) Validate() error {
	codec := strings.ToLower(strings.TrimSpace(m.PreferredCodec))
	if codec == "" {
		codec = DefaultPreferredCodec
	}
	if codec != "h264" && codec != "h265" && codec != "hevc" {
		return fmt.Errorf("media.preferred_codec %q must be h264, h265, or hevc", m.PreferredCodec)
	}
	fps := m.DefaultFPS
	if fps == 0 {
		fps = DefaultFPS
	}
	if fps < 1 || fps > 120 {
		return fmt.Errorf("media.default_fps must be between 1 and 120, got %d", m.DefaultFPS)
	}
	mbps := m.MaxBitrateMbps
	if mbps == 0 {
		mbps = DefaultMaxBitrateMbps
	}
	if mbps < 1 || mbps > 100 {
		return fmt.Errorf("media.max_bitrate_mbps must be between 1 and 100, got %d", m.MaxBitrateMbps)
	}
	if _, err := m.RestoreDisplayGraceDuration(); err != nil {
		return err
	}
	return nil
}

func validateRequiredExtensions(exts []string) error {
	if len(exts) == 0 {
		return errors.New("must contain at least one extension")
	}
	present := make(map[string]bool, len(exts))
	for i, ext := range exts {
		trimmed := strings.TrimSpace(ext)
		if trimmed == "" {
			return fmt.Errorf("entry [%d] must not be empty", i)
		}
		present[trimmed] = true
	}
	for _, req := range DefaultRequiredExtensions {
		if !present[req] {
			return fmt.Errorf("cannot remove mandatory extension %q", req)
		}
	}
	return nil
}

// Validate checks embedded WireGuard configuration settings.
func (w WireGuardConfig) Validate() error {
	if strings.TrimSpace(w.PrivateKeyPath) == "" {
		return errors.New("wireguard.private_key_path is required")
	}
	addr, err := w.ParseAddress()
	if err != nil {
		return err
	}
	if addr.IsUnspecified() {
		return fmt.Errorf("wireguard.address %q must not be unspecified", w.Address)
	}
	if w.Port < 1 || w.Port > 65535 {
		return fmt.Errorf("wireguard.port must be between 1 and 65535, got %d", w.Port)
	}
	if err := validateBase64Key("wireguard.peer_public_key", w.PeerPublicKey); err != nil {
		return err
	}
	epHost, epPortStr, err := net.SplitHostPort(w.Endpoint)
	if err != nil || strings.TrimSpace(epHost) == "" {
		return fmt.Errorf("wireguard.endpoint %q must be host:port", w.Endpoint)
	}
	epPort, err := strconv.Atoi(epPortStr)
	if err != nil || epPort < 1 || epPort > 65535 {
		return fmt.Errorf("wireguard.endpoint %q has invalid port %q", w.Endpoint, epPortStr)
	}
	if len(w.AllowedIPs) == 0 {
		return errors.New("wireguard.allowed_ips must contain at least one CIDR prefix")
	}
	for i, cidr := range w.AllowedIPs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			return fmt.Errorf("wireguard.allowed_ips[%d] %q is invalid CIDR: %w", i, cidr, err)
		}
		if prefix.Bits() == 0 {
			return fmt.Errorf("wireguard.allowed_ips[%d] %q must not route all traffic (default route rejected)", i, cidr)
		}
	}
	if w.PersistentKeepalive != nil && *w.PersistentKeepalive < 0 {
		return fmt.Errorf("wireguard.persistent_keepalive must be >= 0, got %d", *w.PersistentKeepalive)
	}
	if w.MTU < 1280 || w.MTU > 1500 {
		return fmt.Errorf("wireguard.mtu must be between 1280 and 1500, got %d", w.MTU)
	}
	return nil
}

func validateBase64Key(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%s is required", field)
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return fmt.Errorf("%s must be valid base64: %w", field, err)
	}
	if len(decoded) != wireGuardKeyDecodedLenByte {
		return fmt.Errorf("%s must decode to %d bytes, got %d", field, wireGuardKeyDecodedLenByte, len(decoded))
	}
	return nil
}

// Validate checks Bootstrap configuration settings prior to enrollment.
func (b BootstrapConfig) Validate() error {
	u, err := url.Parse(strings.TrimSpace(b.BastionURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("bootstrap.bastion_url %q must be an absolute http(s) URL", b.BastionURL)
	}
	if b.Port < 1 || b.Port > 65535 {
		return fmt.Errorf("bootstrap.port must be between 1 and 65535, got %d", b.Port)
	}
	if strings.TrimSpace(b.WGPrivateKeyPath) == "" {
		return errors.New("bootstrap.wg_private_key_path is required")
	}
	if strings.TrimSpace(b.StatePath) == "" {
		return errors.New("bootstrap.state_path is required")
	}
	if strings.TrimSpace(b.Key) == "" && strings.TrimSpace(b.KeyPath) == "" {
		if _, err := os.Stat(b.StatePath); err != nil {
			return errors.New("bootstrap.key or bootstrap.key_path is required for initial enrollment")
		}
	}
	return nil
}
