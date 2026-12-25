package bootstrap

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"zt-rdp/internal/config"
	"zt-rdp/internal/rdpserver"
)

const (
	keyDecodedBytes = 32
	maxFileBytes    = 64 * 1024
)

type registerRequest struct {
	Hostname      string            `json:"hostname"`
	SSHHostKey    string            `json:"ssh_host_key"`
	WGPublicKey   string            `json:"wg_public_key,omitempty"`
	ListenAddr    string            `json:"listen_addr,omitempty"`
	Port          int               `json:"port"`
	Tags          map[string]string `json:"tags,omitempty"`
	OSInfo        string            `json:"os_info,omitempty"`
	ZTSSHDVersion string            `json:"zt_sshd_version,omitempty"`
}

type registerWGConfig struct {
	Address             string   `json:"address"`
	Port                int      `json:"port"`
	PeerPublicKey       string   `json:"peer_public_key"`
	Endpoint            string   `json:"endpoint"`
	AllowedIPs          []string `json:"allowed_ips"`
	PersistentKeepalive *int     `json:"persistent_keepalive,omitempty"`
	MTU                 int      `json:"mtu"`
}

type registerResponse struct {
	ServerID           string            `json:"server_id"`
	ServerName         string            `json:"server_name"`
	RegistrationStatus string            `json:"registration_status"`
	ConnectionMode     string            `json:"connection_mode"`
	AssignedHost       string            `json:"assigned_host"`
	Port               int               `json:"port"`
	UserCAPub          string            `json:"user_ca_pub"`
	MaxCertTTL         string            `json:"max_cert_ttl"`
	RequiredExtensions []string          `json:"required_extensions"`
	WireGuard          *registerWGConfig `json:"wireguard,omitempty"`
}

type enrolledState struct {
	ServerID           string                  `yaml:"server_id"`
	ServerName         string                  `yaml:"server_name"`
	RegistrationStatus string                  `yaml:"registration_status"`
	ConnectionMode     string                  `yaml:"connection_mode"`
	ListenAddr         string                  `yaml:"listen_addr,omitempty"`
	WireGuard          *config.WireGuardConfig `yaml:"wireguard,omitempty"`
	MaxCertTTL         string                  `yaml:"max_cert_ttl,omitempty"`
	RequiredExtensions []string                `yaml:"required_extensions,omitempty"`
}

// EnsureEnrolled loads persisted enrollment state when present, or performs one-time
// bootstrap registration with zt-sshd-bastion (POST /api/v1/bootstrap/register), writes
// user_ca.pub and enrolled.yaml, and populates cfg with the assigned tunnel/listen config.
func EnsureEnrolled(ctx context.Context, cfg *config.Config, version string, log *slog.Logger) error {
	if cfg.Bootstrap == nil {
		return nil
	}
	if log == nil {
		log = slog.Default()
	}
	b := cfg.Bootstrap
	b.ApplyDefaults()

	if st, err := loadState(b.StatePath); err == nil {
		applyState(cfg, st)
		log.Info("loaded persisted bastion enrollment",
			"server_id", st.ServerID,
			"server_name", st.ServerName,
			"connection_mode", st.ConnectionMode,
			"state_path", b.StatePath,
		)
		return cfg.Validate()
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("load enrollment state %q: %w", b.StatePath, err)
	}

	rawKey, err := loadBootstrapKey(*b)
	if err != nil {
		return err
	}

	hostSigner, err := rdpserver.LoadOrGenerateHostKey(cfg.HostKeyPath)
	if err != nil {
		return fmt.Errorf("ensure SSH host key: %w", err)
	}
	hostPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())))

	_, wgPubB64, err := loadOrGenerateWGKeypair(b.WGPrivateKeyPath)
	if err != nil {
		return fmt.Errorf("ensure WireGuard keypair: %w", err)
	}

	hostname := strings.TrimSpace(b.Hostname)
	if hostname == "" {
		hostname, err = os.Hostname()
		if err != nil || strings.TrimSpace(hostname) == "" {
			return errors.New("bootstrap.hostname is empty and os.Hostname() failed")
		}
	}

	// Tag as zt-rdp/rdp while letting explicit operator tags take precedence.
	tags := make(map[string]string, len(b.Tags)+2)
	tags["agent"] = "zt-rdp"
	tags["protocol"] = "rdp"
	for k, v := range b.Tags {
		tags[k] = v
	}

	reqBody := registerRequest{
		Hostname:      hostname,
		SSHHostKey:    hostPub,
		WGPublicKey:   wgPubB64,
		ListenAddr:    strings.TrimSpace(b.ListenAddr),
		Port:          b.Port,
		Tags:          tags,
		OSInfo:        runtime.GOOS + "/" + runtime.GOARCH,
		ZTSSHDVersion: "zt-rdp/" + version,
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}

	endpoint := strings.TrimRight(b.BastionURL, "/") + "/api/v1/bootstrap/register"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+rawKey)

	httpClient := &http.Client{Timeout: 20 * time.Second}
	if b.InsecureSkipTLS {
		httpClient.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // explicit lab opt-in
		}
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("register with bastion %q: %w", endpoint, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("bastion registration failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var reg registerResponse
	if err := json.Unmarshal(respBytes, &reg); err != nil {
		return fmt.Errorf("decode bastion registration response: %w", err)
	}
	caRaw := strings.TrimSpace(reg.UserCAPub)
	if caRaw == "" {
		return errors.New("bastion registration response missing user_ca_pub")
	}
	if _, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(caRaw)); err != nil {
		return fmt.Errorf("bastion registration returned invalid user_ca_pub: %w", err)
	} else if len(bytes.TrimSpace(rest)) > 0 {
		return errors.New("bastion registration returned multiple keys in user_ca_pub")
	}

	st := enrolledState{
		ServerID:           reg.ServerID,
		ServerName:         reg.ServerName,
		RegistrationStatus: reg.RegistrationStatus,
		ConnectionMode:     reg.ConnectionMode,
		MaxCertTTL:         reg.MaxCertTTL,
		RequiredExtensions: reg.RequiredExtensions,
	}
	if reg.ConnectionMode == "wireguard" && reg.WireGuard != nil {
		wgCfg := config.WireGuardConfig{
			PrivateKeyPath:      b.WGPrivateKeyPath,
			Address:             reg.WireGuard.Address,
			Port:                reg.WireGuard.Port,
			PeerPublicKey:       reg.WireGuard.PeerPublicKey,
			Endpoint:            reg.WireGuard.Endpoint,
			AllowedIPs:          reg.WireGuard.AllowedIPs,
			PersistentKeepalive: reg.WireGuard.PersistentKeepalive,
			MTU:                 reg.WireGuard.MTU,
		}
		wgCfg.ApplyDefaults()
		st.WireGuard = &wgCfg
	} else {
		st.ListenAddr = fmt.Sprintf("%s:%d", reg.AssignedHost, reg.Port)
	}

	// Validate candidate configuration BEFORE persisting user_ca.pub or enrolled.yaml.
	candidate := *cfg
	applyState(&candidate, st)
	if err := candidate.Validate(); err != nil {
		return fmt.Errorf("bastion registration returned invalid configuration: %w", err)
	}

	if err := writeFileAtomic(cfg.UserCAPath, []byte(caRaw+"\n"), 0o644); err != nil {
		return fmt.Errorf("write user_ca.pub %q: %w", cfg.UserCAPath, err)
	}

	stateYAML, err := yaml.Marshal(st)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(b.StatePath, stateYAML, 0o600); err != nil {
		return fmt.Errorf("write enrollment state %q: %w", b.StatePath, err)
	}

	*cfg = candidate
	if reg.RegistrationStatus == "quarantined" {
		log.Warn("host registered with bastion in QUARANTINE — awaiting administrator approval before remote desktop connections are permitted",
			"server_id", reg.ServerID,
			"server_name", reg.ServerName,
			"assigned_host", reg.AssignedHost,
			"connection_mode", reg.ConnectionMode,
		)
	} else {
		log.Info("host enrolled with bastion",
			"server_id", reg.ServerID,
			"server_name", reg.ServerName,
			"status", reg.RegistrationStatus,
			"assigned_host", reg.AssignedHost,
		)
	}
	return nil
}

func applyState(cfg *config.Config, st enrolledState) {
	if st.WireGuard != nil {
		wgCopy := *st.WireGuard
		wgCopy.ApplyDefaults()
		cfg.WireGuard = &wgCopy
		cfg.ListenAddr = ""
	} else if st.ListenAddr != "" {
		cfg.ListenAddr = st.ListenAddr
		cfg.WireGuard = nil
	}
	if strings.TrimSpace(st.MaxCertTTL) != "" {
		cfg.MaxCertTTL = st.MaxCertTTL
	}
	if len(st.RequiredExtensions) > 0 {
		cfg.RequiredExtensions = st.RequiredExtensions
	}
}

func loadBootstrapKey(b config.BootstrapConfig) (string, error) {
	if k := strings.TrimSpace(b.Key); k != "" {
		return k, nil
	}
	if p := strings.TrimSpace(b.KeyPath); p != "" {
		raw, err := readRegularFile(p, true)
		if err != nil {
			return "", fmt.Errorf("read bootstrap key %q: %w", p, err)
		}
		k := strings.TrimSpace(string(raw))
		if k == "" {
			return "", fmt.Errorf("bootstrap key file %q is empty", p)
		}
		return k, nil
	}
	return "", errors.New("bootstrap.key or bootstrap.key_path is required for enrollment")
}

func loadState(path string) (enrolledState, error) {
	raw, err := readRegularFile(path, true)
	if err != nil {
		return enrolledState{}, err
	}
	var st enrolledState
	if err := yaml.Unmarshal(raw, &st); err != nil {
		return enrolledState{}, err
	}
	return st, nil
}

func loadOrGenerateWGKeypair(privPath string) (privBytes []byte, pubB64 string, err error) {
	raw, readErr := readRegularFile(privPath, true)
	if readErr == nil {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(decoded) != keyDecodedBytes {
			return nil, "", fmt.Errorf("invalid WireGuard private key in %q", privPath)
		}
		pub, err := curve25519.X25519(decoded, curve25519.Basepoint)
		if err != nil {
			return nil, "", err
		}
		return decoded, base64.StdEncoding.EncodeToString(pub), nil
	}
	if !errors.Is(readErr, os.ErrNotExist) {
		return nil, "", readErr
	}

	privBytes = make([]byte, keyDecodedBytes)
	if _, err := rand.Read(privBytes); err != nil {
		return nil, "", err
	}
	privBytes[0] &= 248
	privBytes[31] &= 127
	privBytes[31] |= 64

	if err := writeFileAtomic(privPath, []byte(base64.StdEncoding.EncodeToString(privBytes)+"\n"), 0o600); err != nil {
		return nil, "", err
	}
	pub, err := curve25519.X25519(privBytes, curve25519.Basepoint)
	if err != nil {
		return nil, "", err
	}
	return privBytes, base64.StdEncoding.EncodeToString(pub), nil
}
