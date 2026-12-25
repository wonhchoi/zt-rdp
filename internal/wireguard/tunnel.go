package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"zt-rdp/internal/config"
)

const (
	keyDecodedBytes = 32
	maxKeyFileBytes = 64 * 1024
)

var endpointRefreshInterval = 5 * time.Minute

// Tunnel runs an embedded userspace WireGuard interface backed by gVisor netstack.
// It initiates outbound UDP traffic to the bastion peer without creating an OS adapter
// (no Wintun driver) or opening any OS-level listening TCP port.
type Tunnel struct {
	dev         *device.Device
	net         *netstack.Net
	addr        netip.Addr
	stopRefresh context.CancelFunc
	refreshWG   sync.WaitGroup
}

// Start initializes and brings up the embedded WireGuard tunnel.
func Start(cfg config.WireGuardConfig, log *slog.Logger) (*Tunnel, error) {
	if log == nil {
		log = slog.Default()
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid wireguard config: %w", err)
	}

	localAddr, err := cfg.ParseAddress()
	if err != nil {
		return nil, err
	}

	privHex, err := loadKeyFileHex(cfg.PrivateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load wireguard private key: %w", err)
	}

	peerPubHex, err := decodeKeyBase64Hex(cfg.PeerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("decode wireguard peer public key: %w", err)
	}

	var pskHex string
	if strings.TrimSpace(cfg.PresharedKeyPath) != "" {
		pskHex, err = loadKeyFileHex(cfg.PresharedKeyPath)
		if err != nil {
			return nil, fmt.Errorf("load wireguard preshared key: %w", err)
		}
	}

	resolvedEndpoint, err := net.ResolveUDPAddr("udp", cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("resolve wireguard endpoint %q: %w", cfg.Endpoint, err)
	}

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{localAddr}, nil, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("create userspace WireGuard netstack: %w", err)
	}

	wgLogger := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf: func(format string, args ...any) {
			log.Error("wireguard", "msg", fmt.Sprintf(format, args...))
		},
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), wgLogger)

	var uapi strings.Builder
	fmt.Fprintf(&uapi, "private_key=%s\n", privHex)
	fmt.Fprintf(&uapi, "public_key=%s\n", peerPubHex)
	if pskHex != "" {
		fmt.Fprintf(&uapi, "preshared_key=%s\n", pskHex)
	}
	fmt.Fprintf(&uapi, "endpoint=%s\n", resolvedEndpoint.String())
	if cfg.PersistentKeepalive != nil && *cfg.PersistentKeepalive > 0 {
		fmt.Fprintf(&uapi, "persistent_keepalive_interval=%d\n", *cfg.PersistentKeepalive)
	}
	for _, cidr := range cfg.AllowedIPs {
		fmt.Fprintf(&uapi, "allowed_ip=%s\n", strings.TrimSpace(cidr))
	}

	if err := dev.IpcSet(uapi.String()); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure wireguard device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("start wireguard device: %w", err)
	}

	log.Info("embedded wireguard tunnel started",
		"tunnel_addr", localAddr.String(),
		"endpoint", resolvedEndpoint.String(),
		"keepalive_s", *cfg.PersistentKeepalive,
		"mtu", cfg.MTU,
	)

	t := &Tunnel{
		dev:  dev,
		net:  tnet,
		addr: localAddr,
	}

	// Periodically re-resolve hostname endpoints without churning on round-robin DNS.
	if epHost, epPort, err := net.SplitHostPort(cfg.Endpoint); err == nil && net.ParseIP(epHost) == nil {
		refreshCtx, cancel := context.WithCancel(context.Background())
		t.stopRefresh = cancel
		currentIP := resolvedEndpoint.AddrPort().Addr().Unmap()
		currentEndpoint := resolvedEndpoint.String()
		t.refreshWG.Add(1)
		go func() {
			defer t.refreshWG.Done()
			ticker := time.NewTicker(endpointRefreshInterval)
			defer ticker.Stop()
			for {
				select {
				case <-refreshCtx.Done():
					return
				case <-ticker.C:
					ipAddrs, err := net.DefaultResolver.LookupIPAddr(refreshCtx, epHost)
					if err != nil {
						if refreshCtx.Err() != nil {
							return
						}
						log.Warn("failed to re-resolve wireguard endpoint", "endpoint", cfg.Endpoint, "error", err)
						continue
					}
					stillValid := false
					var firstValid netip.Addr
					for _, ia := range ipAddrs {
						addr, ok := netip.AddrFromSlice(ia.IP)
						if !ok {
							continue
						}
						addr = addr.Unmap()
						if !firstValid.IsValid() {
							firstValid = addr
						}
						if addr == currentIP {
							stillValid = true
							break
						}
					}
					if stillValid || !firstValid.IsValid() {
						continue
					}
					next := net.JoinHostPort(firstValid.String(), epPort)
					update := fmt.Sprintf("public_key=%s\nendpoint=%s\n", peerPubHex, next)
					if err := dev.IpcSet(update); err != nil {
						log.Error("failed to update wireguard endpoint", "endpoint", next, "error", err)
						continue
					}
					log.Info("updated wireguard peer endpoint", "old", currentEndpoint, "new", next)
					currentIP = firstValid
					currentEndpoint = next
				}
			}
		}()
	}

	return t, nil
}

// ListenTCP opens a TCP listener strictly inside the in-memory WireGuard netstack.
func (t *Tunnel) ListenTCP(port int) (net.Listener, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid wireguard listen port %d: must be between 1 and 65535", port)
	}
	addrPort := netip.AddrPortFrom(t.addr, uint16(port))
	ln, err := t.net.ListenTCPAddrPort(addrPort)
	if err != nil {
		return nil, fmt.Errorf("listen on in-tunnel address %s: %w", addrPort, err)
	}
	return ln, nil
}

// Net returns the underlying userspace netstack.
func (t *Tunnel) Net() *netstack.Net {
	return t.net
}

// Addr returns the local tunnel IP address.
func (t *Tunnel) Addr() netip.Addr {
	return t.addr
}

// Close stops endpoint re-resolution, shuts down the WireGuard device, and releases its UDP socket.
func (t *Tunnel) Close() {
	if t.stopRefresh != nil {
		t.stopRefresh()
		t.refreshWG.Wait()
	}
	if t.dev != nil {
		t.dev.Close()
	}
}

func decodeKeyBase64Hex(raw string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid base64 key: %w", err)
	}
	if len(decoded) != keyDecodedBytes {
		return "", fmt.Errorf("expected %d-byte key, got %d bytes", keyDecodedBytes, len(decoded))
	}
	return hex.EncodeToString(decoded), nil
}
