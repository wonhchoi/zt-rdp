package wireguard

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/curve25519"

	"zt-rdp/internal/config"
)

func genKeypair(t *testing.T) (privB64, pubB64 string) {
	t.Helper()
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		t.Fatal(err)
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub)
}

func TestTunnelStartAndListenTCP(t *testing.T) {
	dir := t.TempDir()
	priv, _ := genKeypair(t)
	_, peerPub := genKeypair(t)
	privPath := filepath.Join(dir, "wg_private.key")
	if err := os.WriteFile(privPath, []byte(priv+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tun, err := Start(config.WireGuardConfig{
		PrivateKeyPath: privPath,
		Address:        "10.100.0.50",
		Port:           7443,
		PeerPublicKey:  peerPub,
		Endpoint:       "127.0.0.1:51899",
		AllowedIPs:     []string{"10.100.0.1/32"},
	}, nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer tun.Close()

	ln, err := tun.ListenTCP(7443)
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	if tun.Addr().String() != "10.100.0.50" {
		t.Fatalf("unexpected tunnel addr: %s", tun.Addr())
	}
}

func TestLoadKeyFileRejectsPermissiveAndInvalid(t *testing.T) {
	dir := t.TempDir()
	priv, _ := genKeypair(t)
	p := filepath.Join(dir, "wg.key")
	if err := os.WriteFile(p, []byte(priv+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKeyFileHex(p); err == nil {
		t.Fatal("expected error for mode 0644 key file")
	}
	if _, err := decodeKeyBase64Hex("not-valid-base64!!!"); err == nil {
		t.Fatal("expected error for invalid base64")
	}
	if _, err := decodeKeyBase64Hex(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("expected error for short key")
	}
}
