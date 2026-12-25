package rdpserver

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

const maxKeyFileBytes = 64 * 1024

// LoadOrGenerateHostKey loads an existing Ed25519 host key from path, or generates
// and atomically persists a new one with mode 0600 if path does not exist.
func LoadOrGenerateHostKey(path string) (ssh.Signer, error) {
	keyBytes, err := readPrivateKeyFile(path)
	if err == nil {
		signer, err := ssh.ParsePrivateKey(keyBytes)
		if err != nil {
			return nil, fmt.Errorf("parse host key %q: %w", path, err)
		}
		return signer, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("open host key %q: %w", path, err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create host key directory %q: %w", dir, err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 host key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, fmt.Errorf("marshal ed25519 host key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(block)

	if err := writePrivateFileAtomic(path, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("persist host key to %q: %w", path, err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("create signer from generated host key: %w", err)
	}
	return signer, nil
}
