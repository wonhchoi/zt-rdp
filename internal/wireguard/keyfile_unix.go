//go:build !windows

package wireguard

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

func loadKeyFileHex(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("key file %q must be a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("key file %q has overly permissive mode %#o (expected 0600)", path, info.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxKeyFileBytes {
		return "", fmt.Errorf("key file %q exceeds maximum size of %d bytes", path, maxKeyFileBytes)
	}
	return decodeKeyBase64Hex(string(raw))
}
