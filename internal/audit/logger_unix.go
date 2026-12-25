//go:build !windows

package audit

import (
	"fmt"
	"os"
	"syscall"
)

func ensureSafeLogFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return fmt.Errorf("open audit log %q: %w", path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat audit log %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("audit log %q must be a regular file", path)
	}
	if info.Mode().Perm()&0o027 != 0 {
		return fmt.Errorf("audit log %q has overly permissive mode %#o (expected 0640 or stricter)", path, info.Mode().Perm())
	}
	return nil
}
