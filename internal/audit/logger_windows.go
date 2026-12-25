//go:build windows

package audit

import "zt-rdp/internal/winsec"

func ensureSafeLogFile(path string) error {
	return winsec.EnsureSafeLogFile(path)
}
