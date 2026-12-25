//go:build windows

package bootstrap

import (
	"os"

	"zt-rdp/internal/winsec"
)

func readRegularFile(path string, strictPerm bool) ([]byte, error) {
	return winsec.OpenRegularNoReparse(path, "bootstrap file", maxFileBytes, strictPerm)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	return winsec.WriteFileRestrictedAtomic(path, data, perm == 0o600)
}
