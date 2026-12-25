//go:build windows

package rdpserver

import (
	"os"

	"zt-rdp/internal/winsec"
)

func readPrivateKeyFile(path string) ([]byte, error) {
	return winsec.OpenRegularNoReparse(path, "host key", maxKeyFileBytes, true)
}

func readUserCAFile(path string) ([]byte, error) {
	return winsec.OpenRegularNoReparse(path, "user CA", maxKeyFileBytes, false)
}

func writePrivateFileAtomic(path string, data []byte, _ os.FileMode) error {
	return winsec.WriteFileRestrictedAtomic(path, data, true)
}
