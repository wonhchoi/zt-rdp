//go:build windows

package wireguard

import (
	"zt-rdp/internal/winsec"
)

func loadKeyFileHex(path string) (string, error) {
	raw, err := winsec.OpenRegularNoReparse(path, "key file", maxKeyFileBytes, true)
	if err != nil {
		return "", err
	}
	return decodeKeyBase64Hex(string(raw))
}
