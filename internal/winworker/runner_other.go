//go:build !windows || (!amd64 && !arm64)

package winworker

import (
	"errors"
	"log/slog"
)

// Run is only supported on 64-bit Windows inside an active console session.
func Run(_ string, _ uint32, _ string, _ *slog.Logger) error {
	return errors.New("Windows desktop worker mode (-worker) is only supported on 64-bit Windows")
}
