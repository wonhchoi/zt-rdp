//go:build !windows

package main

import (
	"context"
	"errors"
	"log/slog"
	"os/signal"
	"syscall"

	"zt-rdp/internal/audit"
	"zt-rdp/internal/config"
	"zt-rdp/internal/worker"
)

func handleServiceCommand(_ string, _, _, _, _ bool) error {
	return errors.New("Windows service management flags are only supported on Windows")
}

func newWorkerBackend(cfg config.Config, _ *audit.Logger, _ *slog.Logger) worker.Backend {
	_ = cfg
	return worker.NewSyntheticBackend(version)
}

func execute(cfgPath string, _ bool, forceSynthetic bool, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runAgent(ctx, cfgPath, forceSynthetic, log, nil)
}
