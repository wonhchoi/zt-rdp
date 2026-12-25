package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"

	"zt-rdp/internal/audit"
	"zt-rdp/internal/bootstrap"
	"zt-rdp/internal/config"
	"zt-rdp/internal/rdpserver"
	"zt-rdp/internal/winworker"
	"zt-rdp/internal/wireguard"
	"zt-rdp/internal/worker"
)

var version = "0.1.0-dev"

const (
	serviceName     = "zt-rdp"
	shutdownTimeout = 10 * time.Second
)

func main() {
	configPath := flag.String("config", config.DefaultConfigPath(), "path to zt-rdp YAML configuration file")
	showVersion := flag.Bool("version", false, "print version and exit")
	foreground := flag.Bool("foreground", false, "run in foreground instead of Windows SCM service mode")
	synthetic := flag.Bool("synthetic-worker", false, "use built-in synthetic desktop worker (dev/testing)")
	workerMode := flag.Bool("worker", false, "internal: run console-session desktop worker mode")
	pipeName := flag.String("pipe", "", "internal: named pipe path for worker mode")
	sessionID := flag.Uint("session", 0, "internal: Windows console session ID for worker mode")
	doInstall := flag.Bool("install", false, "install Windows service")
	doUninstall := flag.Bool("uninstall", false, "uninstall Windows service")
	doStart := flag.Bool("start", false, "start Windows service")
	doStop := flag.Bool("stop", false, "stop Windows service")
	flag.Parse()

	if *showVersion {
		fmt.Println("zt-rdp", version)
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if *workerMode {
		if err := winworker.Run(*pipeName, uint32(*sessionID), version, log); err != nil {
			log.Error("worker mode exited with error", "error", err)
			os.Exit(1)
		}
		return
	}

	if *doInstall || *doUninstall || *doStart || *doStop {
		if err := handleServiceCommand(*configPath, *doInstall, *doUninstall, *doStart, *doStop); err != nil {
			log.Error("service command failed", "error", err)
			os.Exit(1)
		}
		return
	}

	if err := execute(*configPath, *foreground, *synthetic, log); err != nil {
		log.Error("zt-rdp exited with error", "error", err)
		os.Exit(1)
	}
}

func runAgent(ctx context.Context, cfgPath string, forceSynthetic bool, log *slog.Logger, onBackend func(worker.Backend)) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if forceSynthetic {
		cfg.Media.SyntheticWorker = true
	}

	if cfg.Bootstrap != nil {
		enrollCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := bootstrap.EnsureEnrolled(enrollCtx, &cfg, version, log)
		cancel()
		if err != nil {
			return fmt.Errorf("bastion bootstrap failed: %w", err)
		}
	}

	auditLogger, err := audit.NewLogger(audit.Options{
		Filename:   cfg.AuditLogPath,
		MaxSizeMB:  cfg.LogMaxSizeMB,
		MaxBackups: cfg.LogMaxBackups,
		MaxAgeDays: cfg.LogMaxAgeDays,
	})
	if err != nil {
		return fmt.Errorf("init audit logger: %w", err)
	}
	defer func() {
		if err := auditLogger.Close(); err != nil {
			log.Error("failed to close audit logger", "error", err)
		}
	}()

	backend := newWorkerBackend(cfg, auditLogger, log)
	if onBackend != nil {
		onBackend(backend)
	}
	defer func() {
		if err := backend.Close(); err != nil {
			log.Error("failed to close worker backend", "error", err)
		}
	}()

	srv, err := rdpserver.New(cfg, auditLogger, backend, log)
	if err != nil {
		return fmt.Errorf("init rdp server: %w", err)
	}

	var (
		ln net.Listener
		wg *wireguard.Tunnel
	)
	if cfg.WireGuard != nil {
		wg, err = wireguard.Start(*cfg.WireGuard, log)
		if err != nil {
			return fmt.Errorf("start embedded WireGuard tunnel: %w", err)
		}
		defer wg.Close()
		ln, err = wg.ListenTCP(cfg.WireGuard.Port)
		if err != nil {
			return err
		}
	} else {
		ln, err = net.Listen("tcp", cfg.ListenAddr)
		if err != nil {
			return fmt.Errorf("listen on %q: %w", cfg.ListenAddr, err)
		}
	}

	serveErr := srv.ServeListener(ctx, ln)
	drainCtx, drainCancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer drainCancel()
	if waitErr := srv.Wait(drainCtx); waitErr != nil && !errors.Is(waitErr, context.DeadlineExceeded) {
		log.Error("error draining sessions", "error", waitErr)
	}
	return serveErr
}
