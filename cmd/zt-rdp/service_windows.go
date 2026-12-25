//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"zt-rdp/internal/audit"
	"zt-rdp/internal/config"
	"zt-rdp/internal/winsec"
	"zt-rdp/internal/worker"
)

const (
	serviceDisplayName = "zt-rdp Zero-Trust Remote Desktop Agent"
	serviceDescription = "Zero-trust Windows remote desktop agent with embedded WireGuard, bastion certificate authentication, and lock screen/UAC support."
)

func newWorkerBackend(cfg config.Config, auditLogger *audit.Logger, log *slog.Logger) worker.Backend {
	if cfg.Media.SyntheticWorker {
		return worker.NewSyntheticBackend(version)
	}
	return worker.NewSupervisor(log, func(event string, data map[string]any) {
		_ = auditLogger.Log(event, audit.AuditMeta{Principal: "SYSTEM"}, data)
	})
}

func execute(cfgPath string, foreground bool, forceSynthetic bool, log *slog.Logger) error {
	if !foreground {
		isSvc, err := svc.IsWindowsService()
		if err == nil && isSvc {
			return svc.Run(serviceName, &windowsService{
				cfgPath:        cfgPath,
				forceSynthetic: forceSynthetic,
				log:            log,
			})
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runAgent(ctx, cfgPath, forceSynthetic, log, nil)
}

type windowsService struct {
	cfgPath        string
	forceSynthetic bool
	log            *slog.Logger
}

func (s *windowsService) Execute(_ []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange
	status <- svc.Status{State: svc.StartPending, WaitHint: 5000}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var supervisor atomic.Pointer[worker.Supervisor]
	errCh := make(chan error, 1)
	go func() {
		errCh <- runAgent(ctx, s.cfgPath, s.forceSynthetic, s.log, func(b worker.Backend) {
			if sup, ok := b.(*worker.Supervisor); ok {
				supervisor.Store(sup)
			}
		})
	}()

	status <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case err := <-errCh:
			if err != nil {
				s.log.Error("zt-rdp service stopped with error", "error", err)
				return false, 1
			}
			return false, 0
		case cr := <-r:
			switch cr.Cmd {
			case svc.Interrogate:
				status <- cr.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 10000}
				cancel()
				select {
				case <-errCh:
				case <-time.After(10 * time.Second):
				}
				return false, 0
			case svc.SessionChange:
				if sup := supervisor.Load(); sup != nil {
					sup.NotifySessionChange()
				}
			}
		}
	}
}

func handleServiceCommand(cfgPath string, doInstall, doUninstall, doStart, doStop bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM: %w", err)
	}
	defer m.Disconnect()

	if doInstall {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		exe, err = filepath.Abs(exe)
		if err != nil {
			return err
		}
		if err := winsec.IsAdminProtectedPath(exe); err != nil {
			return fmt.Errorf("refusing to register SYSTEM service from unprotected path: %w", err)
		}
		absCfg, err := filepath.Abs(cfgPath)
		if err != nil {
			return err
		}
		s, err := m.OpenService(serviceName)
		if err == nil {
			s.Close()
			return fmt.Errorf("service %q already exists (uninstall first)", serviceName)
		}
		s, err = m.CreateService(serviceName, exe, mgr.Config{
			DisplayName:  serviceDisplayName,
			Description:  serviceDescription,
			StartType:    mgr.StartAutomatic,
			Dependencies: []string{"Tcpip"},
		}, "-config", absCfg)
		if err != nil {
			return fmt.Errorf("create service: %w", err)
		}
		defer s.Close()
		fmt.Printf("Installed Windows service %q\n", serviceName)
		if doStart {
			if err := s.Start(); err != nil {
				return fmt.Errorf("start service: %w", err)
			}
			fmt.Printf("Started Windows service %q\n", serviceName)
		}
		return nil
	}

	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open service %q: %w", serviceName, err)
	}
	defer s.Close()

	if doStop {
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop service: %w", err)
		}
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			st, err := s.Query()
			if err != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		fmt.Printf("Stopped Windows service %q\n", serviceName)
	}

	if doStart && !doInstall {
		if err := s.Start(); err != nil {
			return fmt.Errorf("start service: %w", err)
		}
		fmt.Printf("Started Windows service %q\n", serviceName)
	}

	if doUninstall {
		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			st, err := s.Query()
			if err != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if err := s.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return fmt.Errorf("delete service: %w", err)
		}
		fmt.Printf("Uninstalled Windows service %q\n", serviceName)
	}

	return nil
}
