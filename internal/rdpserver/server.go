package rdpserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"zt-rdp/internal/audit"
	"zt-rdp/internal/config"
	"zt-rdp/internal/worker"
)

const (
	SubsystemName = "zt-rdp"

	extSourceIP  = "source-ip@corp.local"
	extSSOUser   = "sso-user@corp.local"
	extSSOGroups = "sso-groups@corp.local"
	extSessionID = "session-id@corp.local"

	permCertKeyID = "zt-cert-key-id"

	defaultHandshakeTimeout   = 15 * time.Second
	defaultMaxConnections     = 16
	defaultMaxSessionsPerConn = 16
	maxAuthLogFieldBytes      = 256
)

// Server accepts SSH connections authenticated strictly by bastion-signed SSH User Certificates
// and exposes the "zt-rdp" subsystem bridged to a desktop worker.Backend.
type Server struct {
	cfg        config.Config
	audit      *audit.Logger
	backend    worker.Backend
	log        *slog.Logger
	sshConfig  *ssh.ServerConfig
	maxCertTTL time.Duration
	listener   net.Listener
	wg         sync.WaitGroup

	activeMu      sync.Mutex
	activeSession *activeSession
}

// New constructs a Server using cfg, auditLogger, and backend.
func New(cfg config.Config, auditLogger *audit.Logger, backend worker.Backend, log *slog.Logger) (*Server, error) {
	if auditLogger == nil {
		return nil, errors.New("audit logger is required")
	}
	if backend == nil {
		return nil, errors.New("worker backend is required")
	}
	if log == nil {
		log = slog.Default()
	}

	maxCertTTL, err := cfg.MaxCertTTLDuration()
	if err != nil {
		return nil, err
	}

	userCA, err := LoadUserCA(cfg.UserCAPath)
	if err != nil {
		return nil, err
	}
	hostKey, err := LoadOrGenerateHostKey(cfg.HostKeyPath)
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:        cfg,
		audit:      auditLogger,
		backend:    backend,
		log:        log,
		maxCertTTL: maxCertTTL,
	}
	s.sshConfig = s.buildSSHConfig(userCA, hostKey)
	return s, nil
}

// LoadUserCA parses a single OpenSSH authorized_keys-formatted CA public key from path.
func LoadUserCA(path string) (ssh.PublicKey, error) {
	raw, err := readUserCAFile(path)
	if err != nil {
		return nil, err
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		return nil, fmt.Errorf("parse user CA %q: %w", path, err)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("user CA %q contains multiple keys; expected a single CA public key", path)
	}
	return pub, nil
}

func (s *Server) buildSSHConfig(userCA ssh.PublicKey, hostKey ssh.Signer) *ssh.ServerConfig {
	certChecker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return bytes.Equal(auth.Marshal(), userCA.Marshal())
		},
	}

	sshCfg := &ssh.ServerConfig{
		NoClientAuth:  false,
		MaxAuthTries:  6,
		ServerVersion: "SSH-2.0-zt-rdp",
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			cert, ok := key.(*ssh.Certificate)
			if !ok {
				s.logAuthFailure(conn, "", "non-certificate public key rejected")
				return nil, errors.New("ssh user certificate required")
			}

			if len(s.cfg.AllowedPrincipals) > 0 && !slices.Contains(s.cfg.AllowedPrincipals, conn.User()) {
				s.logAuthFailure(conn, cert.KeyId, "principal not in allowed_principals")
				return nil, errors.New("principal not allowed")
			}

			perms, err := certChecker.Authenticate(conn, key)
			if err != nil {
				s.logAuthFailure(conn, cert.KeyId, fmt.Sprintf("certificate verification failed: %v", err))
				return nil, errors.New("certificate authentication failed")
			}

			if cert.ValidAfter == 0 || cert.ValidBefore == ssh.CertTimeInfinity || cert.ValidBefore <= cert.ValidAfter {
				s.logAuthFailure(conn, cert.KeyId, "certificate must have bounded validity timestamps")
				return nil, errors.New("certificate must have bounded validity timestamps")
			}
			maxTTLSecs := uint64(s.maxCertTTL / time.Second)
			if cert.ValidBefore-cert.ValidAfter > maxTTLSecs {
				s.logAuthFailure(conn, cert.KeyId, fmt.Sprintf("certificate lifetime exceeds maximum %s", s.maxCertTTL))
				return nil, fmt.Errorf("certificate lifetime exceeds maximum %s", s.maxCertTTL)
			}

			for _, rawReqExt := range s.cfg.RequiredExtensions {
				reqExt := strings.TrimSpace(rawReqExt)
				val := strings.TrimSpace(cert.Extensions[reqExt])
				if val == "" {
					s.logAuthFailure(conn, cert.KeyId, fmt.Sprintf("missing required certificate extension %q", reqExt))
					return nil, fmt.Errorf("missing required certificate extension %q", reqExt)
				}
				if strings.HasPrefix(reqExt, "source-ip@") {
					if _, err := netip.ParseAddr(val); err != nil {
						s.logAuthFailure(conn, cert.KeyId, fmt.Sprintf("invalid %q extension value", reqExt))
						return nil, fmt.Errorf("invalid %q extension value", reqExt)
					}
				}
			}

			outPerms := &ssh.Permissions{
				Extensions: make(map[string]string, len(cert.Extensions)+1),
			}
			if perms != nil && len(perms.CriticalOptions) > 0 {
				outPerms.CriticalOptions = make(map[string]string, len(perms.CriticalOptions))
				for k, v := range perms.CriticalOptions {
					outPerms.CriticalOptions[k] = v
				}
			}
			for k, v := range cert.Extensions {
				outPerms.Extensions[k] = v
			}
			outPerms.Extensions[permCertKeyID] = cert.KeyId
			return outPerms, nil
		},
	}
	sshCfg.AddHostKey(hostKey)
	return sshCfg
}

func truncateField(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func (s *Server) logAuthFailure(conn ssh.ConnMetadata, keyID, reason string) {
	meta := audit.AuditMeta{
		Principal:   truncateField(conn.User(), maxAuthLogFieldBytes),
		BastionAddr: remoteAddrString(conn.RemoteAddr()),
		KeyID:       truncateField(keyID, maxAuthLogFieldBytes),
	}
	reason = truncateField(reason, maxAuthLogFieldBytes)
	if err := s.audit.Log(audit.EventAuthFailure, meta, map[string]string{"reason": reason}); err != nil {
		s.log.Error("failed to write auth_failure audit event", "error", err)
	}
	s.log.Warn("authentication rejected",
		"principal", meta.Principal,
		"bastion_addr", meta.BastionAddr,
		"key_id", meta.KeyID,
		"reason", reason,
	)
}

func remoteAddrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

// Listen binds the TCP listener strictly to cfg.ListenAddr.
func (s *Server) Listen() (net.Addr, error) {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen on %q: %w", s.cfg.ListenAddr, err)
	}
	s.listener = ln
	return ln.Addr(), nil
}

// Serve binds (if needed) and accepts connections until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	if s.listener == nil {
		if _, err := s.Listen(); err != nil {
			return err
		}
	}
	return s.ServeListener(ctx, s.listener)
}

// ServeListener accepts SSH connections on ln (WireGuard netstack or TCP) until ctx is cancelled.
func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	s.listener = ln
	s.log.Info("zt-rdp accepting connections", "addr", ln.Addr().String())

	serveDone := make(chan struct{})
	defer close(serveDone)

	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-serveDone:
		}
	}()

	connSem := make(chan struct{}, defaultMaxConnections)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return fmt.Errorf("accept connection: %w", err)
		}

		select {
		case connSem <- struct{}{}:
		default:
			s.log.Warn("max concurrent connections reached; rejecting", "remote_addr", remoteAddrString(conn.RemoteAddr()))
			_ = conn.Close()
			continue
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				<-connSem
				s.wg.Done()
			}()
			s.handleConnection(ctx, c)
		}(conn)
	}
	return nil
}

// Wait waits for active connection handlers to finish or ctx to expire.
func (s *Server) Wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) handleConnection(ctx context.Context, netConn net.Conn) {
	defer netConn.Close()

	_ = netConn.SetDeadline(time.Now().Add(defaultHandshakeTimeout))
	sConn, chans, reqs, err := ssh.NewServerConn(netConn, s.sshConfig)
	if err != nil {
		s.log.Debug("ssh handshake failed", "remote_addr", remoteAddrString(netConn.RemoteAddr()), "error", err)
		return
	}
	_ = netConn.SetDeadline(time.Time{})
	defer sConn.Close()

	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn()

	go func() {
		<-connCtx.Done()
		_ = sConn.Close()
	}()
	go ssh.DiscardRequests(reqs)

	sessSem := make(chan struct{}, defaultMaxSessionsPerConn)
	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "only session channels are permitted")
			continue
		}

		select {
		case sessSem <- struct{}{}:
		default:
			_ = newChannel.Reject(ssh.ResourceShortage, "max concurrent sessions reached")
			continue
		}

		channel, requests, err := newChannel.Accept()
		if err != nil {
			<-sessSem
			s.log.Warn("failed to accept session channel", "error", err)
			continue
		}

		s.wg.Add(1)
		go func(ch ssh.Channel, reqs <-chan *ssh.Request) {
			defer func() {
				<-sessSem
				s.wg.Done()
			}()
			s.handleSession(connCtx, sConn, ch, reqs)
		}(channel, requests)
	}
}
