package rdpserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"zt-rdp/internal/audit"
	"zt-rdp/internal/config"
	"zt-rdp/internal/protocol"
	"zt-rdp/internal/worker"
)

type testEnv struct {
	server   *Server
	addr     string
	caSigner ssh.Signer
	hostPub  ssh.PublicKey
	auditLog string
	backend  *worker.SyntheticBackend
	cancel   context.CancelFunc
}

func startTestServer(t *testing.T, allowedPrincipals []string) *testEnv {
	t.Helper()
	dir := t.TempDir()

	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "user_ca.pub")
	if err := os.WriteFile(caPath, ssh.MarshalAuthorizedKey(caSigner.PublicKey()), 0o644); err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(dir, "audit.ndjson")
	auditLogger, err := audit.NewLogger(audit.Options{
		Filename:   auditPath,
		MaxSizeMB:  10,
		MaxBackups: 1,
		MaxAgeDays: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.UserCAPath = caPath
	cfg.HostKeyPath = filepath.Join(dir, "ssh_host_ed25519_key")
	cfg.AuditLogPath = auditPath
	cfg.MaxCertTTL = "10m"
	cfg.AllowedPrincipals = allowedPrincipals

	backend := worker.NewSyntheticBackend("0.1.0")
	backend.FrameInterval = 0

	srv, err := New(cfg, auditLogger, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	lnAddr, err := srv.Listen()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
		_ = srv.Wait(context.Background())
		_ = backend.Close()
		_ = auditLogger.Close()
	})

	return &testEnv{
		server:   srv,
		addr:     lnAddr.String(),
		caSigner: caSigner,
		auditLog: auditPath,
		backend:  backend,
		cancel:   cancel,
	}
}

func signTestCert(t *testing.T, ca ssh.Signer, principal string, validAfter, validBefore time.Time, exts map[string]string) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	eph, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key:             eph.PublicKey(),
		CertType:        ssh.UserCert,
		KeyId:           "test-key-1",
		ValidPrincipals: []string{principal},
		ValidAfter:      uint64(validAfter.Unix()),
		ValidBefore:     uint64(validBefore.Unix()),
		Permissions:     ssh.Permissions{Extensions: exts},
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	cs, err := ssh.NewCertSigner(cert, eph)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func validExts(sessID string) map[string]string {
	return map[string]string{
		extSourceIP:  "203.0.113.5",
		extSSOUser:   "alice@corp.local",
		extSSOGroups: "sre",
		extSessionID: sessID,
	}
}

func dialSSH(addr, user string, signer ssh.Signer) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
}

func TestValidSessionAndAuditNoClipboardLeak(t *testing.T) {
	env := startTestServer(t, []string{"rdp-user"})
	now := time.Now().UTC()
	cs := signTestCert(t, env.caSigner, "rdp-user", now.Add(-10*time.Second), now.Add(5*time.Minute), validExts("sess-ok-1"))

	client, err := dialSSH(env.addr, "rdp-user", cs)
	if err != nil {
		t.Fatalf("dialSSH: %v", err)
	}
	defer client.Close()

	// Reject exec requests.
	sessExec, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sessExec.Run("echo nope"); err == nil {
		t.Fatal("expected exec to be rejected")
	}
	_ = sessExec.Close()

	// Open zt-rdp subsystem.
	ch, reqs, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{Name: SubsystemName}))
	if err != nil || !ok {
		t.Fatalf("subsystem zt-rdp rejected: ok=%v err=%v", ok, err)
	}

	// Send Hello and read ServerInfo, VideoConfig, VideoFrame.
	hello, _ := protocol.EncodeJSON(protocol.MsgHello, protocol.HelloPayload{FPS: 60})
	if err := protocol.WriteFrame(ch, hello); err != nil {
		t.Fatal(err)
	}
	for _, wantType := range []uint8{protocol.MsgServerInfo, protocol.MsgVideoConfig, protocol.MsgVideoFrame} {
		f, err := protocol.ReadFrame(ch)
		if err != nil || f.Type != wantType {
			t.Fatalf("expected type %#x, got %#x err=%v", wantType, f.Type, err)
		}
	}

	// Send SAS, clipboard (with secret text that MUST NOT appear in audit log), display switch, ping.
	if err := protocol.WriteFrame(ch, protocol.Frame{Type: protocol.MsgSendSAS}); err != nil {
		t.Fatal(err)
	}
	secretClip := "SUPER_SECRET_PASSWORD_DO_NOT_LOG"
	cf, _ := protocol.EncodeClipboardSet(secretClip)
	if err := protocol.WriteFrame(ch, cf); err != nil {
		t.Fatal(err)
	}
	sc, _ := protocol.EncodeJSON(protocol.MsgStreamConfig, protocol.StreamConfigPayload{DisplayID: `\\.\DISPLAY2`})
	if err := protocol.WriteFrame(ch, sc); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteFrame(ch, protocol.EncodePingPong(protocol.MsgPing, 12345)); err != nil {
		t.Fatal(err)
	}

	// Read until Pong.
	gotPong := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !gotPong {
		f, err := protocol.ReadFrame(ch)
		if err != nil {
			t.Fatalf("ReadFrame waiting for pong: %v", err)
		}
		if f.Type == protocol.MsgPong {
			if ts, _ := protocol.DecodePingPong(f); ts == 12345 {
				gotPong = true
			}
		}
	}
	if !gotPong {
		t.Fatal("did not receive MsgPong")
	}

	_ = ch.Close()
	_ = client.Close()
	time.Sleep(100 * time.Millisecond)

	if env.backend.SASCount.Load() != 1 {
		t.Fatalf("expected SASCount=1, got %d", env.backend.SASCount.Load())
	}

	rawAudit, err := os.ReadFile(env.auditLog)
	if err != nil {
		t.Fatal(err)
	}
	auditText := string(rawAudit)
	if strings.Contains(auditText, secretClip) {
		t.Fatal("SECURITY FAILURE: clipboard content leaked into audit log!")
	}
	for _, want := range []string{audit.EventSessionStart, audit.EventSASTriggered, audit.EventClipboardSync, audit.EventDisplaySwitch, audit.EventSessionEnd} {
		if !strings.Contains(auditText, want) {
			t.Fatalf("missing audit event %q in log:\n%s", want, auditText)
		}
	}
}

func TestAuthRejections(t *testing.T) {
	env := startTestServer(t, []string{"rdp-user"})
	now := time.Now().UTC()

	// 1. Raw public key (not a cert)
	_, rawPriv, _ := ed25519.GenerateKey(rand.Reader)
	rawSigner, _ := ssh.NewSignerFromKey(rawPriv)
	if _, err := dialSSH(env.addr, "rdp-user", rawSigner); err == nil {
		t.Fatal("expected raw public key rejection")
	}

	// 2. Disallowed principal
	badPrinc := signTestCert(t, env.caSigner, "root", now.Add(-10*time.Second), now.Add(5*time.Minute), validExts("s1"))
	if _, err := dialSSH(env.addr, "root", badPrinc); err == nil {
		t.Fatal("expected disallowed principal rejection")
	}

	// 3. TTL exceeds max_cert_ttl (10m)
	longTTL := signTestCert(t, env.caSigner, "rdp-user", now.Add(-10*time.Second), now.Add(30*time.Minute), validExts("s2"))
	if _, err := dialSSH(env.addr, "rdp-user", longTTL); err == nil {
		t.Fatal("expected excessive TTL rejection")
	}

	// 4. Missing required extension
	exts := validExts("s3")
	delete(exts, extSessionID)
	noExt := signTestCert(t, env.caSigner, "rdp-user", now.Add(-10*time.Second), now.Add(5*time.Minute), exts)
	if _, err := dialSSH(env.addr, "rdp-user", noExt); err == nil {
		t.Fatal("expected missing extension rejection")
	}

	// 5. Invalid source-ip
	exts2 := validExts("s4")
	exts2[extSourceIP] = "not-an-ip"
	badIP := signTestCert(t, env.caSigner, "rdp-user", now.Add(-10*time.Second), now.Add(5*time.Minute), exts2)
	if _, err := dialSSH(env.addr, "rdp-user", badIP); err == nil {
		t.Fatal("expected invalid source-ip rejection")
	}

	// 6. Expired cert
	expired := signTestCert(t, env.caSigner, "rdp-user", now.Add(-5*time.Minute), now.Add(-1*time.Minute), validExts("s5"))
	if _, err := dialSSH(env.addr, "rdp-user", expired); err == nil {
		t.Fatal("expected expired cert rejection")
	}

	rawAudit, err := os.ReadFile(env.auditLog)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, line := range strings.Split(strings.TrimSpace(string(rawAudit)), "\n") {
		if line == "" {
			continue
		}
		var ev audit.AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Event == audit.EventAuthFailure {
			count++
		}
	}
	if count < 6 {
		t.Fatalf("expected at least 6 auth_failure events, got %d", count)
	}
	_ = net.ErrClosed
}
