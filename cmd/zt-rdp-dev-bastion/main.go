package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ssh"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"zt-rdp/internal/config"
	"zt-rdp/internal/protocol"
	"zt-rdp/internal/rdpserver"
)

//go:embed all:static
var staticFS embed.FS

type devServer struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Host           string            `json:"host"`
	Port           int               `json:"port"`
	ConnectionMode string            `json:"connection_mode"`
	WGPublicKey    string            `json:"wg_public_key,omitempty"`
	SSHHostKey     string            `json:"ssh_host_key,omitempty"`
	Tags           map[string]string `json:"tags,omitempty"`
	OSInfo         string            `json:"os_info,omitempty"`
}

type wgHub struct {
	dev      *device.Device
	net      *netstack.Net
	addr     netip.Addr
	pubB64   string
	endpoint string
	mu       sync.Mutex
}

func startWGHub(addrStr string, listenPort int, endpoint string, log *slog.Logger) (*wgHub, error) {
	addr, err := netip.ParseAddr(addrStr)
	if err != nil {
		return nil, err
	}
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return nil, err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, 1420)
	if err != nil {
		return nil, err
	}
	wgLog := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf:   func(f string, a ...any) { log.Error("wg-hub", "msg", fmt.Sprintf(f, a...)) },
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), wgLog)
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(priv), listenPort)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	return &wgHub{
		dev:      dev,
		net:      tnet,
		addr:     addr,
		pubB64:   base64.StdEncoding.EncodeToString(pub),
		endpoint: endpoint,
	}, nil
}

func (h *wgHub) Close() {
	if h.dev != nil {
		h.dev.Close()
	}
}

func (h *wgHub) upsertPeer(pubB64, ipStr string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("invalid wg public key")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return err
	}
	uapi := fmt.Sprintf("public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\n",
		hex.EncodeToString(raw), ip.Unmap().String())
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dev.IpcSet(uapi)
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:8090", "HTTP listen address for dev bastion & viewer")
	bootstrapKey := flag.String("bootstrap-key", "ztb_dev_local", "bootstrap bearer token accepted for auto-registration")
	target := flag.String("target", "", "optional static direct target host:port (e.g. 127.0.0.1:7443)")
	wgEnabled := flag.Bool("wg", false, "enable embedded WireGuard hub")
	wgPort := flag.Int("wg-port", 51820, "WireGuard UDP listen port")
	wgEndpoint := flag.String("wg-endpoint", "127.0.0.1:51820", "advertised WireGuard endpoint")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Error("generate CA key", "error", err)
		os.Exit(1)
	}
	caSigner, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		log.Error("create CA signer", "error", err)
		os.Exit(1)
	}
	caPubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caSigner.PublicKey())))

	var hub *wgHub
	if *wgEnabled {
		hub, err = startWGHub("10.100.0.1", *wgPort, *wgEndpoint, log)
		if err != nil {
			log.Error("start WG hub", "error", err)
			os.Exit(1)
		}
		defer hub.Close()
		log.Info("WireGuard dev hub started", "pub", hub.pubB64, "endpoint", *wgEndpoint)
	}

	var mu sync.Mutex
	servers := map[string]devServer{}
	nextOctet := 10
	if *target != "" {
		host, portStr, err := net.SplitHostPort(*target)
		if err != nil {
			log.Error("invalid -target", "error", err)
			os.Exit(1)
		}
		port := 7443
		_, _ = fmt.Sscanf(portStr, "%d", &port)
		servers["static-local"] = devServer{
			ID:             "static-local",
			Name:           "local-target",
			Host:           host,
			Port:           port,
			ConnectionMode: "direct",
			Tags:           map[string]string{"agent": "zt-rdp", "protocol": "rdp"},
		}
	}

	upgrader := websocket.Upgrader{
		ReadBufferSize:  64 * 1024,
		WriteBufferSize: 64 * 1024,
		CheckOrigin: func(r *http.Request) bool {
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			if origin == "" {
				return false
			}
			u, err := url.Parse(origin)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
				return false
			}
			return strings.EqualFold(u.Host, r.Host)
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/ca.pub", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(caPubAuth + "\n"))
	})
	mux.HandleFunc("GET /api/servers", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		list := make([]devServer, 0, len(servers))
		for _, s := range servers {
			list = append(list, s)
		}
		mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"servers": list})
	})

	mux.HandleFunc("POST /api/v1/bootstrap/register", func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
		tok = strings.TrimSpace(tok)
		if !ok || subtle.ConstantTimeCompare([]byte(tok), []byte(*bootstrapKey)) != 1 {
			http.Error(w, `{"error":"invalid bootstrap key"}`, http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var req struct {
			Hostname    string            `json:"hostname"`
			SSHHostKey  string            `json:"ssh_host_key"`
			WGPublicKey string            `json:"wg_public_key"`
			Port        int               `json:"port"`
			Tags        map[string]string `json:"tags"`
			OSInfo      string            `json:"os_info"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.SSHHostKey != "" {
			if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.SSHHostKey)); err != nil {
				http.Error(w, `{"error":"invalid ssh_host_key"}`, http.StatusBadRequest)
				return
			}
		}
		if req.Port <= 0 {
			req.Port = config.DefaultPort
		}

		mode := "direct"
		assignedHost := "127.0.0.1"
		if hub != nil && req.WGPublicKey != "" {
			mode = "wireguard"
			mu.Lock()
			if nextOctet > 254 {
				mu.Unlock()
				http.Error(w, `{"error":"WireGuard dev subnet exhausted"}`, http.StatusConflict)
				return
			}
			assignedHost = fmt.Sprintf("10.100.0.%d", nextOctet)
			nextOctet++
			mu.Unlock()
			if err := hub.upsertPeer(req.WGPublicKey, assignedHost); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}

		id := strings.ToLower(strings.ReplaceAll(req.Hostname, " ", "-"))
		srv := devServer{
			ID:             id,
			Name:           req.Hostname,
			Host:           assignedHost,
			Port:           req.Port,
			ConnectionMode: mode,
			WGPublicKey:    req.WGPublicKey,
			SSHHostKey:     req.SSHHostKey,
			Tags:           req.Tags,
			OSInfo:         req.OSInfo,
		}
		mu.Lock()
		servers[id] = srv
		mu.Unlock()

		resp := map[string]any{
			"server_id":           srv.ID,
			"server_name":         srv.Name,
			"registration_status": "approved",
			"connection_mode":     mode,
			"assigned_host":       assignedHost,
			"port":                srv.Port,
			"user_ca_pub":         caPubAuth,
			"max_cert_ttl":        "300s",
			"required_extensions": config.DefaultRequiredExtensions,
		}
		if mode == "wireguard" {
			resp["wireguard"] = map[string]any{
				"address":              assignedHost,
				"port":                 srv.Port,
				"peer_public_key":      hub.pubB64,
				"endpoint":             hub.endpoint,
				"allowed_ips":          []string{hub.addr.String() + "/32"},
				"persistent_keepalive": 25,
				"mtu":                  1420,
			}
		}
		log.Info("registered zt-rdp host", "id", srv.ID, "mode", mode, "addr", fmt.Sprintf("%s:%d", assignedHost, srv.Port))
		writeJSON(w, http.StatusCreated, resp)
	})

	mux.HandleFunc("GET /ws/rdp/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		mu.Lock()
		srv, ok := servers[id]
		mu.Unlock()
		if !ok {
			http.Error(w, "server not found", http.StatusNotFound)
			return
		}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()

		var idBytes [8]byte
		_, _ = rand.Read(idBytes[:])
		sessID := "dev-" + hex.EncodeToString(idBytes[:])
		certSigner, err := signDevCert(caSigner, "rdp-user", "dev@corp.local", sessID, "127.0.0.1")
		if err != nil {
			log.Error("sign dev cert", "error", err)
			return
		}

		var rawConn net.Conn
		addr := net.JoinHostPort(srv.Host, fmt.Sprintf("%d", srv.Port))
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		if srv.ConnectionMode == "wireguard" && hub != nil {
			rawConn, err = hub.net.DialContext(ctx, "tcp", addr)
		} else {
			var d net.Dialer
			rawConn, err = d.DialContext(ctx, "tcp", addr)
		}
		if err != nil {
			log.Error("dial zt-rdp host failed", "addr", addr, "error", err)
			return
		}
		defer rawConn.Close()

		hostKeyCB := ssh.InsecureIgnoreHostKey()
		if srv.SSHHostKey != "" {
			pub, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(srv.SSHHostKey))
			if perr != nil {
				log.Error("invalid pinned SSH host key", "server_id", srv.ID, "error", perr)
				return
			}
			hostKeyCB = ssh.FixedHostKey(pub)
		} else {
			log.Warn("connecting without pinned SSH host key (static -target dev mode)", "addr", addr)
		}

		cConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, &ssh.ClientConfig{
			User:            "rdp-user",
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
			HostKeyCallback: hostKeyCB,
			Timeout:         10 * time.Second,
		})
		if err != nil {
			log.Error("ssh handshake failed", "addr", addr, "error", err)
			return
		}
		sshClient := ssh.NewClient(cConn, chans, reqs)
		defer sshClient.Close()

		ch, chReqs, err := sshClient.OpenChannel("session", nil)
		if err != nil {
			log.Error("open session channel", "error", err)
			return
		}
		defer ch.Close()
		go ssh.DiscardRequests(chReqs)
		accepted, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{Name: rdpserver.SubsystemName}))
		if err != nil || !accepted {
			log.Error("subsystem zt-rdp rejected", "accepted", accepted, "error", err)
			return
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				f, err := protocol.ReadFrame(ch)
				if err != nil {
					return
				}
				raw, err := protocol.MarshalFrame(f)
				if err != nil {
					return
				}
				if err := ws.WriteMessage(websocket.BinaryMessage, raw); err != nil {
					return
				}
			}
		}()

		for {
			msgType, data, err := ws.ReadMessage()
			if err != nil {
				break
			}
			if msgType != websocket.BinaryMessage {
				continue
			}
			f, err := protocol.UnmarshalFrame(data)
			if err != nil {
				break
			}
			if err := protocol.WriteFrame(ch, f); err != nil {
				break
			}
		}
		_ = ch.Close()
		<-done
	})

	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Error("embed static", "error", err)
		os.Exit(1)
	}
	mux.Handle("/", http.FileServer(http.FS(sub)))

	if h, _, err := net.SplitHostPort(*listenAddr); err == nil {
		if ip := net.ParseIP(h); ip == nil || !ip.IsLoopback() {
			log.Warn("zt-rdp-dev-bastion is listening on a non-loopback address without authentication — DEV ONLY!", "listen", *listenAddr)
		}
	}
	log.Info("zt-rdp-dev-bastion listening", "url", "http://"+*listenAddr)
	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := httpSrv.ListenAndServe(); err != nil {
		log.Error("http server exited", "error", err)
		os.Exit(1)
	}
}

func signDevCert(ca ssh.Signer, principal, ssoUser, sessionID, sourceIP string) (ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	eph, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	var serial [8]byte
	_, _ = rand.Read(serial[:])
	now := time.Now().UTC().Add(-10 * time.Second).Truncate(time.Second)
	cert := &ssh.Certificate{
		Key:             eph.PublicKey(),
		Serial:          binary.BigEndian.Uint64(serial[:]),
		CertType:        ssh.UserCert,
		KeyId:           "dev:" + sessionID,
		ValidPrincipals: []string{principal},
		ValidAfter:      uint64(now.Unix()),
		ValidBefore:     uint64(now.Add(5 * time.Minute).Unix()),
		Permissions: ssh.Permissions{
			Extensions: map[string]string{
				"source-ip@corp.local":  sourceIP,
				"sso-user@corp.local":   ssoUser,
				"sso-groups@corp.local": "bastion-admins",
				"session-id@corp.local": sessionID,
			},
		},
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		return nil, err
	}
	return ssh.NewCertSigner(cert, eph)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
