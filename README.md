# zt-rdp (Zero-Trust Windows Remote Desktop Agent)

A clean-room, MIT-licensed **single pure-Go binary** (`zt-rdp.exe`, `CGO_ENABLED=0` — cross-compiles directly on Linux with zero C++/CMake/MSVC toolchain) designed to register and operate with `zt-sshd-bastion` using the exact same bootstrap enrollment, embedded userspace WireGuard tunnel, short-lived SSH User Certificate authentication, and rotating NDJSON audit logging model as `zt-sshd`.

## Architecture

To handle Windows Session-0 Isolation (Lock Screen & UAC Secure Desktop), `zt-rdp.exe` runs in two roles via self-spawning:

```text
Browser (WebCodecs VideoDecoder + <canvas>)
   │  HTTPS / WSS (binary frames)
   ▼
zt-sshd-bastion (OIDC + RBAC + Ed25519 User CA + WireGuard Hub)
   │  Embedded WireGuard (zero open inbound ports on Windows)
   │  SSH User Cert + required SSO extensions → subsystem "zt-rdp" (port 7443)
   ▼
zt-rdp.exe (Go Windows Service, Session 0 / NT AUTHORITY\SYSTEM)
   │  SYSTEM-only Named Pipe (D:P(A;;GA;;;SY) + PID check)
   │  Rate-limited SendSAS (Ctrl+Alt+Del)
   └── self-spawns: zt-rdp.exe -worker -pipe <pipe> -session <id> (winsta0\default)
        ├── DesktopSync (OpenInputDesktop / SetThreadDesktop for Lock Screen & UAC)
        ├── DXGI 1.2 Desktop Duplication via COM vtables (+ GDI BitBlt fallback)
        ├── Media Foundation HW HEVC/H.264 encoder (+ SW H.264 fallback)
        ├── Win32 SendInput (multi-monitor mouse, scancode keyboard, release-all-keys)
        ├── Clipboard sync (loop-guarded via GetClipboardSequenceNumber)
        └── Display enumeration, dynamic resolution matching & VDD detection
```

## Security Properties

- **Zero open inbound ports**: Embedded `wireguard-go` + gVisor netstack dials outbound UDP to the bastion — no Wintun driver, no OS `wg0` adapter, no OS listening TCP socket.
- **Bastion certificates only**: Rejects raw public keys, passwords, expired/unbounded certs, certs exceeding `max_cert_ttl`, and missing SSO extensions (`source-ip@corp.local`, `sso-user@corp.local`, `session-id@corp.local`).
- **Restricted SSH surface**: Accepts only subsystem `"zt-rdp"`; rejects `shell`, `exec`, `pty-req`, global requests, and TCP/X11 forwarding.
- **Session-0 isolation boundary**: Service holds keys/WireGuard/CA trust in Session 0; Named Pipe uses SDDL `D:P(A;;GA;;;SY)`, `PIPE_REJECT_REMOTE_CLIENTS`, and verifies connected client PID via `GetNamedPipeClientProcessId`.
- **Safe audit logging**: Writes Splunk/Filebeat-ready NDJSON (`ts` first). Logs session lifecycle, display switches, resolution matches, SAS triggers, auth failures, and clipboard byte lengths — **never clipboard contents**.

## Repository Layout

```text
zt-rdp/
├── cmd/zt-rdp/               # Single binary entrypoint (service + -worker mode)
├── cmd/zt-rdp-dev-bastion/   # Standalone dev bastion + embedded WebCodecs viewer
├── internal/
│   ├── audit/                # Rotating NDJSON audit logger (Unix/Windows safe file checks)
│   ├── bootstrap/            # One-time bastion enrollment (POST /api/v1/bootstrap/register)
│   ├── config/               # YAML/env config loader & strict validation
│   ├── protocol/             # Binary wire framing ([u32 len][u8 type][payload])
│   ├── rdpserver/            # SSH cert auth server + subsystem "zt-rdp" bridge
│   ├── winworker/            # Pure-Go Windows desktop worker (COM/DXGI/MF/Win32 + portable core)
│   ├── wireguard/            # Embedded wireguard-go + gVisor netstack tunnel
│   └── worker/               # Backend interface, Windows supervisor/pipe/SAS, synthetic worker
├── deploy/                   # config.yaml.example, install-service.ps1, Splunk/Filebeat configs
├── scripts/build.ps1         # Optional Windows build wrapper (pure Go)
└── docs/bastion-integration.md
```

## Build on Linux (Single Windows Binary)

No Windows machine, cgo, MinGW, or Visual Studio required:

```bash
make build        # CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -> bin/zt-rdp.exe
make test         # go test -race -v ./...
make lint         # go vet ./... (host & windows/amd64)
make build-local  # Build host zt-rdp and zt-rdp-dev-bastion binaries
```

## Deploy on Windows

```powershell
.\deploy\install-service.ps1
```

## Quick Start (Local Dev / Linux & macOS)

```bash
# Terminal 1: Start dev bastion + WebCodecs viewer on http://127.0.0.1:8090
go run ./cmd/zt-rdp-dev-bastion -listen 127.0.0.1:8090 -bootstrap-key ztb_dev_local

# Terminal 2: Run agent with built-in synthetic worker
go run ./cmd/zt-rdp -config /path/to/config.yaml -synthetic-worker
```

## Bastion Integration

See [docs/bastion-integration.md](docs/bastion-integration.md) for how `zt-rdp` plugs into `zt-sshd-bastion`.

## License

MIT — see [LICENSE](LICENSE).
