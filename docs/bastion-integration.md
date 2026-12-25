# Integrating `zt-rdp` with `zt-sshd-bastion`

`zt-rdp` is designed to register and authenticate against `zt-sshd-bastion` using the exact same enrollment, WireGuard hub, CA certificate, and policy engine primitives as `zt-sshd`.

## 1. Existing Compatibility (Zero Changes Needed for Enrollment & WG)

- **Bootstrap endpoint**: `zt-rdp` calls `POST /api/v1/bootstrap/register` with `Authorization: Bearer <bootstrap-key>`, sending:
  - `hostname`
  - `ssh_host_key` (Ed25519)
  - `wg_public_key` (Curve25519)
  - `port` (default `7443`)
  - `tags` (automatically includes `"agent": "zt-rdp"` and `"protocol": "rdp"`)
  - `os_info` (`windows/amd64`)
  - `zt_sshd_version` (`zt-rdp/<version>`)
- **Quarantine & Approval**: Newly registered `zt-rdp` hosts land in `quarantined` state under **Admin Console → Servers → Quarantined Registrations**. Approving them adds their WireGuard peer to the bastion's embedded hub with no restart.
- **Certificate Format**: `zt-rdp` verifies Ed25519 SSH User Certificates signed by `user_ca.pub`, enforcing bounded timestamps, `max_cert_ttl`, and the three baseline extensions (`source-ip@corp.local`, `sso-user@corp.local`, `session-id@corp.local`).

## 2. Minimal Additions Needed in `zt-sshd-bastion`

1. **Detecting RDP Servers**: Either check `srv.Tags["protocol"] == "rdp"` (works immediately with zero DB migration!) or add an explicit `protocol` column (`"ssh"` | `"rdp"`, default `"ssh"`).
2. **Default Port in Bootstrap Keys**: Allow setting `port: 7443` in `zt-rdp`'s `config.yaml` (already honored by `handleBootstrapRegister`).
3. **WebSocket ↔ SSH `"zt-rdp"` Subsystem Relay (`GET /ws/rdp/{id}`)**:
   - Authenticate web session + RBAC policy check (same `policy.Evaluate` flow as `/ws/ssh/{id}`).
   - Sign ephemeral Ed25519 User Cert via `s.ca.SignEphemeralCert`.
   - Dial target over `s.wgHub.DialContext(ctx, "tcp", addr)` (or direct TCP), pinning `srv.SSHHostKey`.
   - Open SSH `"session"` channel and request subsystem `"zt-rdp"` (`ssh.Marshal(struct{ Name string }{"zt-rdp"})`).
   - Relay binary WebSocket frames 1:1 with `zt-rdp` length-prefixed wire frames (`[4-byte BE len][1-byte type][payload]`).
   - Reuse `store.CreateSSHSession` / `EndSSHSession` + audit events for unified session history and admin kill-switch termination.
4. **Browser Viewer Tab**: Reuse the WebCodecs viewer logic from `cmd/zt-rdp-dev-bastion/static/viewer.js` inside `zt-sshd-bastion/internal/web/static/`, launching it instead of `xterm.js` when a server has `tags.protocol == "rdp"`.
