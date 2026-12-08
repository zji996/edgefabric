# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `edgefabric` or the deployment scripts under `scripts/anytls/`, **please do not open a public issue**.

Instead, report it privately to the repository maintainers (via GitHub Security Advisories / private vulnerability reporting if enabled, or direct maintainer contact) with:

- A description of the vulnerability and its potential impact;
- Minimal reproduction steps or proof-of-concept;
- Affected versions, commit SHA, or script paths;
- Any suggested mitigations.

We aim to acknowledge reports promptly, coordinate a fix, and credit reporters if desired once a patch is available.

---

## Credential & Key Management

### File Permissions (`0600` / `0640`)

- **EdgeFabric HMAC Keyring (`keys.yaml`)**: Must be owned by the service account and restricted to `chmod 0600` in production. Generate keys with at least 256 bits of entropy (e.g., `openssl rand -hex 32`).
- **AnyTLS Server Password File (`/etc/anytls/server.password`)**: Managed by `scripts/anytls/install-anytls-server.sh` with restricted permissions (`0640`, `root:<service_group>`) and never written into `server.env` or systemd unit files.
- **Never commit secrets**: Real public/private host IPs, private domains, tokens, API keys, or private TLS keys must never be committed to this repository.

### Zero-Downtime Dual-Key Rotation

`edgefabric` supports seamless HMAC-SHA256 keyring rotation without dropping active HTTP/2 carriers (see [`configs/keys.example.yaml`](configs/keys.example.yaml)):

1. Add `next: "<new-32-byte-hex-secret>"` to `keys.yaml` on `edgefabric edge` and send `SIGHUP`.
2. Update `current: "<new-32-byte-hex-secret>"` in `keys.yaml` on `edgefabric lan` and send `SIGHUP`.
3. Promote `next` to `current` on `edgefabric edge`, remove `next`, and send `SIGHUP`.

For AnyTLS deployments, use `install-anytls-server.sh rotate-password` to atomically replace the password file, reload via `SIGUSR2`, verify with an end-to-end health probe, and automatically roll back on failure.

---

## Protocol & Data-Plane Security Design

- **HMAC-SHA256 Authentication & Replay Protection**: Carrier handshakes (`HELLO` / `HELLO_ACK`) and control frames authenticate with HMAC-SHA256 over timestamped challenges to prevent unauthorized registration and replay attacks.
- **Silent `404` on Unauthenticated Probes**: Unauthenticated requests to the carrier endpoint (e.g., `POST /api/v1/_sync/carrier`) return a plain `404 Not Found` indistinguishable from normal unmapped routes.
- **Privilege & IPC Isolation**:
  - Local cache handoff (`L3b`) uses Unix domain sockets authenticated with Linux `SO_PEERCRED` (UID verification) and zero disk persistence of cached payloads.
  - `scripts/anytls/` hardens systemd services with `NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`, `PrivateDevices=true`, `RestrictAddressFamilies`, and capability bounding.

---

## Compliance & Architectural Boundaries

This repository contains two clearly separated component groups with distinct security and architectural boundaries:

### EdgeFabric Reverse Edge Data Plane (`cmd/edgefabric` + `pkg/{edg2,webpstage}` + `internal/{edge,lan,edgemux,edgeproto}`)

`edgefabric` is strictly a **reverse edge transport and native deduplication data plane** for self-hosted origin services:

- **No forward proxy**: Arbitrary client-directed `CONNECT` / SOCKS5 forwarding to random external hosts is explicitly out of scope and prohibited.
- **No UDP/QUIC tunnels**: All transport runs over standard TCP `:443` TLS 1.3 + RFC 9113 HTTP/2 (`h2` / `h2c`).
- **No `paddingScheme` in `edgefabric`**: The `cmd/edgefabric`, `pkg/edg2`, and core `internal/{edge,lan,edgemux,edgeproto}` packages must not introduce `paddingScheme` obfuscation.
- **Shadow mode isolation**: When running Shadow verification, real write requests must never be dual-sent to live production origins; shadow traffic is restricted to read-only sinks.

### AnyTLS Server & Console (`cmd/anytls-console` + `pkg/anytlsconsole`)

`cmd/anytls-console` and `pkg/anytlsconsole` are companion server-management components for running multi-key AnyTLS v1/v2 servers with an embedded web administration console and built-in `edg2_stream` HTTP decoder:

- **Outbound SSRF & admin hardening**: `anytls-console` blocks outbound connections to loopback, private/RFC1918/ULA, multicast, and cloud metadata ranges by default, enforces CSRF/CSP headers, and restricts administrative APIs to authenticated sessions on loopback (`127.0.0.1:19443`).
- **Least-privilege credential storage**: Admin credentials (`admin.json`) live under `/var/lib/anytls-console/` with `0600` permissions while `/etc/anytls-console/` is restricted to `0750`.
