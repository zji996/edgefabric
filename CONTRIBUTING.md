# Contributing to EdgeFabric

Thank you for your interest in contributing to `edgefabric`! Please read these guidelines before opening a pull request.

## Development Environment

- **Go**: Minimum Go `1.25+` (required by `go.mod`). Release builds and local development strongly prefer **Go `1.26+` / `go1.27.2`** (`GOTOOLCHAIN=go1.27.2`).
- **OS**: Linux (for systemd script tests, `SO_PEERCRED` UDS handoff, and Docker + `tc netem` chaos tests).
- **Optional Tools**:
  - `docker` (for `scripts/chaos/run-chaos.sh`)
  - `python3` (for `scripts/anytls/test-installation.sh` and `scripts/anytls/test-systemd-dedup.py`)
  - `caddy` v2.11+ (for real Caddy E2E integration tests in `cmd/edgefabric/`)

## TLS Fingerprint Guardrails (`godebug*.go`)

`cmd/edgefabric/` contains version-gated `godebug*.go` files (`godebug.go`, `godebug_go125.go`, `godebug_go126.go`) that pin `//go:debug default=go1.XX` to the active Go toolchain so binaries never silently fall back to legacy Go 1.24 TLS defaults (SHA-1 signatures enabled, post-quantum hybrid key exchange disabled).

- Never remove or weaken `cmd/edgefabric/godebug*.go`.
- Always verify with `go test -race -count=1 ./cmd/edgefabric/ -run TestGodebug`.

## Architectural Red Lines

Contributions to `cmd/edgefabric/` and `internal/` must uphold the following invariants:

1. **No UDP/QUIC tunnel transport** and **no `paddingScheme`** in `cmd/edgefabric/` or `internal/`.
2. **Non-blocking `recvLoop` in `internal/edgemux`**: Never introduce unbounded or blocking channels on the read path that can head-of-line block a carrier.
3. **No forward proxy**: `edgefabric` only routes traffic to explicitly registered reverse origins.
4. **Shadow mode safety**: Never dual-send real mutating requests to live production origins.

## Standard Verification Commands

Run these checks locally before submitting a pull request:

```bash
# 1. Static analysis & full race-detector test suite
go vet ./...
go test -race -count=1 ./...

# 2. TLS GODEBUG guardrail check
go test -race -count=1 ./cmd/edgefabric/ -run TestGodebug

# 3. AnyTLS deployment script syntax & isolated regression suite
bash -n scripts/anytls/*.sh
bash scripts/anytls/test-installation.sh

# 4. Local Docker + tc netem chaos verification (~25-40s, requires Docker)
bash scripts/chaos/run-chaos.sh --quick
```

## Commit & PR Hygiene

- Keep commits focused on one clear, independently verifiable change.
- **Zero secret / private-IP leakage**: Before committing, verify that no real public IPs, private LAN IPs (`192.168.x.x`, `10.x.x.x`, `172.16-31.x.x`), private domains, tokens, private keys, or cloud API keys appear in code, configs, or documentation. Use RFC 5737 / RFC 2606 placeholders (`example.com`, `2001:db8::1`, `127.0.0.1`).
- Update relevant documentation (`README.md`, `scripts/anytls/README.md`, `THIRD_PARTY_NOTICES.md`, or `docs/design/`) when changing user-facing behavior or dependencies.
