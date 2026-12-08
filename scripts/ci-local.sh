#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT_DIR"

QUICK=0
INSTALL_HOOK=0

usage() {
  cat <<'EOF'
Usage: scripts/ci-local.sh [--quick] [--install-hook]

Unified local CI gate for EdgeFabric (mirrors .github/workflows/ci.yml on local hardware).

Options:
  --quick         Run Go vet, -race tests, builds, and hygiene checks (skip AnyTLS shell suites)
  --install-hook  Install a local .git/hooks/pre-push hook that invokes scripts/ci-local.sh --quick
  -h, --help      Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1 ;;
    --install-hook) INSTALL_HOOK=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if [ "$INSTALL_HOOK" -eq 1 ]; then
  HOOK_PATH="$ROOT_DIR/.git/hooks/pre-push"
  cat >"$HOOK_PATH" <<'HOOK'
#!/usr/bin/env bash
set -euo pipefail
exec "$(git rev-parse --show-toplevel)/scripts/ci-local.sh" --quick
HOOK
  chmod +x "$HOOK_PATH"
  echo "[ci-local] Installed pre-push hook at $HOOK_PATH"
  exit 0
fi

step() {
  printf '\n==> [edgefabric ci-local] %s\n' "$1"
}

START_TS=$(date +%s)

step "Go vet ($(go version))"
go vet ./...

step "Go test (-race -count=1)"
go test -race -count=1 ./...

step "Build edgefabric & anytls-console (CGO_ENABLED=0)"
TMP_BIN_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_BIN_DIR"' EXIT
CGO_ENABLED=0 go build -trimpath -o "$TMP_BIN_DIR/edgefabric" ./cmd/edgefabric
CGO_ENABLED=0 go build -trimpath -o "$TMP_BIN_DIR/anytls-console" ./cmd/anytls-console

if [ "$QUICK" -eq 0 ]; then
  step "AnyTLS shell syntax & isolated installer regression tests"
  bash -n scripts/anytls/*.sh scripts/anytls-console/*.sh
  bash scripts/anytls/test-installation.sh
  bash scripts/anytls-console/test-console-installation.sh
else
  step "AnyTLS shell syntax check (--quick)"
  bash -n scripts/anytls/*.sh scripts/anytls-console/*.sh
fi

step "Repository hygiene guardrails"
if git grep -nE '(192\.168\.[0-9]+\.[0-9]+|10\.[0-9]+\.[0-9]+\.[0-9]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+)' -- cmd/ pkg/ internal/ configs/; then
  echo "ERROR: private LAN IP detected in cmd/, pkg/, internal/, or configs/" >&2
  exit 1
fi
if git grep -nE '192\.168\.8\.[0-9]+'; then
  echo "ERROR: real LAN host IP (192.168.8.x) detected in tracked files" >&2
  exit 1
fi
matches="$(git grep -nEi 'paddingScheme' -- cmd/edgefabric/ pkg/edg2/ internal/edgemux/ internal/edge/ internal/lan/ internal/edgeproto/ configs/ | grep -Ev '^[^:]+:[0-9]+:[[:space:]]*//' || true)"
if [ -n "$matches" ]; then
  echo "ERROR: paddingScheme reference detected in core edgefabric packages:" >&2
  printf '%s\n' "$matches" >&2
  exit 1
fi

ELAPSED=$(( $(date +%s) - START_TS ))
printf '\n[edgefabric ci-local] ALL CHECKS PASSED in %ss\n' "$ELAPSED"
