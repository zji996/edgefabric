#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/../.." && pwd)"
installer="$script_dir/install-anytls-console.sh"

test_root="$(mktemp -d)"
cleanup() {
  local status=$?
  if [[ "$status" != 0 ]]; then
    echo "console installation tests FAILED (exit $status)" >&2
  fi
  rm -rf "$test_root"
}
trap cleanup EXIT
trap 'if [[ $- == *e* ]]; then echo "assertion failed at ${BASH_SOURCE[0]}:$LINENO" >&2; fi' ERR

# Build a real anytls-console binary once for isolated tests.
built_bin="$test_root/anytls-console-built"
(cd "$repo_root" && CGO_ENABLED=0 go build -o "$built_bin" ./cmd/anytls-console)

mock_bin="$test_root/mock-bin"
mkdir -p "$mock_bin"
real_id="$(command -v id)"

export MOCK_SYSTEMCTL_LOG="$test_root/systemctl.log"
export MOCK_UFW_LOG="$test_root/ufw.log"
export MOCK_LEGACY_ACTIVE="$test_root/legacy.active"
export MOCK_CONSOLE_ACTIVE="$test_root/console.active"
: >"$MOCK_SYSTEMCTL_LOG"
: >"$MOCK_UFW_LOG"

cat >"$mock_bin/id" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "-u" && \$# -eq 1 ]]; then
  echo 0
  exit 0
fi
if [[ "\${1:-}" == "-u" && "\${2:-}" == "anytls-console" ]]; then
  echo 999
  exit 0
fi
exec "$real_id" "\$@"
EOF

cat >"$mock_bin/useradd" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

cat >"$mock_bin/chown" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

cat >"$mock_bin/systemctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$MOCK_SYSTEMCTL_LOG"
case "${1:-}" in
  is-active)
    target="${!#}"
    if [[ "$target" == "${ANYTLS_CONSOLE_LEGACY_SERVICE_NAME:-anytls-server}" ]]; then
      [[ -f "$MOCK_LEGACY_ACTIVE" ]] && exit 0 || exit 3
    fi
    if [[ "$target" == "${ANYTLS_CONSOLE_SERVICE_NAME:-anytls-console}" ]]; then
      [[ -f "$MOCK_CONSOLE_ACTIVE" ]] && exit 0 || exit 3
    fi
    exit 3
    ;;
  enable)
    touch "$MOCK_CONSOLE_ACTIVE"
    exit 0
    ;;
  disable)
    rm -f "$MOCK_CONSOLE_ACTIVE"
    exit 0
    ;;
  status)
    echo "active (running)"
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
EOF

cat >"$mock_bin/ufw" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "status" ]]; then
  echo "Status: active"
  exit 0
fi
printf '%s\n' "$*" >>"$MOCK_UFW_LOG"
exit 0
EOF

cat >"$mock_bin/getent" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "group" && "${2:-}" == "anytls" ]]; then
  echo "anytls:x:998:"
  exit 0
fi
exit 2
EOF

chmod +x "$mock_bin/id" "$mock_bin/useradd" "$mock_bin/chown" "$mock_bin/systemctl" "$mock_bin/ufw" "$mock_bin/getent"
export PATH="$mock_bin:$PATH"

# Isolated directory layout + sentinel legacy /etc/anytls files
legacy_dir="$test_root/etc-anytls"
mkdir -p "$legacy_dir"
legacy_pwd_file="$legacy_dir/server.password"
printf 'legacy-8443-password-untouched\n' >"$legacy_pwd_file"
legacy_hash_before="$(sha256sum "$legacy_pwd_file" | awk '{print $1}')"

export ANYTLS_CONSOLE_SERVICE_NAME="anytls-console"
export ANYTLS_CONSOLE_USER="anytls-console"
export ANYTLS_CONSOLE_BIN="$test_root/usr-local-bin/anytls-console"
export ANYTLS_CONSOLE_CONFIG_DIR="$test_root/etc-anytls-console"
export ANYTLS_CONSOLE_DATA_DIR="$test_root/var-lib-anytls-console"
export ANYTLS_CONSOLE_SYSTEMD_DIR="$test_root/etc-systemd-system"
export ANYTLS_CONSOLE_LEGACY_SERVICE_NAME="anytls-server"
export ANYTLS_CONSOLE_LEGACY_PASSWORD_FILE="$legacy_pwd_file"

echo "1) Testing --dry-run (zero side effects)..."
dry_out="$(bash "$installer" install --server-name console.example.test --binary "$built_bin" --non-interactive --dry-run)"
grep -q '\[DRY-RUN\]' <<<"$dry_out"
grep -q '0.0.0.0:9443' <<<"$dry_out"
grep -q '127.0.0.1:19443' <<<"$dry_out"
[[ ! -e "$ANYTLS_CONSOLE_BIN" ]]
[[ ! -e "$ANYTLS_CONSOLE_CONFIG_DIR" ]]
[[ ! -e "$ANYTLS_CONSOLE_DATA_DIR" ]]
[[ ! -e "$ANYTLS_CONSOLE_SYSTEMD_DIR" ]]
[[ ! -s "$MOCK_SYSTEMCTL_LOG" ]]
[[ ! -s "$MOCK_UFW_LOG" ]]

echo "2) Testing default coexistence install (:9443 + 127.0.0.1:19443)..."
touch "$MOCK_LEGACY_ACTIVE"
bash "$installer" install --server-name console.example.test --binary "$built_bin" --non-interactive >/dev/null

[[ -x "$ANYTLS_CONSOLE_BIN" ]]
[[ -f "$ANYTLS_CONSOLE_CONFIG_DIR/config.yaml" ]]
[[ -f "$ANYTLS_CONSOLE_DATA_DIR/admin.json" ]]
[[ ! -e "$ANYTLS_CONSOLE_CONFIG_DIR/admin.json" ]]
[[ "$(stat -c '%a' "$ANYTLS_CONSOLE_CONFIG_DIR")" == "750" ]]
grep -q 'listen: "0.0.0.0:9443"' "$ANYTLS_CONSOLE_CONFIG_DIR/config.yaml"
grep -q 'console_listen: "127.0.0.1:19443"' "$ANYTLS_CONSOLE_CONFIG_DIR/config.yaml"
grep -q "admin_file: \"$ANYTLS_CONSOLE_DATA_DIR/admin.json\"" "$ANYTLS_CONSOLE_CONFIG_DIR/config.yaml"

unit_file="$ANYTLS_CONSOLE_SYSTEMD_DIR/anytls-console.service"
[[ -f "$unit_file" ]]
grep -q 'NoNewPrivileges=yes' "$unit_file"
grep -q 'ProtectSystem=strict' "$unit_file"
grep -q 'PrivateTmp=yes' "$unit_file"
grep -qx "ReadWritePaths=$ANYTLS_CONSOLE_DATA_DIR" "$unit_file"

# Firewall allows 9443/tcp and NEVER opens 19443
grep -q 'allow 9443/tcp' "$MOCK_UFW_LOG"
if grep -q '19443' "$MOCK_UFW_LOG"; then
  echo "ERROR: ufw should never open console port 19443" >&2
  exit 1
fi

# Legacy /etc/anytls/server.password untouched
[[ "$(sha256sum "$legacy_pwd_file" | awk '{print $1}')" == "$legacy_hash_before" ]]

echo "3) Testing --import-legacy..."
bash "$installer" install --server-name console.example.test --binary "$built_bin" --import-legacy --no-firewall --non-interactive >/dev/null
[[ -f "$ANYTLS_CONSOLE_DATA_DIR/state.json" ]]
grep -q '"legacy-default"' "$ANYTLS_CONSOLE_DATA_DIR/state.json"
[[ "$(sha256sum "$legacy_pwd_file" | awk '{print $1}')" == "$legacy_hash_before" ]]

echo "4) Testing status..."
status_out="$(bash "$installer" status)"
grep -q 'coexistence mode' <<<"$status_out"

echo "5) Testing caddy-snippet..."
caddy_out="$(bash "$installer" caddy-snippet --domain panel.example.test)"
grep -q 'panel.example.test' <<<"$caddy_out"
grep -q 'reverse_proxy 127.0.0.1:19443' <<<"$caddy_out"

echo "6) Testing reset-admin..."
reset_out="$(bash "$installer" reset-admin)"
grep -q 'new admin password:' <<<"$reset_out"
[[ -f "$ANYTLS_CONSOLE_DATA_DIR/admin.json" ]]
grep -q 'pbkdf2-sha256' "$ANYTLS_CONSOLE_DATA_DIR/admin.json"

echo "7) Testing :8443 conflict detection..."
set +e
conflict_out="$(bash "$installer" install --listen 0.0.0.0:8443 --binary "$built_bin" --non-interactive 2>&1)"
conflict_rc=$?
set -e
if [[ "$conflict_rc" -eq 0 ]]; then
  echo "ERROR: expected :8443 conflict to fail when legacy anytls-server is active" >&2
  exit 1
fi
grep -qi 'port conflict' <<<"$conflict_out"

echo "8) Testing --tls-cert, --tls-key, --dedup-backend unix:... + SupplementaryGroups=anytls..."
bash "$installer" install \
  --server-name console.example.test \
  --tls-cert /etc/ssl/anytls/fullchain.pem \
  --tls-key /etc/ssl/anytls/privkey.pem \
  --dedup-backend unix:/run/anytls-dedup/back.sock \
  --binary "$built_bin" \
  --no-firewall \
  --non-interactive >/dev/null
grep -q 'tls_cert: "/etc/ssl/anytls/fullchain.pem"' "$ANYTLS_CONSOLE_CONFIG_DIR/config.yaml"
grep -q 'tls_key: "/etc/ssl/anytls/privkey.pem"' "$ANYTLS_CONSOLE_CONFIG_DIR/config.yaml"
grep -q 'dedup_backend: "unix:/run/anytls-dedup/back.sock"' "$ANYTLS_CONSOLE_CONFIG_DIR/config.yaml"
grep -q 'SupplementaryGroups=anytls' "$unit_file"

echo "9) Testing interactive wizard defaults (--dry-run)..."
wizard_out="$(printf '\n\nwizard.example.test\n\n' | ANYTLS_CONSOLE_FORCE_INTERACTIVE=1 bash "$installer" install --binary "$built_bin" --dry-run)"
grep -q 'Data-plane listen  : 0.0.0.0:9443' <<<"$wizard_out"
grep -q 'Console listen     : 127.0.0.1:19443' <<<"$wizard_out"
grep -q 'Server name        : wizard.example.test' <<<"$wizard_out"
grep -q 'Import legacy      : yes' <<<"$wizard_out"

echo "10) Testing uninstall (legacy untouched)..."
bash "$installer" uninstall --purge --yes >/dev/null
[[ ! -e "$ANYTLS_CONSOLE_BIN" ]]
[[ ! -e "$unit_file" ]]
[[ ! -e "$ANYTLS_CONSOLE_CONFIG_DIR" ]]
[[ ! -e "$ANYTLS_CONSOLE_DATA_DIR" ]]
[[ -f "$legacy_pwd_file" ]]
[[ "$(sha256sum "$legacy_pwd_file" | awk '{print $1}')" == "$legacy_hash_before" ]]

echo "11) Testing legacy \$CONFIG_DIR/admin.json migration to \$DATA_DIR/admin.json..."
mkdir -p "$ANYTLS_CONSOLE_CONFIG_DIR"
printf '{"version":1,"password_hash":"pbkdf2-sha256$100000$00112233$aabbccdd"}\n' >"$ANYTLS_CONSOLE_CONFIG_DIR/admin.json"
chmod 0600 "$ANYTLS_CONSOLE_CONFIG_DIR/admin.json"
bash "$installer" install --server-name migrate.example.test --binary "$built_bin" --no-firewall --non-interactive >/dev/null
[[ -f "$ANYTLS_CONSOLE_DATA_DIR/admin.json" ]]
[[ ! -e "$ANYTLS_CONSOLE_CONFIG_DIR/admin.json" ]]
[[ "$(stat -c '%a' "$ANYTLS_CONSOLE_CONFIG_DIR")" == "750" ]]
[[ "$(stat -c '%a' "$ANYTLS_CONSOLE_DATA_DIR/admin.json")" == "600" ]]
grep -q '00112233\$aabbccdd' "$ANYTLS_CONSOLE_DATA_DIR/admin.json"
bash "$installer" uninstall --purge --yes >/dev/null

echo "All anytls-console installation regression tests PASSED."
