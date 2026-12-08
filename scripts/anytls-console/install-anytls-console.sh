#!/usr/bin/env bash
set -euo pipefail

SERVICE_NAME="${ANYTLS_CONSOLE_SERVICE_NAME:-anytls-console}"
SERVICE_USER="${ANYTLS_CONSOLE_USER:-anytls-console}"
BIN_PATH="${ANYTLS_CONSOLE_BIN:-/usr/local/bin/anytls-console}"
CONFIG_DIR="${ANYTLS_CONSOLE_CONFIG_DIR:-/etc/anytls-console}"
DATA_DIR="${ANYTLS_CONSOLE_DATA_DIR:-/var/lib/anytls-console}"
SYSTEMD_DIR="${ANYTLS_CONSOLE_SYSTEMD_DIR:-/etc/systemd/system}"
LEGACY_SERVICE_NAME="${ANYTLS_CONSOLE_LEGACY_SERVICE_NAME:-anytls-server}"
LEGACY_PASSWORD_FILE="${ANYTLS_CONSOLE_LEGACY_PASSWORD_FILE:-/etc/anytls/server.password}"

DEFAULT_LISTEN="${ANYTLS_CONSOLE_DEFAULT_LISTEN:-0.0.0.0:9443}"
DEFAULT_CONSOLE_LISTEN="${ANYTLS_CONSOLE_DEFAULT_CONSOLE_LISTEN:-127.0.0.1:19443}"
DEFAULT_FALLBACK="${ANYTLS_CONSOLE_DEFAULT_FALLBACK:-127.0.0.1:80}"

CONFIG_FILE="$CONFIG_DIR/config.yaml"
ADMIN_FILE="$DATA_DIR/admin.json"
LEGACY_ADMIN_FILE="$CONFIG_DIR/admin.json"
STATE_FILE="$DATA_DIR/state.json"
UNIT_FILE="$SYSTEMD_DIR/$SERVICE_NAME.service"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"

log() {
  printf '[anytls-console] %s\n' "$*"
}

warn() {
  printf '[anytls-console] WARN: %s\n' "$*" >&2
}

die() {
  printf '[anytls-console] ERROR: %s\n' "$*" >&2
  exit 1
}

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    die "please run as root (or with sudo)"
  fi
}

extract_port() {
  local addr="$1"
  local port="${addr##*:}"
  if [[ "$port" =~ ^[0-9]+$ ]]; then
    printf '%s\n' "$port"
    return 0
  fi
  return 1
}

is_legacy_8443_active() {
  if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet "$LEGACY_SERVICE_NAME" 2>/dev/null; then
      return 0
    fi
  fi
  if [[ "${ANYTLS_CONSOLE_MOCK_8443_BUSY:-0}" == "1" ]]; then
    return 0
  fi
  return 1
}

check_port_8443_conflict() {
  local listen_addr="$1"
  local port=""
  port="$(extract_port "$listen_addr" || true)"
  if [[ "$port" == "8443" ]]; then
    if is_legacy_8443_active; then
      die "port conflict: --listen $listen_addr collides with running legacy service '$LEGACY_SERVICE_NAME' on :8443. Keep the default 0.0.0.0:9443 for zero-downtime coexistence, or stop '$LEGACY_SERVICE_NAME' first."
    fi
  fi
}

ensure_service_user() {
  if id -u "$SERVICE_USER" >/dev/null 2>&1; then
    return 0
  fi
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
  elif command -v adduser >/dev/null 2>&1; then
    adduser --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
  else
    die "neither useradd nor adduser found to create system user '$SERVICE_USER'"
  fi
}

install_binary() {
  local src_bin="$1"
  local target_dir
  target_dir="$(dirname -- "$BIN_PATH")"
  mkdir -p "$target_dir"

  if [[ -n "$src_bin" ]]; then
    [[ -f "$src_bin" ]] || die "specified --binary not found: $src_bin"
    install -m 0755 "$src_bin" "$BIN_PATH"
    return 0
  fi

  if [[ -f "$REPO_ROOT/go.mod" ]] && command -v go >/dev/null 2>&1; then
    log "building anytls-console from $REPO_ROOT/cmd/anytls-console ..."
    local tmp_bin
    tmp_bin="$(mktemp)"
    (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$tmp_bin" ./cmd/anytls-console)
    install -m 0755 "$tmp_bin" "$BIN_PATH"
    rm -f "$tmp_bin"
    return 0
  fi

  die "no --binary provided and cannot build from source (go toolchain or repo missing)"
}

write_config_yaml() {
  local listen_addr="$1"
  local console_listen="$2"
  local server_name="$3"
  local fallback_addr="$4"
  local tls_cert="${5:-}"
  local tls_key="${6:-}"
  local dedup_backend="${7:-}"

  cat >"$CONFIG_FILE" <<EOF
# Managed by install-anytls-console.sh
listen: "$listen_addr"
console_listen: "$console_listen"
server_name: "$server_name"
fallback: "$fallback_addr"
tls_cert: "$tls_cert"
tls_key: "$tls_key"
dedup_backend: "$dedup_backend"
state_file: "$STATE_FILE"
admin_file: "$ADMIN_FILE"
legacy_password_file: "$LEGACY_PASSWORD_FILE"
EOF
  chmod 0640 "$CONFIG_FILE"
  chown root:"$SERVICE_USER" "$CONFIG_FILE" 2>/dev/null || true
}

write_systemd_unit() {
  local dedup_backend="${1:-}"
  local supp_group_line=""
  if [[ "$dedup_backend" == unix:* ]]; then
    if command -v getent >/dev/null 2>&1 && getent group anytls >/dev/null 2>&1; then
      supp_group_line="SupplementaryGroups=anytls"
    fi
  fi

  mkdir -p "$SYSTEMD_DIR"
  {
    cat <<EOF
[Unit]
Description=AnyTLS Multi-Key Server & Embedded Web Console
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
EOF
    if [[ -n "$supp_group_line" ]]; then
      printf '%s\n' "$supp_group_line"
    fi
    cat <<EOF
ExecStart=$BIN_PATH serve -config $CONFIG_FILE
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

# Security Hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$DATA_DIR
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
  } >"$UNIT_FILE"
  chmod 0644 "$UNIT_FILE"
}

configure_firewall() {
  local listen_addr="$1"
  local port=""
  port="$(extract_port "$listen_addr" || true)"
  [[ -n "$port" ]] || return 0

  if command -v ufw >/dev/null 2>&1; then
    if ufw status 2>/dev/null | grep -qi "active"; then
      log "allowing data-plane port ${port}/tcp via ufw (console port remains localhost-only)"
      ufw allow "${port}/tcp" comment "AnyTLS Console data plane" >/dev/null
    fi
  fi
}

cmd_install() {
  local listen_addr="$DEFAULT_LISTEN"
  local console_listen="$DEFAULT_CONSOLE_LISTEN"
  local server_name=""
  local fallback_addr="$DEFAULT_FALLBACK"
  local tls_cert=""
  local tls_key=""
  local dedup_backend=""
  local binary_src=""
  local import_legacy=0
  local no_firewall=0
  local non_interactive=0
  local dry_run=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --listen)
        listen_addr="${2:?missing value for --listen}"
        shift 2
        ;;
      --console-listen)
        console_listen="${2:?missing value for --console-listen}"
        shift 2
        ;;
      --server-name)
        server_name="${2:?missing value for --server-name}"
        shift 2
        ;;
      --fallback)
        fallback_addr="${2:-}"
        shift 2
        ;;
      --tls-cert)
        tls_cert="${2:?missing value for --tls-cert}"
        shift 2
        ;;
      --tls-key)
        tls_key="${2:?missing value for --tls-key}"
        shift 2
        ;;
      --dedup-backend)
        dedup_backend="${2:?missing value for --dedup-backend}"
        shift 2
        ;;
      --binary)
        binary_src="${2:?missing value for --binary}"
        shift 2
        ;;
      --import-legacy)
        import_legacy=1
        shift
        ;;
      --no-firewall)
        no_firewall=1
        shift
        ;;
      --non-interactive)
        non_interactive=1
        shift
        ;;
      --dry-run)
        dry_run=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "unknown install option: $1"
        ;;
    esac
  done

  if [[ "$non_interactive" -eq 0 && ( -t 0 || "${ANYTLS_CONSOLE_FORCE_INTERACTIVE:-0}" == "1" ) ]]; then
    local ans=""
    printf '\n=== AnyTLS Console 安装向导 (直接回车采用默认值) ===\n'
    read -r -p "AnyTLS 数据面监听地址 [${listen_addr}]: " ans || true
    if [[ -n "$ans" ]]; then
      listen_addr="$ans"
    fi
    ans=""
    read -r -p "控制台 Web 监听地址 [${console_listen}]: " ans || true
    if [[ -n "$ans" ]]; then
      console_listen="$ans"
    fi
    ans=""
    read -r -p "服务器公网域名或 IP [${server_name:-留空自动}]: " ans || true
    if [[ -n "$ans" ]]; then
      server_name="$ans"
    fi
    if [[ "$import_legacy" -eq 0 && -f "$LEGACY_PASSWORD_FILE" ]]; then
      ans=""
      read -r -p "检测到已有密码文件 ${LEGACY_PASSWORD_FILE}，是否导入? [Y/n]: " ans || true
      case "${ans,,}" in
        ""|y|yes)
          import_legacy=1
          ;;
        *)
          import_legacy=0
          ;;
      esac
    fi
    printf '====================================================\n\n'
  fi

  check_port_8443_conflict "$listen_addr"

  if [[ "$dry_run" -eq 1 ]]; then
    cat <<EOF
[DRY-RUN] AnyTLS Console Installation Plan (zero files modified, zero systemctl/ufw calls):
  Service name       : $SERVICE_NAME
  System user        : $SERVICE_USER
  Binary path        : $BIN_PATH (source: ${binary_src:-build from repo})
  Config file        : $CONFIG_FILE
  Admin file         : $ADMIN_FILE
  State file         : $STATE_FILE
  Systemd unit       : $UNIT_FILE
  Data-plane listen  : $listen_addr
  Console listen     : $console_listen
  Server name        : ${server_name:-<auto>}
  Fallback           : ${fallback_addr:-<disabled>}
  TLS cert           : ${tls_cert:-<self-signed>}
  TLS key            : ${tls_key:-<self-signed>}
  Dedup backend      : ${dedup_backend:-<disabled>}
  Import legacy      : $([[ "$import_legacy" -eq 1 ]] && echo "yes ($LEGACY_PASSWORD_FILE)" || echo "no")
  Configure firewall : $([[ "$no_firewall" -eq 1 ]] && echo "no" || echo "yes (data-plane port only)")
  Legacy coexistence : untouched ($LEGACY_SERVICE_NAME & /etc/anytls/ will NOT be modified)
EOF
    return 0
  fi

  require_root
  ensure_service_user
  install_binary "$binary_src"

  mkdir -p "$CONFIG_DIR" "$DATA_DIR"
  chmod 0750 "$CONFIG_DIR"
  chmod 0750 "$DATA_DIR"
  chown root:"$SERVICE_USER" "$CONFIG_DIR" 2>/dev/null || true
  chown "$SERVICE_USER":"$SERVICE_USER" "$DATA_DIR" 2>/dev/null || true

  if [[ ! -f "$ADMIN_FILE" && -f "$LEGACY_ADMIN_FILE" ]]; then
    log "migrating existing admin credential from $LEGACY_ADMIN_FILE to $ADMIN_FILE ..."
    install -m 0600 "$LEGACY_ADMIN_FILE" "$ADMIN_FILE"
    chown "$SERVICE_USER":"$SERVICE_USER" "$ADMIN_FILE" 2>/dev/null || true
    rm -f "$LEGACY_ADMIN_FILE"
  fi

  write_config_yaml "$listen_addr" "$console_listen" "$server_name" "$fallback_addr" "$tls_cert" "$tls_key" "$dedup_backend"

  local init_admin_out=""
  if [[ ! -f "$ADMIN_FILE" ]]; then
    log "initializing admin console credential at $ADMIN_FILE ..."
    init_admin_out="$("$BIN_PATH" reset-admin -admin-file "$ADMIN_FILE")"
    chown "$SERVICE_USER":"$SERVICE_USER" "$ADMIN_FILE" 2>/dev/null || true
  fi

  if [[ "$import_legacy" -eq 1 ]]; then
    if [[ -f "$LEGACY_PASSWORD_FILE" ]]; then
      log "importing legacy password from $LEGACY_PASSWORD_FILE as legacy-default ..."
      "$BIN_PATH" import-legacy \
        -state-file "$STATE_FILE" \
        -legacy-password-file "$LEGACY_PASSWORD_FILE" \
        -name "legacy-default"
      chown "$SERVICE_USER":"$SERVICE_USER" "$STATE_FILE" 2>/dev/null || true
    else
      warn "legacy password file not found: $LEGACY_PASSWORD_FILE (skipping import)"
    fi
  fi

  write_systemd_unit "$dedup_backend"

  if [[ "$no_firewall" -eq 0 ]]; then
    configure_firewall "$listen_addr"
  fi

  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
      systemctl restart "$SERVICE_NAME"
    else
      systemctl enable --now "$SERVICE_NAME"
    fi
  fi

  local cport
  cport="$(extract_port "$console_listen" || echo 19443)"
  log "installation complete!"
  log "  Data plane : $listen_addr"
  log "  Console    : http://$console_listen"
  log "  SSH tunnel : ssh -N -L ${cport}:127.0.0.1:${cport} root@${server_name:-<your-server>}"
  if [[ -n "$init_admin_out" ]]; then
    printf '%s\n' "$init_admin_out"
  else
    log "  Admin cred : existing $ADMIN_FILE preserved (use 'reset-admin' to rotate)"
  fi
  : "$non_interactive"
}

cmd_status() {
  log "Service : $SERVICE_NAME"
  log "Binary  : $BIN_PATH ($([[ -x "$BIN_PATH" ]] && echo "installed" || echo "missing"))"
  log "Config  : $CONFIG_FILE ($([[ -f "$CONFIG_FILE" ]] && echo "present" || echo "missing"))"
  log "State   : $STATE_FILE ($([[ -f "$STATE_FILE" ]] && echo "present" || echo "missing"))"
  if is_legacy_8443_active; then
    log "Legacy  : $LEGACY_SERVICE_NAME (:8443) is ACTIVE (coexistence mode)"
  else
    log "Legacy  : $LEGACY_SERVICE_NAME (:8443) not active"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl status "$SERVICE_NAME" --no-pager || true
  fi
}

cmd_reset_admin() {
  require_root
  [[ -x "$BIN_PATH" ]] || die "binary not found: $BIN_PATH"
  local pwd_arg=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --password|-password)
        pwd_arg=(-password "${2:?missing password}")
        shift 2
        ;;
      *)
        die "unknown reset-admin option: $1"
        ;;
    esac
  done
  local target_admin_file="$ADMIN_FILE"
  if [[ ! -f "$target_admin_file" && -f "$CONFIG_FILE" ]]; then
    local cfg_admin
    cfg_admin="$(awk -F'"' '/^admin_file:/ {print $2; exit}' "$CONFIG_FILE" || true)"
    if [[ -n "$cfg_admin" && -f "$cfg_admin" ]]; then
      target_admin_file="$cfg_admin"
    fi
  fi
  if [[ ! -f "$target_admin_file" && -f "$LEGACY_ADMIN_FILE" ]]; then
    target_admin_file="$LEGACY_ADMIN_FILE"
  fi
  "$BIN_PATH" reset-admin -admin-file "$target_admin_file" "${pwd_arg[@]}"
  chown "$SERVICE_USER":"$SERVICE_USER" "$target_admin_file" 2>/dev/null || true
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
    systemctl restart "$SERVICE_NAME"
    log "restarted $SERVICE_NAME to apply new admin password"
  fi
}

cmd_import_legacy() {
  require_root
  [[ -x "$BIN_PATH" ]] || die "binary not found: $BIN_PATH"
  local legacy_file="$LEGACY_PASSWORD_FILE"
  local key_name="legacy-default"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --legacy-password-file)
        legacy_file="${2:?missing path}"
        shift 2
        ;;
      --name)
        key_name="${2:?missing name}"
        shift 2
        ;;
      *)
        die "unknown import-legacy option: $1"
        ;;
    esac
  done
  "$BIN_PATH" import-legacy \
    -state-file "$STATE_FILE" \
    -legacy-password-file "$legacy_file" \
    -name "$key_name"
  chown "$SERVICE_USER":"$SERVICE_USER" "$STATE_FILE" 2>/dev/null || true
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
    systemctl restart "$SERVICE_NAME"
    log "restarted $SERVICE_NAME to reload imported legacy key"
  fi
}

cmd_caddy_snippet() {
  local domain="console.example.com"
  local console_listen="$DEFAULT_CONSOLE_LISTEN"
  if [[ -f "$CONFIG_FILE" ]]; then
    local cfg_val
    cfg_val="$(awk -F'"' '/^console_listen:/ {print $2; exit}' "$CONFIG_FILE" || true)"
    if [[ -n "$cfg_val" ]]; then
      console_listen="$cfg_val"
    fi
  fi
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --domain)
        domain="${2:?missing domain}"
        shift 2
        ;;
      --console-listen)
        console_listen="${2:?missing console listen addr}"
        shift 2
        ;;
      *)
        die "unknown caddy-snippet option: $1"
        ;;
    esac
  done

  cat <<EOF
# Paste into /etc/caddy/Caddyfile (HTTPS reverse proxy for AnyTLS Console)
$domain {
    encode zstd gzip
    reverse_proxy $console_listen {
        header_up X-Real-IP {remote_host}
    }
}
EOF
}

cmd_logs() {
  if ! command -v journalctl >/dev/null 2>&1; then
    die "journalctl not found"
  fi
  exec journalctl -u "$SERVICE_NAME" "$@"
}

cmd_uninstall() {
  require_root
  local purge=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --purge)
        purge=1
        shift
        ;;
      --yes|--non-interactive)
        shift
        ;;
      *)
        die "unknown uninstall option: $1"
        ;;
    esac
  done

  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now "$SERVICE_NAME" 2>/dev/null || true
  fi
  rm -f "$UNIT_FILE" "$BIN_PATH"
  rm -rf "$CONFIG_DIR"
  if [[ "$purge" -eq 1 ]]; then
    rm -rf "$DATA_DIR"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
  fi
  log "uninstalled $SERVICE_NAME (legacy $LEGACY_SERVICE_NAME and /etc/anytls/ were NOT touched)"
}

usage() {
  cat <<EOF
Usage: $(basename "$0") <action> [options]

Actions:
  install         Install and start anytls-console (default :9443 / 127.0.0.1:19443)
                  Options: --listen, --console-listen, --server-name, --fallback,
                           --tls-cert, --tls-key, --dedup-backend, --binary,
                           --import-legacy, --no-firewall, --non-interactive, --dry-run
  status          Show service status and legacy :8443 coexistence state
  reset-admin     Reset admin console password [--password <pwd>]
  import-legacy   Import /etc/anytls/server.password as a key [--name legacy-default]
  caddy-snippet   Print Caddyfile HTTPS reverse proxy snippet [--domain host]
  logs            Tail systemd logs via journalctl
  uninstall       Remove anytls-console without touching legacy anytls-server [--purge]
EOF
}

main() {
  local action="${1:-}"
  if [[ -z "$action" || "$action" == "-h" || "$action" == "--help" ]]; then
    usage
    exit 0
  fi
  shift
  case "$action" in
    install)       cmd_install "$@" ;;
    status)        cmd_status "$@" ;;
    reset-admin)   cmd_reset_admin "$@" ;;
    import-legacy) cmd_import_legacy "$@" ;;
    caddy-snippet) cmd_caddy_snippet "$@" ;;
    logs)          cmd_logs "$@" ;;
    uninstall)     cmd_uninstall "$@" ;;
    *)
      die "unknown action: $action (run with --help)"
      ;;
  esac
}

if [[ "${ANYTLS_CONSOLE_LIB_ONLY:-0}" != "1" ]]; then
  main "$@"
fi
