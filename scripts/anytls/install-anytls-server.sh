#!/usr/bin/env bash
set -euo pipefail

service_name="${ANYTLS_SERVICE_NAME:-anytls-server}"
service_user="${ANYTLS_SERVICE_USER:-anytls}"
service_group="${ANYTLS_SERVICE_GROUP:-$service_user}"
config_dir="${ANYTLS_CONFIG_DIR:-/etc/anytls}"
env_file="${ANYTLS_ENV_FILE:-$config_dir/server.env}"
password_file="${ANYTLS_PASSWORD_FILE:-$config_dir/server.password}"
firewall_state_file="${ANYTLS_FIREWALL_STATE_FILE:-$config_dir/firewall.state}"
bin_path="${ANYTLS_BIN_PATH:-/usr/local/bin/anytls-server}"
probe_path="${ANYTLS_PROBE_BIN_PATH:-/usr/local/libexec/anytls-health-probe}"
systemd_unit="${ANYTLS_SYSTEMD_UNIT:-/etc/systemd/system/${service_name}.service}"
deployment_lock_file="${ANYTLS_DEPLOYMENT_LOCK_FILE:-/run/lock/${service_name}.install.lock}"
default_branch="${ANYTLS_BRANCH:-main}"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
detect_source_root() {
  local dir="$1" parent grandparent
  parent="$(cd -- "$dir/.." && pwd)"
  if [[ -f "$parent/go.mod" || -e "$parent/.git" ]]; then
    printf '%s' "$parent"
    return
  fi
  grandparent="$(cd -- "$dir/../.." && pwd)"
  if [[ -f "$grandparent/go.mod" || -e "$grandparent/.git" ]]; then
    printf '%s' "$grandparent"
    return
  fi
  printf '%s' "$parent"
}
resolve_installer_dir() {
  local root="$1"
  if [[ -f "$root/scripts/anytls/install-anytls-server.sh" ]]; then
    printf '%s' "$root/scripts/anytls"
  else
    printf '%s' "$root/scripts"
  fi
}
if [[ -z "${ANYTLS_UPDATE_COMMIT:-}" && -n "${ANYTLS_SRC_DIR:-}" ]]; then
  if [[ -d "$ANYTLS_SRC_DIR" ]]; then
    source_root="$(cd -- "$ANYTLS_SRC_DIR" && pwd)"
  else
    source_root="$ANYTLS_SRC_DIR"
  fi
else
  source_root="$(detect_source_root "$script_dir")"
fi
repo_root="${ANYTLS_UPDATE_REPO_ROOT:-$source_root}"
# shellcheck source=scripts/anytls/install-dedup.sh
source "$script_dir/install-dedup.sh"

transaction_dir=""
transaction_active=0
service_was_active=0
service_was_enabled=0
service_user_created=0
config_dir_existed=0
config_dir_metadata=""
deployment_lock_fd=""

usage() {
  cat <<'USAGE'
Usage:
  install-anytls-server.sh
  install-anytls-server.sh ACTION [options]

Actions:
  install            Install or reinstall anytls-server.
  update             Safely update source, rebuild, and restart service.
  status             Show service status and current client URI.
  doctor             Check deployment prerequisites and service health.
  client-config      Export client configuration (URI, Sing-box JSON, Clash YAML).
  rotate-password    Atomically rotate server password with zero-downtime reload.
  logs               View service logs via journalctl.
  restart            Restart service.
  uninstall          Stop service and remove managed files and firewall rules.
  menu               Show interactive menu. Default when no action is given.

Options for install/update/uninstall:
  -p, --password PASSWORD        AnyTLS password.
  -l, --listen ADDR             Listen address. Default: 0.0.0.0:8443
  -s, --server-name HOST        Host/IP used in generated client URI. Default: public IP.
      --fallback ADDR           Fallback address. Empty disables it. Default: 127.0.0.1:80
      --branch BRANCH           Expected source branch. Default: main (or ANYTLS_BRANCH)
      --binary FILE             Existing server binary; Go still builds the health probe.
      --padding-scheme FILE     Optional PaddingScheme file.
      --with-dedup              Enable the recommended decoder (default for new/legacy installs).
      --without-dedup           Disable decoder; later upgrades preserve this choice.
      --no-firewall             Do not modify local firewall rules.
      --non-interactive         Do not prompt; generate a password if missing.
      --dry-run                 Validate inputs and print planned changes without modifying anything.

Options for client-config:
      --format FMT              Output format: uri | sing-box | clash | all. Default: all
      --mask-password           Redact password for safe terminal screenshots.
      --qr                      Render terminal QR code (requires qrencode).

Options for rotate-password:
  -p, --password NEW            Set explicit new password (default: auto-generate 32 chars).
      --non-interactive         Rotate without confirmation prompts.

Options for logs:
      --lines N                 Number of recent log lines to show. Default: 100
  -f, --follow                  Follow log output live.
      --dedup                   Show logs for anytls-dedup instead of anytls-server.

  -h, --help                    Show this help.
USAGE
}

action="menu"
listen_addr=""
password=""
server_name=""
fallback_addr="127.0.0.1:80"
padding_scheme=""
binary_path=""
expected_branch="$default_branch"
non_interactive=0
fallback_arg_set=0
auto_firewall=1
dry_run=0
client_config_format="all"
mask_password=0
show_qr=0
log_lines="100"
log_follow=0
log_dedup=0

if [[ $# -gt 0 ]]; then
  case "$1" in
    install|update|status|doctor|client-config|rotate-password|logs|restart|uninstall|menu)
      action="$1"
      shift
      ;;
  esac
fi

require_option_value() {
  if [[ $# -lt 2 || -z "$2" ]]; then
    echo "option $1 requires a value" >&2
    exit 2
  fi
}

installer_cli_options=("$@")
while [[ $# -gt 0 ]]; do
  case "$1" in
    -p|--password)
      require_option_value "$@"
      password="$2"
      shift 2
      ;;
    -l|--listen)
      require_option_value "$@"
      listen_addr="$2"
      shift 2
      ;;
    -s|--server-name)
      require_option_value "$@"
      server_name="$2"
      shift 2
      ;;
    --padding-scheme)
      require_option_value "$@"
      padding_scheme="$2"
      shift 2
      ;;
    --fallback)
      if [[ $# -lt 2 ]]; then
        echo "option $1 requires a value (use an empty string to disable fallback)" >&2
        exit 2
      fi
      fallback_addr="$2"
      fallback_arg_set=1
      shift 2
      ;;
    --binary)
      require_option_value "$@"
      binary_path="$2"
      shift 2
      ;;
    --branch)
      require_option_value "$@"
      expected_branch="$2"
      shift 2
      ;;
    --with-dedup)
      dedup_option 1 || exit 2
      shift
      ;;
    --without-dedup)
      dedup_option 0 || exit 2
      shift
      ;;
    --non-interactive)
      non_interactive=1
      shift
      ;;
    --no-firewall)
      auto_firewall=0
      shift
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    --format)
      require_option_value "$@"
      client_config_format="$2"
      shift 2
      ;;
    --mask-password)
      mask_password=1
      shift
      ;;
    --qr)
      show_qr=1
      shift
      ;;
    --lines)
      require_option_value "$@"
      log_lines="$2"
      shift 2
      ;;
    -f|--follow)
      log_follow=1
      shift
      ;;
    --dedup)
      log_dedup=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "please run as root, for example: sudo $0" >&2
    exit 1
  fi
}

require_systemd() {
  if ! command -v systemctl >/dev/null 2>&1; then
    echo "systemd is required: systemctl not found" >&2
    exit 1
  fi
}

with_deployment_lock() {
  if [[ "$dry_run" -eq 1 || "${ANYTLS_DEPLOYMENT_LOCK_HELD:-0}" == "1" ]]; then
    "$@"
    return
  fi
  if ! command -v flock >/dev/null 2>&1; then
    echo "flock is required for safe deployment; install util-linux" >&2
    return 1
  fi
  install -d -m 0755 "$(dirname "$deployment_lock_file")" || return 1
  if ! exec {deployment_lock_fd}>"$deployment_lock_file"; then
    deployment_lock_fd=""
    return 1
  fi
  if ! flock -n "$deployment_lock_fd"; then
    echo "another AnyTLS deployment is already running (lock: $deployment_lock_file)" >&2
    exec {deployment_lock_fd}>&-
    deployment_lock_fd=""
    return 75
  fi
  local status=0
  ANYTLS_DEPLOYMENT_LOCK_HELD=1 "$@" || status=$?
  flock -u "$deployment_lock_fd" || true
  exec {deployment_lock_fd}>&-
  deployment_lock_fd=""
  return "$status"
}

env_quote() {
  printf "%s" "$1" | sed "s/'/'\\\\''/g; s/^/'/; s/$/'/"
}

read_env_value() {
  local key="$1"
  if [[ -f "$env_file" ]]; then
    (
      set -a
      # The file is root-owned and generated by this installer.
      # shellcheck disable=SC1090
      source "$env_file"
      printf '%s' "${!key-}"
    )
  fi
}

env_key_exists() {
  local key="$1"
  [[ -f "$env_file" ]] && grep -q "^${key}=" "$env_file" 2>/dev/null
}

read_existing_password() {
  if [[ -f "$password_file" ]]; then
    IFS= read -r password_from_file <"$password_file" || true
    printf '%s' "${password_from_file:-}"
  else
    read_env_value ANYTLS_PASSWORD || true
  fi
}

detect_public_ip() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 5 https://api.ipify.org || true
  fi
}

prompt_default() {
  local prompt="$1"
  local default_value="$2"
  local value=""
  read -r -p "$prompt [$default_value]: " value </dev/tty
  printf "%s" "${value:-$default_value}"
}

prompt_password() {
  local default_value="$1"
  local value=""
  if [[ -n "$default_value" ]]; then
    read -r -s -p "Password [keep existing]: " value </dev/tty
    echo >/dev/tty
    printf "%s" "${value:-$default_value}"
    return
  fi

  default_value="$(generate_password)" || return 1
  echo "Generated password: $default_value" >/dev/tty
  read -r -s -p "Password [press Enter to use generated]: " value </dev/tty
  echo >/dev/tty
  printf "%s" "${value:-$default_value}"
}

prompt_yes_no() {
  local prompt="$1"
  local default_value="$2"
  local value=""
  read -r -p "$prompt [$default_value]: " value </dev/tty
  value="${value:-$default_value}"
  [[ "$value" =~ ^([yY]|[yY][eE][sS])$ ]]
}

generate_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'
  elif [[ -r /dev/urandom ]] && command -v base64 >/dev/null 2>&1; then
    head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
  elif [[ -r /dev/urandom ]] && command -v od >/dev/null 2>&1; then
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
  else
    echo "cannot securely generate a password: openssl, base64, or od is required" >&2
    return 1
  fi
}

load_existing_defaults() {
  local existing_listen existing_password existing_host existing_fallback
  if [[ -f "$env_file" ]]; then
    if ! (
      set -a
      # shellcheck disable=SC1090
      source "$env_file"
    ); then
      echo "existing environment file is invalid: $env_file" >&2
      return 1
    fi
  fi
  existing_listen="$(read_env_value ANYTLS_LISTEN || true)"
  existing_password="$(read_existing_password || true)"
  existing_host="$(read_env_value ANYTLS_SERVER_NAME || true)"
  existing_fallback="$(read_env_value ANYTLS_FALLBACK || true)"
  listen_addr="${listen_addr:-${existing_listen:-0.0.0.0:8443}}"
  password="${password:-$existing_password}"
  server_name="${server_name:-$existing_host}"
  if [[ "$fallback_arg_set" -eq 0 ]] && env_key_exists ANYTLS_FALLBACK; then
    fallback_addr="$existing_fallback"
  fi
  dedup_load_defaults "${1:-deploy}" || return 1
}

collect_install_inputs() {
  load_existing_defaults || return 1
  if [[ "$non_interactive" -eq 1 ]]; then
    if [[ -z "$password" ]]; then
      password="$(generate_password)" || return 1
    fi
    server_name="${server_name:-$(detect_public_ip)}"
    return
  fi

  echo
  echo "AnyTLS server setup"
  echo "Press Enter to accept defaults."
  echo
  password="$(prompt_password "$password")" || return 1
  listen_addr="$(prompt_default "Listen address" "${listen_addr:-0.0.0.0:8443}")" || return 1
  server_name="${server_name:-$(detect_public_ip)}"
  server_name="$(prompt_default "Server IP/domain for client URI" "${server_name:-YOUR_SERVER_IP}")" || return 1
  fallback_addr="$(prompt_default "Fallback address (type 'none' to disable)" "${fallback_addr:-127.0.0.1:80}")" || return 1
  [[ "$fallback_addr" == "none" || "$fallback_addr" == "off" ]] && fallback_addr=""
  if [[ -z "$dedup_requested" ]]; then
    local dedup_default=n
    [[ "$dedup_enabled" == 1 ]] && dedup_default=y
    if prompt_yes_no "Install request deduplication decoder (recommended)?" "$dedup_default"; then
      dedup_enabled=1
    else
      dedup_enabled=0
    fi
  fi
  if [[ -z "$padding_scheme" ]] && prompt_yes_no "Use custom PaddingScheme file?" "n"; then
    padding_scheme="$(prompt_default "PaddingScheme file path" "")" || return 1
  fi
}

split_endpoint() {
  local endpoint="$1"
  endpoint_host=""
  endpoint_port=""
  if [[ "$endpoint" =~ ^\[([^]]+)\]:([0-9]+)$ ]]; then
    endpoint_host="${BASH_REMATCH[1]}"
    endpoint_port="${BASH_REMATCH[2]}"
  elif [[ "$endpoint" =~ ^([^:]*):([0-9]+)$ ]]; then
    endpoint_host="${BASH_REMATCH[1]}"
    endpoint_port="${BASH_REMATCH[2]}"
  else
    return 1
  fi
  if [[ -n "$endpoint_host" && ! "$endpoint_host" =~ ^[A-Za-z0-9._:%-]+$ ]]; then
    return 1
  fi
  (( endpoint_port >= 1 && endpoint_port <= 65535 ))
}

validate_inputs() {
  if [[ -z "$password" || "$password" == *$'\n'* || "$password" == *$'\r'* ]]; then
    echo "password must be non-empty and must not contain newlines" >&2
    return 1
  fi
  if ! split_endpoint "$listen_addr"; then
    echo "invalid listen address '$listen_addr'; use HOST:PORT or [IPv6]:PORT" >&2
    return 1
  fi
  local normalized_server_name="${server_name#[}"
  normalized_server_name="${normalized_server_name%]}"
  if [[ -z "$normalized_server_name" || "$normalized_server_name" == "YOUR_SERVER_IP" || ! "$normalized_server_name" =~ ^[A-Za-z0-9._:%-]+$ ]]; then
    echo "invalid server name '$server_name'; pass a public IP or DNS name with --server-name" >&2
    return 1
  fi
  if [[ -n "$fallback_addr" ]] && ! split_endpoint "$fallback_addr"; then
    echo "invalid fallback address '$fallback_addr'; use HOST:PORT, [IPv6]:PORT, or an empty string" >&2
    return 1
  fi
  if [[ -n "$padding_scheme" && ! -r "$padding_scheme" ]]; then
    echo "padding scheme file not readable: $padding_scheme" >&2
    return 1
  fi
  if [[ -n "$binary_path" && ! -f "$binary_path" ]]; then
    echo "binary not found: $binary_path" >&2
    return 1
  fi
  dedup_preflight || return 1
  if [[ -z "$expected_branch" || "$expected_branch" == -* ]]; then
    echo "invalid branch name: $expected_branch" >&2
    return 1
  fi
  if command -v git >/dev/null 2>&1 && ! git check-ref-format --branch "$expected_branch" >/dev/null 2>&1; then
    echo "invalid branch name: $expected_branch" >&2
    return 1
  fi
}

group_exists() {
  if command -v getent >/dev/null 2>&1; then
    getent group "$1" >/dev/null 2>&1
  else
    grep -q "^${1}:" /etc/group 2>/dev/null
  fi
}

ensure_service_user() {
  service_user_created=0
  if id "$service_user" >/dev/null 2>&1; then
    if ! group_exists "$service_group"; then
      echo "service group does not exist: $service_group" >&2
      return 1
    fi
    return
  fi
  echo "creating system user $service_user..."
  if command -v useradd >/dev/null 2>&1; then
    if group_exists "$service_group"; then
      useradd --system --gid "$service_group" --home-dir /nonexistent --shell /usr/sbin/nologin "$service_user" || return 1
    else
      useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin "$service_user" || return 1
    fi
  elif command -v adduser >/dev/null 2>&1; then
    adduser -S -D -H -s /sbin/nologin "$service_user" || return 1
  else
    echo "cannot create service user: useradd/adduser not found" >&2
    return 1
  fi
  service_user_created=1
}

remove_created_service_user() {
  if [[ "${service_user_created:-0}" -eq 1 ]]; then
    userdel "$service_user" >/dev/null 2>&1 || deluser "$service_user" >/dev/null 2>&1 || true
    service_user_created=0
  fi
}

run_candidate_tests() {
  if [[ "${ANYTLS_SKIP_CANDIDATE_TESTS:-0}" == "1" ]]; then
    return
  fi
  echo "downloading Go modules and running candidate tests..."
  local candidate_scripts_dir
  candidate_scripts_dir="$(resolve_installer_dir "$source_root")"
  if ! (
    cd "$source_root" &&
      go mod download &&
      go test ./... &&
      bash -n "$candidate_scripts_dir/install-anytls-server.sh" "$candidate_scripts_dir/install-dedup.sh" "$candidate_scripts_dir/bootstrap-anytls-server.sh" "$candidate_scripts_dir/test-installation.sh" &&
      ANYTLS_DEPLOYMENT_LOCK_HELD=0 ANYTLS_SKIP_CANDIDATE_TESTS=1 bash "$candidate_scripts_dir/test-installation.sh"
  ); then
    return 1
  fi
}

build_staged_binaries() {
  local stage_dir="$1"
  if ! command -v go >/dev/null 2>&1; then
    echo "Go is required to build the health probe. Run bootstrap first." >&2
    return 1
  fi

  if [[ -n "$binary_path" ]]; then
    install -m 0755 "$binary_path" "$stage_dir/anytls-server" || return 1
  fi

  if [[ -e "$repo_root/.git" ]]; then
    local current_branch
    current_branch="$(git -C "$repo_root" rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
    if [[ "${ANYTLS_UPDATE_STAGED:-0}" != "1" && -n "$expected_branch" && "$current_branch" != "$expected_branch" &&
          ! ( "$current_branch" == HEAD && -f "$repo_root/.git" ) ]]; then
      echo "warning: current branch is '${current_branch:-unknown}', expected '$expected_branch'" >&2
    fi
  fi
  run_candidate_tests || return 1
  echo "building AnyTLS candidates from $repo_root..."
  if [[ -z "$binary_path" ]]; then
    (cd "$source_root" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$stage_dir/anytls-server" ./cmd/server) || return 1
  fi
  (cd "$source_root" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$stage_dir/anytls-client" ./cmd/client) || return 1
  dedup_build "$stage_dir" || return 1
}

write_staged_files() {
  local stage_dir="$1"
  printf '%s' "$password" >"$stage_dir/server.password" || return 1
  chmod 0640 "$stage_dir/server.password" || return 1

  local staged_padding=""
  if [[ -n "$padding_scheme" ]]; then
    install -m 0640 "$padding_scheme" "$stage_dir/padding.txt" || return 1
    staged_padding="$config_dir/padding.txt"
  elif [[ -f "$config_dir/padding.txt" ]]; then
    install -m 0640 "$config_dir/padding.txt" "$stage_dir/padding.txt" || return 1
    staged_padding="$config_dir/padding.txt"
  fi

  if ! cat >"$stage_dir/server.env" <<EOF
ANYTLS_LISTEN=$(env_quote "$listen_addr")
ANYTLS_PASSWORD_FILE=$(env_quote "$password_file")
ANYTLS_SERVER_NAME=$(env_quote "$server_name")
ANYTLS_FALLBACK=$(env_quote "$fallback_addr")
ANYTLS_PADDING_SCHEME=$(env_quote "$staged_padding")
LOG_LEVEL=info
EOF
  then
    return 1
  fi
  chmod 0640 "$stage_dir/server.env" || return 1

  if ! cat >"$stage_dir/${service_name}.service" <<EOF
[Unit]
Description=AnyTLS Server
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=all
User=$service_user
Group=$service_group
EnvironmentFile=$env_file
ExecStart=$bin_path
ExecReload=/bin/kill -USR2 \$MAINPID
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=true
LockPersonality=true
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF
  then
    return 1
  fi
  chmod 0644 "$stage_dir/${service_name}.service" || return 1
  if [[ "$dedup_enabled" == 1 ]]; then
    sed -i "/^After=network-online.target/a After=$dedup_service_name.service\nWants=$dedup_service_name.service" "$stage_dir/${service_name}.service" || return 1
  fi
  dedup_write_staged "$stage_dir" || return 1
}


verify_staged_units() {
  local stage_dir="$1" validation_dir="$1/unit-check" unit
  command -v systemd-analyze >/dev/null 2>&1 || { echo 'systemd-analyze is required to validate service units' >&2; return 1; }
  mkdir -p "$validation_dir" || return 1
  for unit in "$stage_dir/"*.service; do
    cp "$unit" "$validation_dir/" || return 1
  done
  sed -i "s|^ExecStart=.*|ExecStart=$stage_dir/anytls-server|" "$validation_dir/$service_name.service" || return 1
  if [[ "$dedup_enabled" == 1 ]]; then
    sed -i "s|^ExecStart=[^ ]*|ExecStart=$stage_dir/anytls-dedup|" "$validation_dir/$dedup_service_name.service" || return 1
  fi
  SYSTEMD_UNIT_PATH="$validation_dir:/usr/local/lib/systemd/system:/usr/lib/systemd/system:/lib/systemd/system" \
    systemd-analyze --man=no verify "$validation_dir/"*.service
}

backup_path() {
  local path="$1"
  local name="$2"
  if [[ -e "$path" || -L "$path" ]]; then
    cp -a "$path" "$transaction_dir/backup/$name" || return 1
    : >"$transaction_dir/backup/$name.exists" || return 1
  fi
}

restore_path() {
  local path="$1"
  local name="$2"
  if [[ -f "$transaction_dir/backup/$name.exists" ]]; then
    rm -rf "$path" || return 1
    cp -a "$transaction_dir/backup/$name" "$path" || return 1
  else
    rm -rf "$path" || return 1
  fi
}

transaction_exit() {
  local status="$1"
  trap - EXIT INT TERM
  if [[ "$transaction_active" -eq 1 ]]; then
    if ! rollback_install; then
      echo "rollback failed; manual recovery is required from $transaction_dir/backup" >&2
      status=1
      transaction_dir=""
    fi
  fi
  if [[ -n "$transaction_dir" && -d "$transaction_dir" ]]; then
    rm -rf "$transaction_dir"
  fi
  exit "$status"
}

begin_install_transaction() {
  transaction_dir="$1"
  mkdir -p "$transaction_dir/backup" || return 1
  service_was_active=0
  service_was_enabled=0
  config_dir_existed=0
  config_dir_metadata=""
  systemctl is-active "$service_name" >/dev/null 2>&1 && service_was_active=1
  systemctl is-enabled "$service_name" >/dev/null 2>&1 && service_was_enabled=1
  if [[ -d "$config_dir" ]]; then
    config_dir_existed=1
    config_dir_metadata="$(stat -c '%u:%g %a' "$config_dir")" || return 1
  elif [[ -e "$config_dir" || -L "$config_dir" ]]; then
    echo "configuration path exists but is not a directory: $config_dir" >&2
    return 1
  fi

  backup_path "$bin_path" binary || return 1
  backup_path "$probe_path" probe_binary || return 1
  backup_path "$env_file" environment || return 1
  backup_path "$password_file" password || return 1
  backup_path "$config_dir/padding.txt" padding || return 1
  backup_path "$config_dir/user.managed" user_managed || return 1
  backup_path "$systemd_unit" unit || return 1
  dedup_backup || return 1
  transaction_active=1
  trap 'transaction_exit $?' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

commit_install_transaction() {
  transaction_active=0
  trap - EXIT INT TERM
}

rollback_install() {
  echo "installation failed; restoring previous files..." >&2
  transaction_active=0
  local rollback_failed=0
  restore_path "$bin_path" binary || rollback_failed=1
  restore_path "$probe_path" probe_binary || rollback_failed=1
  restore_path "$env_file" environment || rollback_failed=1
  restore_path "$password_file" password || rollback_failed=1
  restore_path "$config_dir/padding.txt" padding || rollback_failed=1
  restore_path "$config_dir/user.managed" user_managed || rollback_failed=1
  restore_path "$systemd_unit" unit || rollback_failed=1
  dedup_restore_files || rollback_failed=1
  if [[ "$config_dir_existed" -eq 1 ]]; then
    if [[ -n "$config_dir_metadata" ]]; then
      chown "${config_dir_metadata%% *}" "$config_dir" || rollback_failed=1
      chmod "${config_dir_metadata##* }" "$config_dir" || rollback_failed=1
    fi
  else
    rm -rf "$config_dir" || rollback_failed=1
  fi
  systemctl daemon-reload >/dev/null 2>&1 || rollback_failed=1
  dedup_restore_state || rollback_failed=1
  if [[ "$service_was_enabled" -eq 1 ]]; then
    systemctl enable "$service_name" >/dev/null 2>&1 || rollback_failed=1
  else
    systemctl disable "$service_name" >/dev/null 2>&1 || true
  fi
  if [[ "$service_was_active" -eq 1 && "${main_restarted:-1}" -eq 0 && "${main_reloaded:-0}" -eq 0 ]]; then
    # Never restarted or reloaded: it still runs the files just restored.
    wait_for_service_stable || rollback_failed=1
  elif [[ "$service_was_active" -eq 1 && "${main_reloaded:-0}" -eq 1 && "${main_restarted:-0}" -eq 0 ]]; then
    local rollback_pid
    rollback_pid="$(systemctl show --property MainPID --value "$service_name" 2>/dev/null || true)"
    if ! { systemctl reload "$service_name" >/dev/null 2>&1 && wait_for_service_pid_change "$service_name" "$rollback_pid" && wait_for_service_stable; }; then
      if ! systemctl restart "$service_name" >/dev/null 2>&1 || ! wait_for_service_stable; then
        rollback_failed=1
      fi
    fi
  elif [[ "$service_was_active" -eq 1 ]]; then
    if ! systemctl restart "$service_name" >/dev/null 2>&1 || ! wait_for_service_stable; then
      rollback_failed=1
    fi
  else
    systemctl stop "$service_name" >/dev/null 2>&1 || true
  fi
  dedup_finalize_restore_state || rollback_failed=1
  rollback_source_tree || rollback_failed=1
  if [[ "${service_user_created:-0}" -eq 1 ]]; then
    if ! userdel "$service_user" >/dev/null 2>&1 && ! deluser "$service_user" >/dev/null 2>&1; then
      rollback_failed=1
    fi
  fi
  if [[ "$rollback_failed" -ne 0 ]]; then
    echo "previous installation could not be fully restored" >&2
    return 1
  fi
  echo "previous installation restored" >&2
}

wait_for_service_pid_change() {
  local target_service="${1:-$service_name}"
  local previous_pid="${2:-}"
  local current_pid
  for _ in {1..40}; do
    if systemctl is-active "$target_service" >/dev/null 2>&1; then
      current_pid="$(systemctl show --property MainPID --value "$target_service" 2>/dev/null || true)"
      if [[ "$current_pid" =~ ^[1-9][0-9]*$ && "$current_pid" != "$previous_pid" ]]; then
        return 0
      fi
    fi
    sleep 0.25
  done
  systemctl --no-pager --full status "$target_service" >&2 || true
  journalctl -u "$target_service" -n 30 --no-pager >&2 2>/dev/null || true
  return 1
}

wait_for_service_stable() {
  local target_service="${1:-$service_name}"
  local main_pid current_pid
  main_pid=""
  for _ in {1..20}; do
    if systemctl is-active "$target_service" >/dev/null 2>&1; then
      current_pid="$(systemctl show --property MainPID --value "$target_service" 2>/dev/null || true)"
      if [[ "$current_pid" =~ ^[1-9][0-9]*$ ]]; then
        if [[ -z "$main_pid" ]]; then
          main_pid="$current_pid"
        elif [[ "$current_pid" != "$main_pid" ]]; then
          main_pid="$current_pid"
        fi
        break
      fi
    fi
    sleep 0.25
  done

  if [[ -n "$main_pid" ]]; then
    for _ in {1..12}; do
      current_pid="$(systemctl show --property MainPID --value "$target_service" 2>/dev/null || true)"
      if ! systemctl is-active "$target_service" >/dev/null 2>&1 || [[ "$current_pid" != "$main_pid" ]]; then
        main_pid=""
        break
      fi
      sleep 0.25
    done
  fi
  if [[ -n "$main_pid" ]]; then
    return 0
  fi
  systemctl --no-pager --full status "$target_service" >&2 || true
  journalctl -u "$target_service" -n 30 --no-pager >&2 2>/dev/null || true
  return 1
}

atomic_install() {
  local source="$1"
  local target="$2"
  local owner="$3"
  local group="$4"
  local mode="$5"
  local temp
  temp="$(mktemp "${target}.new.XXXXXX")" || return 1
  if ! install -o "$owner" -g "$group" -m "$mode" "$source" "$temp"; then
    rm -f "$temp"
    return 1
  fi
  if ! mv -f "$temp" "$target"; then
    rm -f "$temp"
    return 1
  fi
}

# same_file reports whether the installed file at $2 already holds the staged
# $1, counting both absent as the same.
same_file() {
  if [[ -e "$1" || -e "$2" ]]; then
    [[ -f "$1" && -f "$2" ]] && cmp -s "$1" "$2"
  fi
}

# main_service_unchanged reports whether everything the running main service
# was started from is already what is staged; restarting it would then only
# drop every proxied connection for nothing.
main_service_unchanged() {
  local stage_dir="$1"
  [[ "$service_was_active" -eq 1 ]] &&
    same_file "$stage_dir/anytls-server" "$bin_path" &&
    same_file "$stage_dir/server.env" "$env_file" &&
    same_file "$stage_dir/server.password" "$password_file" &&
    same_file "$stage_dir/padding.txt" "$config_dir/padding.txt" &&
    same_file "$stage_dir/${service_name}.service" "$systemd_unit"
}

# main_can_hot_reload reports whether only files read by a freshly exec'd
# successor changed (binary, password, padding scheme), so SIGUSR2 FD handoff
# can upgrade anytls-server without dropping active connections.
main_can_hot_reload() {
  local stage_dir="$1"
  [[ "$service_was_active" -eq 1 ]] &&
    same_file "$stage_dir/server.env" "$env_file" &&
    same_file "$stage_dir/${service_name}.service" "$systemd_unit"
}

apply_staged_install() {
  local stage_dir="$1" main_needs_restart=1 main_hot_reload=0 old_main_pid=""
  main_restarted=0
  main_reloaded=0
  if main_service_unchanged "$stage_dir"; then
    main_needs_restart=0
  elif main_can_hot_reload "$stage_dir"; then
    main_hot_reload=1
    old_main_pid="$(systemctl show --property MainPID --value "$service_name" 2>/dev/null || true)"
  fi
  install -d -o root -g "$service_group" -m 0750 "$config_dir" || return 1
  install -d -m 0755 "$(dirname "$probe_path")" || return 1
  atomic_install "$stage_dir/anytls-server" "$bin_path" root root 0755 || return 1
  atomic_install "$stage_dir/anytls-client" "$probe_path" root root 0755 || return 1
  atomic_install "$stage_dir/server.env" "$env_file" root "$service_group" 0640 || return 1
  atomic_install "$stage_dir/server.password" "$password_file" root "$service_group" 0640 || return 1
  if [[ -f "$stage_dir/padding.txt" ]]; then
    atomic_install "$stage_dir/padding.txt" "$config_dir/padding.txt" root "$service_group" 0640 || return 1
  else
    rm -f "$config_dir/padding.txt" || return 1
  fi
  atomic_install "$stage_dir/${service_name}.service" "$systemd_unit" root root 0644 || return 1
  if [[ "${service_user_created:-0}" -eq 1 ]]; then
    : >"$config_dir/user.managed" || return 1
    chown root:root "$config_dir/user.managed" || return 1
    chmod 0600 "$config_dir/user.managed" || return 1
  fi

  dedup_apply "$stage_dir" || return 1
  systemctl daemon-reload && systemctl enable "$service_name" || return 1
  if [[ "$main_needs_restart" -eq 0 ]]; then
    echo "$service_name unchanged; not restarted"
    wait_for_service_stable || return 1
    return 0
  fi
  if [[ "$main_hot_reload" -eq 1 ]]; then
    echo "$service_name hot-reloading without dropping active connections..."
    systemctl reload "$service_name" &&
      wait_for_service_pid_change "$service_name" "$old_main_pid" || return 1
    main_reloaded=1
    wait_for_service_stable || return 1
    return 0
  fi
  main_restarted=1
  systemctl restart "$service_name" && wait_for_service_stable || return 1
}

uri_encode() {
  local raw="$1"
  local output="" char hex index
  local LC_ALL=C
  for ((index = 0; index < ${#raw}; index++)); do
    char="${raw:index:1}"
    case "$char" in
      [a-zA-Z0-9.~_-]) output+="$char" ;;
      *)
        printf -v hex '%02X' "'$char"
        output+="%$hex"
        ;;
    esac
  done
  printf '%s' "$output"
}

listen_port() {
  split_endpoint "$1" || return 1
  printf '%s' "$endpoint_port"
}

probe_server_address() {
  split_endpoint "$listen_addr" || return 1
  local host="$endpoint_host"
  case "$host" in
    ""|0.0.0.0|"*") host="127.0.0.1" ;;
    ::|"[::]") host="::1" ;;
  esac
  if [[ "$host" == *:* ]]; then
    printf '[%s]:%s' "$host" "$endpoint_port"
  else
    printf '%s:%s' "$host" "$endpoint_port"
  fi
}

run_anytls_probe() {
  local probe_binary="$1"
  local server_address
  server_address="$(probe_server_address)" || return 1
  echo "running end-to-end AnyTLS health probe against $server_address..."
  if [[ -n "${ANYTLS_HEALTH_PROBE_COMMAND:-}" ]]; then
    "$ANYTLS_HEALTH_PROBE_COMMAND" "$server_address" "$password_file"
    return
  fi
  LOG_LEVEL=warn "$probe_binary" \
    -probe \
    -s "$server_address" \
    -password-file "$password_file" \
    -insecure=true \
    -m 0
}

normalize_uri_host() {
  local host="$1"
  host="${host#[}"
  host="${host%]}"
  if [[ "$host" == *:* ]]; then
    host="${host//%/%25}"
    printf '[%s]' "$host"
  else
    printf '%s' "$host"
  fi
}

client_uri() {
  local host port encoded_password current_listen current_password
  host="${server_name:-$(read_env_value ANYTLS_SERVER_NAME || true)}"
  host="${host:-$(detect_public_ip)}"
  host="${host:-YOUR_SERVER_IP}"
  current_listen="${listen_addr:-$(read_env_value ANYTLS_LISTEN || true)}"
  current_listen="${current_listen:-0.0.0.0:8443}"
  port="$(listen_port "$current_listen")"
  current_password="${password:-$(read_existing_password || true)}"
  encoded_password="$(uri_encode "$current_password")"
  echo "anytls://$encoded_password@$(normalize_uri_host "$host"):$port/?insecure=1"
}

read_firewall_state() {
  managed_firewall_backend=""
  managed_firewall_port=""
  if [[ -f "$firewall_state_file" ]]; then
    IFS=' ' read -r managed_firewall_backend managed_firewall_port <"$firewall_state_file" || true
  fi
}

remove_firewall_rule() {
  local backend="$1"
  local port="$2"
  [[ -n "$backend" && -n "$port" ]] || return 0
  echo "firewall: removing managed $backend rule for tcp/$port"
  case "$backend" in
    ufw) ufw --force delete allow "$port/tcp" >/dev/null 2>&1 || true ;;
    firewalld)
      firewall-cmd --permanent --remove-port="$port/tcp" >/dev/null 2>&1 || true
      firewall-cmd --reload >/dev/null 2>&1 || true
      ;;
    iptables) iptables -D INPUT -p tcp --dport "$port" -j ACCEPT >/dev/null 2>&1 || true ;;
  esac
}

ensure_firewall_rule() {
  local port="$1"
  added_firewall_backend=""
  firewall_rule_ready=0
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    if ufw status 2>/dev/null | grep -Eq "(^|[^0-9])${port}/tcp[[:space:]]+ALLOW"; then
      echo "firewall: ufw already allows tcp/$port"
      firewall_rule_ready=1
    else
      echo "firewall: opening tcp/$port with ufw"
      if ufw allow "$port/tcp"; then
        added_firewall_backend="ufw"
        firewall_rule_ready=1
      else
        echo "firewall: failed to add ufw rule; configure it manually" >&2
      fi
    fi
    return
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if firewall-cmd --query-port="$port/tcp" >/dev/null 2>&1; then
      echo "firewall: firewalld already allows tcp/$port"
      firewall_rule_ready=1
    else
      echo "firewall: opening tcp/$port with firewalld"
      if firewall-cmd --permanent --add-port="$port/tcp" && firewall-cmd --reload; then
        added_firewall_backend="firewalld"
        firewall_rule_ready=1
      else
        echo "firewall: failed to add firewalld rule; configure it manually" >&2
      fi
    fi
    return
  fi
  if command -v iptables >/dev/null 2>&1; then
    if iptables -C INPUT -p tcp --dport "$port" -j ACCEPT >/dev/null 2>&1; then
      echo "firewall: iptables already allows tcp/$port"
      firewall_rule_ready=1
    else
      echo "firewall: opening tcp/$port with iptables runtime rule"
      if iptables -I INPUT -p tcp --dport "$port" -j ACCEPT; then
        echo "firewall: iptables runtime rules may not persist after reboot"
        added_firewall_backend="iptables"
        firewall_rule_ready=1
      else
        echo "firewall: failed to add iptables rule; configure it manually" >&2
      fi
    fi
    return
  fi
  echo "firewall: no supported tool detected; open tcp/$port in the provider firewall"
}

reconcile_firewall() {
  local new_port="$1"
  read_firewall_state
  if [[ "$auto_firewall" -ne 1 ]]; then
    echo "firewall: skipped by --no-firewall; existing managed rule left unchanged"
    return
  fi
  if [[ "$managed_firewall_port" == "$new_port" && -n "$managed_firewall_backend" ]]; then
    case "$managed_firewall_backend" in
      ufw) ufw status 2>/dev/null | grep -Eq "(^|[^0-9])${new_port}/tcp[[:space:]]+ALLOW" && { echo "firewall: managed ufw rule already covers tcp/$new_port"; return; } ;;
      firewalld) firewall-cmd --query-port="$new_port/tcp" >/dev/null 2>&1 && { echo "firewall: managed firewalld rule already covers tcp/$new_port"; return; } ;;
      iptables) iptables -C INPUT -p tcp --dport "$new_port" -j ACCEPT >/dev/null 2>&1 && { echo "firewall: managed iptables rule already covers tcp/$new_port"; return; } ;;
    esac
    echo "firewall: recorded rule is missing; recreating tcp/$new_port"
  fi
  ensure_firewall_rule "$new_port"
  if [[ "$firewall_rule_ready" -ne 1 ]]; then
    echo "firewall: tcp/$new_port was not opened automatically; previous managed rule was retained" >&2
    echo "firewall: open tcp/$new_port manually in the local and provider firewalls" >&2
    return 0
  fi
  if [[ -n "$managed_firewall_backend" && "$managed_firewall_port" != "$new_port" ]]; then
    remove_firewall_rule "$managed_firewall_backend" "$managed_firewall_port"
  fi
  if [[ -n "$added_firewall_backend" ]]; then
    printf '%s %s\n' "$added_firewall_backend" "$new_port" >"$firewall_state_file"
    chmod 0600 "$firewall_state_file"
  else
    rm -f "$firewall_state_file"
  fi
}

print_summary() {
  local port
  port="$(listen_port "$listen_addr")"
  echo
  echo "anytls-server is installed and started."
  echo "service: sudo systemctl status $service_name"
  echo "logs:    sudo $0 logs --follow"
  echo "config:  sudo $0 client-config"
  echo "doctor:  sudo $0 doctor"
  echo "rotate:  sudo $0 rotate-password"
  echo "port:    $port/tcp must also be open in your cloud firewall/security group."
  [[ -n "$fallback_addr" ]] && echo "fallback: invalid AnyTLS traffic is forwarded to $fallback_addr."
  echo
  echo "Client URI:"
  client_uri
  dedup_status
  if [[ "$dedup_enabled" == 1 ]]; then
    echo 'Decoder is ready. Verify client discovery, business requests and actual dedup savings separately.'
  fi
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\t'/\\t}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\n'/\\n}"
  printf '%s' "$s"
}

yaml_single_quote() {
  local s="$1"
  s="${s//\'/\'\'}"
  printf "'%s'" "$s"
}

show_client_config() {
  case "$client_config_format" in
    uri|sing-box|clash|all) ;;
    *)
      echo "invalid --format '$client_config_format'; expected uri, sing-box, clash, or all" >&2
      return 2
      ;;
  esac

  if [[ ! -f "$env_file" && -z "$listen_addr" && -z "$password" ]]; then
    echo "no deployed AnyTLS configuration found at $env_file; install first" >&2
    return 1
  fi
  load_existing_defaults read || return 1

  local host raw_host port current_listen current_password display_password uri_password uri
  host="${server_name:-$(read_env_value ANYTLS_SERVER_NAME || true)}"
  host="${host:-$(detect_public_ip)}"
  host="${host:-YOUR_SERVER_IP}"
  raw_host="${host#[}"
  raw_host="${raw_host%]}"
  current_listen="${listen_addr:-$(read_env_value ANYTLS_LISTEN || true)}"
  current_listen="${current_listen:-0.0.0.0:8443}"
  port="$(listen_port "$current_listen")" || return 1
  current_password="${password:-$(read_existing_password || true)}"
  if [[ -z "$current_password" ]]; then
    echo "server password is missing or unreadable ($password_file)" >&2
    return 1
  fi

  if [[ "$mask_password" -eq 1 ]]; then
    display_password="***REDACTED***"
    uri_password="***REDACTED***"
  else
    display_password="$current_password"
    uri_password="$(uri_encode "$current_password")"
  fi
  uri="anytls://${uri_password}@$(normalize_uri_host "$host"):${port}/?insecure=1"

  local json_host json_pass yaml_host yaml_pass
  json_host="$(json_escape "$raw_host")"
  json_pass="$(json_escape "$display_password")"
  yaml_host="$(yaml_single_quote "$raw_host")"
  yaml_pass="$(yaml_single_quote "$display_password")"

  if [[ "$client_config_format" == "uri" ]]; then
    printf '%s\n' "$uri"
  elif [[ "$client_config_format" == "sing-box" ]]; then
    cat <<EOF
{
  "type": "anytls",
  "tag": "anytls-out",
  "server": "$json_host",
  "server_port": $port,
  "password": "$json_pass",
  "tls": {
    "enabled": true,
    "insecure": true
  }
}
EOF
  elif [[ "$client_config_format" == "clash" ]]; then
    cat <<EOF
- name: anytls-server
  type: anytls
  server: $yaml_host
  port: $port
  password: $yaml_pass
  skip-cert-verify: true
  udp: false
EOF
  else
    echo "AnyTLS URI:"
    printf '%s\n' "$uri"
    echo
    echo "Sing-box Outbound (JSON):"
    cat <<EOF
{
  "type": "anytls",
  "tag": "anytls-out",
  "server": "$json_host",
  "server_port": $port,
  "password": "$json_pass",
  "tls": {
    "enabled": true,
    "insecure": true
  }
}
EOF
    echo
    echo "Mihomo / Clash Meta Proxy (YAML):"
    cat <<EOF
- name: anytls-server
  type: anytls
  server: $yaml_host
  port: $port
  password: $yaml_pass
  skip-cert-verify: true
  udp: false
EOF
  fi

  if [[ "$show_qr" -eq 1 || ( -t 1 && "$mask_password" -eq 0 && ( "$client_config_format" == "all" || "$client_config_format" == "uri" ) ) ]]; then
    if [[ "$mask_password" -eq 1 ]]; then
      echo "QR code omitted because --mask-password is enabled." >&2
    elif command -v qrencode >/dev/null 2>&1; then
      echo
      echo "QR Code:"
      qrencode -t ANSIUTF8 "$uri"
    elif [[ "$show_qr" -eq 1 ]]; then
      echo "qrencode not found; install qrencode to render terminal QR codes" >&2
    fi
  fi
}

do_rotate_password() {
  require_root
  require_systemd
  if [[ ! -f "$env_file" || ! -f "$password_file" ]]; then
    echo "no deployed AnyTLS installation found ($env_file / $password_file)" >&2
    return 1
  fi

  local requested_password="$password"
  password=""
  load_existing_defaults read || return 1

  local new_password=""
  if [[ -n "$requested_password" ]]; then
    new_password="$requested_password"
  elif [[ "$non_interactive" -eq 1 ]]; then
    local generated
    generated="$(generate_password)" || return 1
    new_password="${generated:0:32}"
  else
    local generated
    generated="$(generate_password)" || return 1
    generated="${generated:0:32}"
    read -r -s -p "New password [press Enter to auto-generate 32 chars]: " new_password </dev/tty
    echo >/dev/tty
    new_password="${new_password:-$generated}"
  fi

  if [[ -z "$new_password" || "$new_password" == *$'\n'* || "$new_password" == *$'\r'* ]]; then
    echo "new password must be non-empty and must not contain newlines" >&2
    return 1
  fi

  if [[ -z "${ANYTLS_HEALTH_PROBE_COMMAND:-}" && ! -x "$probe_path" ]]; then
    echo "health probe binary not found at $probe_path; cannot verify password rotation safely" >&2
    return 1
  fi

  local rot_dir was_active=0 old_main_pid="" apply_ok=0
  rot_dir="$(mktemp -d)" || return 1
  cp -a "$password_file" "$rot_dir/server.password.bak" || { rm -rf "$rot_dir"; return 1; }
  systemctl is-active "$service_name" >/dev/null 2>&1 && was_active=1
  old_main_pid="$(systemctl show --property MainPID --value "$service_name" 2>/dev/null || true)"

  printf '%s' "$new_password" >"$rot_dir/server.password.new" || { rm -rf "$rot_dir"; return 1; }
  chmod 0640 "$rot_dir/server.password.new" || { rm -rf "$rot_dir"; return 1; }
  if ! atomic_install "$rot_dir/server.password.new" "$password_file" root "$service_group" 0640; then
    rm -rf "$rot_dir"
    return 1
  fi

  if [[ "$was_active" -eq 1 ]]; then
    echo "reloading $service_name with rotated password..."
    if systemctl reload "$service_name" >/dev/null 2>&1 && \
       wait_for_service_pid_change "$service_name" "$old_main_pid" && \
       wait_for_service_stable; then
      apply_ok=1
    elif systemctl restart "$service_name" >/dev/null 2>&1 && wait_for_service_stable; then
      apply_ok=1
    fi
  else
    if systemctl restart "$service_name" >/dev/null 2>&1 && wait_for_service_stable; then
      apply_ok=1
    fi
  fi

  if [[ "$apply_ok" -eq 1 ]] && run_anytls_probe "$probe_path"; then
    rm -rf "$rot_dir"
    password="$new_password"
    echo "password rotated and verified successfully."
    echo "New Client URI:"
    client_uri
    return 0
  fi

  echo "password rotation verification failed; rolling back to previous password..." >&2
  local rollback_pid=""
  cp -a "$rot_dir/server.password.bak" "$rot_dir/server.password.restore" 2>/dev/null || true
  if ! mv -f "$rot_dir/server.password.restore" "$password_file"; then
    echo "failed to restore previous password file from $rot_dir/server.password.bak" >&2
    return 1
  fi
  if [[ "$was_active" -eq 1 ]]; then
    rollback_pid="$(systemctl show --property MainPID --value "$service_name" 2>/dev/null || true)"
    if ! { systemctl reload "$service_name" >/dev/null 2>&1 && \
           wait_for_service_pid_change "$service_name" "$rollback_pid" && \
           wait_for_service_stable; }; then
      systemctl restart "$service_name" >/dev/null 2>&1 && wait_for_service_stable || true
    fi
  else
    systemctl stop "$service_name" >/dev/null 2>&1 || true
  fi
  rm -rf "$rot_dir"
  echo "previous password restored." >&2
  return 1
}

show_logs() {
  if ! command -v journalctl >/dev/null 2>&1; then
    echo "journalctl not found" >&2
    return 1
  fi
  if [[ ! "$log_lines" =~ ^[1-9][0-9]*$ ]]; then
    echo "invalid --lines value '$log_lines'; expected a positive integer" >&2
    return 2
  fi
  local target_unit="$service_name"
  if [[ "$log_dedup" -eq 1 ]]; then
    target_unit="$dedup_service_name"
  fi
  local args=(-u "$target_unit" -n "$log_lines")
  if [[ "$log_follow" -eq 1 ]]; then
    args+=(-f)
  else
    args+=(--no-pager)
  fi
  journalctl "${args[@]}"
}

print_install_dry_run_plan() {
  local mode_action="$1"
  local port
  port="$(listen_port "$listen_addr")"
  echo "=== DRY-RUN PLAN ($mode_action) ==="
  echo "No files will be written, no services will be started/restarted, and no firewall rules will be modified."
  echo
  echo "Target Paths:"
  echo "  binary:        $bin_path"
  echo "  health probe:  $probe_path"
  echo "  config dir:    $config_dir"
  echo "  env file:      $env_file"
  echo "  password file: $password_file"
  echo "  systemd unit:  $systemd_unit"
  if [[ -n "$binary_path" ]]; then
    echo "  source binary: $binary_path (prebuilt)"
  else
    echo "  source root:   $source_root (branch: $expected_branch)"
  fi
  echo
  echo "Service & Network:"
  echo "  service:       $service_name (user: $service_user:$service_group)"
  echo "  listen:        $listen_addr"
  echo "  server name:   $server_name"
  echo "  fallback:      ${fallback_addr:-disabled}"
  echo
  echo "Firewall:"
  if [[ "$auto_firewall" -eq 1 ]]; then
    echo "  action:        would ensure tcp/$port is allowed in local firewall"
  else
    echo "  action:        skipped (--no-firewall)"
  fi
  echo
  echo "Dedup Decoder:"
  if [[ "$dedup_enabled" == 1 ]]; then
    echo "  enabled:       yes"
    echo "  service:       $dedup_service_name (unit: $dedup_unit)"
    echo "  binary:        $dedup_bin"
    echo "  domains:       $dedup_domains"
    echo "  memory limit:  ${dedup_memory_max} MiB"
  else
    echo "  enabled:       no"
  fi
  echo "=== END DRY-RUN PLAN ==="
}

print_uninstall_dry_run_plan() {
  read_firewall_state
  echo "=== DRY-RUN PLAN (uninstall) ==="
  echo "No files will be removed, no services will be stopped/disabled, and no firewall rules will be modified."
  echo
  echo "Services to stop/disable:"
  echo "  - $service_name ($systemd_unit)"
  echo "  - $dedup_service_name ($dedup_unit)"
  echo
  echo "Files to remove:"
  echo "  - $bin_path"
  echo "  - $probe_path"
  echo "  - $systemd_unit"
  echo "  - $env_file"
  echo "  - $password_file"
  echo "  - $dedup_bin"
  echo "  - $dedup_unit"
  echo "  - $dedup_config"
  echo "  - $dedup_domains_file"
  echo "  - $firewall_state_file"
  echo
  echo "Firewall:"
  if [[ -n "$managed_firewall_backend" && -n "$managed_firewall_port" ]]; then
    echo "  action:        would remove managed $managed_firewall_backend rule for tcp/$managed_firewall_port"
  else
    echo "  action:        no managed firewall rule recorded"
  fi
  echo "=== END DRY-RUN PLAN ==="
}

doctor_failure=0

doctor_ok() { echo "  ok: $*"; }
doctor_warn() { echo "  warn: $*"; }
doctor_fail() { echo "  fail: $*"; doctor_failure=1; }

check_listen_port() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    if ss -ltn "( sport = :$port )" 2>/dev/null | awk 'NR > 1 { found=1 } END { exit found ? 0 : 1 }'; then
      doctor_ok "tcp/$port is listening"
    else
      doctor_fail "tcp/$port is not listening locally"
    fi
  else
    doctor_warn "ss not found; listening port was not checked"
  fi
}

check_firewall_port() {
  local port="$1"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    if ufw status 2>/dev/null | grep -Eq "(^|[^0-9])${port}/tcp[[:space:]]+ALLOW"; then
      doctor_ok "ufw allows tcp/$port"
    else
      doctor_warn "ufw does not explicitly allow tcp/$port"
    fi
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if firewall-cmd --query-port="$port/tcp" >/dev/null 2>&1; then
      doctor_ok "firewalld allows tcp/$port"
    else
      doctor_warn "firewalld does not allow tcp/$port"
    fi
  elif command -v iptables >/dev/null 2>&1; then
    if iptables -C INPUT -p tcp --dport "$port" -j ACCEPT >/dev/null 2>&1; then
      doctor_ok "iptables allows tcp/$port"
    else
      doctor_warn "no explicit iptables ACCEPT rule for tcp/$port"
    fi
  else
    doctor_warn "no supported local firewall tool detected"
  fi
}

check_fallback() {
  if [[ -z "$fallback_addr" ]]; then
    doctor_ok "fallback disabled"
    return
  fi
  split_endpoint "$fallback_addr" || { doctor_warn "invalid fallback address $fallback_addr"; return; }
  if command -v ss >/dev/null 2>&1 && [[ "$endpoint_host" == "127.0.0.1" || "$endpoint_host" == "localhost" || "$endpoint_host" == "::1" ]]; then
    if ss -ltn "( sport = :$endpoint_port )" 2>/dev/null | awk 'NR > 1 { found=1 } END { exit found ? 0 : 1 }'; then
      doctor_ok "fallback target $fallback_addr is listening"
    else
      doctor_warn "fallback target $fallback_addr is not listening"
    fi
  else
    echo "  info: fallback target $fallback_addr was not checked locally"
  fi
}

run_doctor() {
  require_systemd
  load_existing_defaults read || return 1
  doctor_failure=0
  local current_port
  current_port="$(listen_port "$listen_addr" 2>/dev/null || true)"

  echo "AnyTLS deployment doctor"
  echo
  echo "Service:"
  if systemctl is-enabled "$service_name" >/dev/null 2>&1; then
    doctor_ok "$service_name is enabled"
  else
    doctor_fail "$service_name is not enabled"
  fi
  if systemctl is-active "$service_name" >/dev/null 2>&1; then
    doctor_ok "$service_name is active"
  else
    doctor_fail "$service_name is not active"
  fi
  if [[ -x "$bin_path" ]]; then
    doctor_ok "binary exists at $bin_path"
  else
    doctor_fail "binary missing at $bin_path"
  fi
  if [[ -f "$env_file" ]]; then
    doctor_ok "config exists at $env_file"
  else
    doctor_fail "config missing at $env_file"
  fi
  if [[ -r "$password_file" ]]; then
    doctor_ok "password file exists"
  else
    doctor_fail "password file missing or unreadable"
  fi
  if [[ -f "$systemd_unit" ]]; then
    doctor_ok "systemd unit exists"
  else
    doctor_fail "systemd unit missing"
  fi
  if [[ -n "$current_port" ]]; then
    check_listen_port "$current_port"
  else
    doctor_fail "listen port is invalid"
  fi

  echo
  echo "Firewall:"
  if [[ "${ANYTLS_DOCTOR_SKIP_FIREWALL:-0}" == "1" ]]; then
    echo "  info: firewall check deferred until the service transaction is committed"
  else
    [[ -n "$current_port" ]] && check_firewall_port "$current_port"
  fi
  echo
  echo "Fallback:"
  check_fallback
  echo
  echo "Dedup:"
  dedup_doctor
  if [[ "${ANYTLS_DOCTOR_SKIP_PROBE:-0}" != 1 ]]; then
    if [[ -x "$probe_path" ]] && run_anytls_probe "$probe_path" && dedup_probe "$probe_path"; then
      doctor_ok 'end-to-end AnyTLS and enabled decoder probes passed'
    else
      doctor_fail 'end-to-end AnyTLS or decoder probe failed'
    fi
  fi
  echo
  echo "Client URI:"
  client_uri
  echo
  echo "Reminder: also open tcp/${current_port:-8443} in your cloud security group or provider firewall."

  if [[ "$doctor_failure" -ne 0 ]]; then
    echo "doctor found critical deployment failures" >&2
    return 1
  fi
}

install_or_update() {
  local stage_only="${ANYTLS_STAGE_ONLY:-}"
  if [[ "$dry_run" -eq 1 ]]; then
    collect_install_inputs || return 1
    validate_inputs || return 1
    print_install_dry_run_plan "$action"
    return 0
  fi
  if [[ -z "$stage_only" ]]; then
    require_root
    require_systemd
  fi
  collect_install_inputs || return 1
  validate_inputs || return 1

  local stage_dir stage_owned=1
  if [[ -n "$stage_only" ]]; then
    stage_dir="$stage_only"
    stage_owned=0
    install -d -m 0700 "$stage_dir" || return 1
  else
    stage_dir="$(mktemp -d)" || return 1
  fi
  if ! build_staged_binaries "$stage_dir" || ! write_staged_files "$stage_dir" || ! verify_staged_units "$stage_dir"; then
    [[ "$stage_owned" -eq 1 ]] && rm -rf "$stage_dir"
    return 1
  fi
  if [[ -n "$stage_only" ]]; then
    return
  fi

  if ! ensure_service_user || ! dedup_ensure_user; then
    dedup_remove_created_user || true
    remove_created_service_user
    rm -rf "$stage_dir"
    return 1
  fi
  if ! begin_install_transaction "$stage_dir"; then
    dedup_remove_created_user || true
    remove_created_service_user
    rm -rf "$stage_dir"
    return 1
  fi
  if ! apply_staged_install "$stage_dir"; then
    if rollback_install; then
      rm -rf "$stage_dir"
    else
      echo "recovery files retained at $stage_dir/backup" >&2
    fi
    transaction_dir=""
    return 1
  fi
  if ! run_anytls_probe "$stage_dir/anytls-client" || ! dedup_probe "$stage_dir/anytls-client" || ! dedup_finish_apply || ! ANYTLS_DOCTOR_SKIP_FIREWALL=1 ANYTLS_DOCTOR_SKIP_PROBE=1 run_doctor; then
    if rollback_install; then
      rm -rf "$stage_dir"
    else
      echo "recovery files retained at $stage_dir/backup" >&2
    fi
    transaction_dir=""
    return 1
  fi
  commit_install_transaction
  reconcile_firewall "$(listen_port "$listen_addr")"
  rm -rf "$stage_dir"
  transaction_dir=""
  print_summary
}

update_source_tree() {
  if [[ ! -e "$repo_root/.git" ]]; then
    echo "source directory is not a Git checkout: $repo_root" >&2
    return 1
  fi
  if [[ -n "$(git -C "$repo_root" status --porcelain)" ]]; then
    echo "source tree has tracked or untracked changes; commit, stash, or remove them before update" >&2
    return 1
  fi
  echo "fetching source branch $expected_branch..."
  git -C "$repo_root" fetch origin "$expected_branch:refs/remotes/origin/$expected_branch" || return 1
  local current_branch
  current_branch="$(git -C "$repo_root" branch --show-current)" || return 1
  if [[ "$current_branch" != "$expected_branch" ]]; then
    echo "current branch is '$current_branch', expected '$expected_branch'" >&2
    return 1
  fi
  git -C "$repo_root" merge-base --is-ancestor HEAD "origin/$expected_branch" || {
    echo "local branch has diverged from origin/$expected_branch; refusing automatic update" >&2
    return 1
  }
}

# Both bootstrap and direct updates run the candidate's coordinator, so old
# installer functions never apply a newer staging format.
do_update() {
  if [[ "$dry_run" -eq 1 ]]; then
    collect_install_inputs || return 1
    validate_inputs || return 1
    print_install_dry_run_plan "update"
    return 0
  fi
  require_root
  require_systemd
  if [[ -n "${ANYTLS_UPDATE_COMMIT:-}" ]]; then
    apply_candidate_update
    return
  fi
  update_source_tree || return 1
  local target_commit current_commit worktree_dir update_status=0
  target_commit="$(git -C "$repo_root" rev-parse "origin/$expected_branch")" || return 1
  current_commit="$(git -C "$repo_root" rev-parse HEAD)" || return 1
  if [[ "$target_commit" == "$current_commit" && "$source_root" == "$repo_root" ]]; then
    install_or_update
    return
  fi
  worktree_dir="$(mktemp -d)" || return 1
  rmdir "$worktree_dir" || return 1
  git -C "$repo_root" worktree add --detach "$worktree_dir" "$target_commit" || return 1
  (
    trap 'git -C "$repo_root" worktree remove --force "$worktree_dir" >/dev/null 2>&1 || true' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    local candidate_installer
    candidate_installer="$(resolve_installer_dir "$worktree_dir")/install-anytls-server.sh"
    ANYTLS_UPDATE_REPO_ROOT="$repo_root" ANYTLS_UPDATE_COMMIT="$target_commit" ANYTLS_DEPLOYMENT_LOCK_HELD=1 \
      bash "$candidate_installer" update "${original_options[@]}"
  ) || update_status=$?
  git -C "$repo_root" worktree remove --force "$worktree_dir" >/dev/null 2>&1 || true
  return "$update_status"
}

apply_candidate_update() {
  local target_commit="$ANYTLS_UPDATE_COMMIT" current_commit stage_dir
  current_commit="$(git -C "$repo_root" rev-parse HEAD)" || return 1
  [[ "$(git -C "$source_root" rev-parse HEAD)" == "$target_commit" && \
     "$(git -C "$repo_root" branch --show-current)" == "$expected_branch" && \
     -z "$(git -C "$repo_root" status --porcelain)" ]] || return 1
  git -C "$repo_root" merge-base --is-ancestor "$current_commit" "$target_commit" || return 1
  collect_install_inputs && validate_inputs || return 1
  stage_dir="$(mktemp -d)" || return 1
  if ! build_staged_binaries "$stage_dir" || ! write_staged_files "$stage_dir" || ! verify_staged_units "$stage_dir"; then
    rm -rf "$stage_dir"
    return 1
  fi
  if ! ensure_service_user || ! dedup_ensure_user || ! begin_install_transaction "$stage_dir"; then
    dedup_remove_created_user || true
    remove_created_service_user
    rm -rf "$stage_dir"
    return 1
  fi
  if ! apply_staged_install "$stage_dir" || ! run_anytls_probe "$stage_dir/anytls-client" || \
     ! dedup_probe "$stage_dir/anytls-client" || ! dedup_finish_apply || \
     ! ANYTLS_DOCTOR_SKIP_FIREWALL=1 ANYTLS_DOCTOR_SKIP_PROBE=1 run_doctor || \
     [[ "$(git -C "$repo_root" rev-parse HEAD)" != "$current_commit" || -n "$(git -C "$repo_root" status --porcelain)" ]] || \
     ! advance_source_tree "$current_commit" "$target_commit"; then
    if rollback_install; then
      rm -rf "$stage_dir"
    else
      echo "recovery files retained at $stage_dir/backup" >&2
    fi
    transaction_dir=""
    return 1
  fi
  commit_install_transaction
  reconcile_firewall "$(listen_port "$listen_addr")"
  rm -rf "$stage_dir"
  transaction_dir=""
  print_summary
}


advance_source_tree() {
  printf '%s\n' "$1" >"$transaction_dir/backup/source-before" || return 1
  printf '%s\n' "$2" >"$transaction_dir/backup/source-target" || return 1
  : >"$transaction_dir/backup/source-attempted" || return 1
  git -C "$repo_root" merge --ff-only "$2"
}

rollback_source_tree() {
  [[ -f "$transaction_dir/backup/source-attempted" ]] || return 0
  local before target head
  before="$(cat "$transaction_dir/backup/source-before")" || return 1
  target="$(cat "$transaction_dir/backup/source-target")" || return 1
  head="$(git -C "$repo_root" rev-parse HEAD)" || return 1
  [[ "$head" == "$target" || "$head" == "$before" ]] || { echo 'source changed externally; manual recovery required' >&2; return 1; }
  # Only reset a pristine tree at exactly the commit advanced by this transaction.
  # A partial checkout or external edits are preserved with the recovery journal.
  if [[ -n "$(git -C "$repo_root" status --porcelain)" ]]; then
    echo "source has edits; preserving them and recovery journal at $transaction_dir/backup" >&2
    return 1
  fi
  [[ "$head" != "$before" ]] || return 0
  git -C "$repo_root" reset --hard "$before"
}

show_status() {
  require_systemd
  load_existing_defaults read || return 1
  echo "Service:"
  systemctl --no-pager --full status "$service_name" || true
  echo
  if [[ -f "$env_file" ]]; then
    echo "Config:"
    echo "  listen: $listen_addr"
    echo "  server: $server_name"
    echo "  fallback: $fallback_addr"
    echo "  env: $env_file"
    echo
    echo "Client URI:"
    client_uri
  else
    echo "No config found at $env_file"
  fi
  dedup_status
}

do_restart() {
  require_root
  require_systemd
  load_existing_defaults read || return 1
  if [[ "$dedup_enabled" == 1 ]]; then
    systemctl restart "$dedup_service_name" || return 1
    wait_for_service_stable "$dedup_service_name" || return 1
  fi
  systemctl restart "$service_name" || return 1
  wait_for_service_stable || return 1
  show_status
}

do_uninstall() {
  if [[ "$dry_run" -eq 1 ]]; then
    print_uninstall_dry_run_plan
    return 0
  fi
  require_root
  require_systemd
  if [[ "$non_interactive" -ne 1 ]] && ! prompt_yes_no "Uninstall anytls-server and remove managed files?" "n"; then
    echo "cancelled"
    return
  fi
  read_firewall_state
  local remove_service_user=0
  [[ -f "$config_dir/user.managed" ]] && remove_service_user=1
  remove_firewall_rule "$managed_firewall_backend" "$managed_firewall_port"
  if [[ -f "$systemd_unit" ]] || systemctl is-active "$service_name" >/dev/null 2>&1 || systemctl is-enabled "$service_name" >/dev/null 2>&1; then
    systemctl stop "$service_name" || return 1
    systemctl disable "$service_name" || return 1
  fi
  if [[ -f "$dedup_unit" ]] || systemctl is-active "$dedup_service_name" >/dev/null 2>&1 || systemctl is-enabled "$dedup_service_name" >/dev/null 2>&1; then
    systemctl stop "$dedup_service_name" || return 1
    systemctl disable "$dedup_service_name" || return 1
  fi
  if [[ -f "$config_dir/dedup-user.managed" ]]; then
    if id "$dedup_user" >/dev/null 2>&1; then
      userdel "$dedup_user" || return 1
    fi
    rm -f "$config_dir/dedup-user.managed" || return 1
  fi
  rm -f "$dedup_unit" "$dedup_bin" || return 1
  rm -f "$systemd_unit" "$bin_path" "$probe_path" || return 1
  rm -f "$env_file" "$password_file" "$config_dir/padding.txt" "$config_dir/user.managed" \
    "$dedup_config" "$dedup_domains_file" "$config_dir/dedup-user.managed" "$firewall_state_file" || return 1
  rmdir "$config_dir" 2>/dev/null || true
  systemctl daemon-reload || return 1
  if [[ "$remove_service_user" -eq 1 ]]; then
    if id "$service_user" >/dev/null 2>&1; then
      userdel "$service_user" >/dev/null 2>&1 || deluser "$service_user" >/dev/null 2>&1 || return 1
    fi
  fi
  if [[ -f "$repo_root/.anytls-bootstrap-managed" && "$repo_root" != "/" && "$repo_root" != "$HOME" && "${ANYTLS_TEST_MODE:-0}" != "1" ]]; then
    echo "removing bootstrap-managed source checkout: $repo_root"
    rm -rf "$repo_root" || return 1
  fi
  echo "anytls-server uninstalled. The shared Go toolchain and OS packages were left installed."
}

set_dedup_enabled() (
  # A separate shell keeps menu-only choices from affecting later actions.
  [[ -f "$env_file" ]] || { echo 'install the server before changing the decoder' >&2; return 1; }
  dedup_requested="$1"
  non_interactive=1
  install_or_update
)

show_menu() {
  require_root
  require_systemd
  while true; do
    echo
    echo "AnyTLS Server Manager"
    echo "1) Install / Reinstall"
    echo "2) Update $expected_branch and restart"
    echo "3) Status and client URI"
    echo "4) Doctor / self-check"
    echo "5) Restart"
    echo "6) Uninstall"
    echo "7) Enable request deduplication decoder"
    echo "8) Disable request deduplication decoder"
    echo "9) Export client config (URI / Sing-box / Clash)"
    echo "10) Rotate password (zero-downtime)"
    echo "11) View service logs"
    echo "0) Exit"
    read -r -p "Select [1]: " choice </dev/tty
    choice="${choice:-1}"
    case "$choice" in
      1) with_deployment_lock install_or_update ;;
      2) with_deployment_lock do_update ;;
      3) show_status ;;
      4) run_doctor ;;
      5) with_deployment_lock do_restart ;;
      6) with_deployment_lock do_uninstall ;;
      7) with_deployment_lock set_dedup_enabled 1 ;;
      8) with_deployment_lock set_dedup_enabled 0 ;;
      9) show_client_config ;;
      10) with_deployment_lock do_rotate_password ;;
      11) show_logs ;;
      0) exit 0 ;;
      *) echo "invalid choice" ;;
    esac
  done
}

# Preserve the original CLI for candidate-version handoff, including defaults.
original_options=("${installer_cli_options[@]}")
if [[ "${ANYTLS_INSTALLER_LIB_ONLY:-0}" != "1" ]]; then
  case "$action" in
    install) with_deployment_lock install_or_update ;;
    update) with_deployment_lock do_update ;;
    status) show_status ;;
    doctor) run_doctor ;;
    client-config) show_client_config ;;
    rotate-password) with_deployment_lock do_rotate_password ;;
    logs) show_logs ;;
    restart) with_deployment_lock do_restart ;;
    uninstall) with_deployment_lock do_uninstall ;;
    menu) show_menu ;;
    *) usage >&2; exit 2 ;;
  esac
fi
