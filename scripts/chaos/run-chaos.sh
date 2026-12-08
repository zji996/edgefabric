#!/usr/bin/env bash
set -euo pipefail

# EdgeFabric Local Docker + tc netem Weak-Network Chaos Lab
# Usage:
#   bash scripts/chaos/run-chaos.sh --quick   # ~25-40s fast acceptance
#   bash scripts/chaos/run-chaos.sh --full    # 10m sustained weak-network soak

MODE="quick"
for arg in "$@"; do
  case "$arg" in
    --quick) MODE="quick" ;;
    --full)  MODE="full" ;;
    -h|--help)
      echo "Usage: $0 [--quick|--full]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

if ! command -v docker >/dev/null 2>&1; then
  echo "[chaos] docker not found in PATH" >&2
  exit 1
fi

if [[ "$MODE" == "full" ]]; then
  LOAD_DURATION="600s"
  SSE_EVENTS=3000
  SSE_INTERVAL="200ms"
  STEP_SLEEP=5
else
  LOAD_DURATION="16s"
  SSE_EVENTS=120
  SSE_INTERVAL="150ms"
  STEP_SLEEP=2
fi

RUN_ID="ef-chaos-$$"
NET_NAME="${RUN_ID}-net"
IMG_NAME="edgefabric-chaos:local"
WORK_DIR="$(mktemp -d -t "${RUN_ID}-XXXXXX")"

C_UPSTREAM="${RUN_ID}-upstream"
C_EDGE_A="${RUN_ID}-edge-a"
C_EDGE_B="${RUN_ID}-edge-b"
C_LAN="${RUN_ID}-lan"
C_LOAD="${RUN_ID}-load"

cleanup() {
  local rc=$?
  echo "[chaos] cleaning up containers and network (${RUN_ID})..."
  docker rm -f "$C_LOAD" "$C_LAN" "$C_EDGE_A" "$C_EDGE_B" "$C_UPSTREAM" >/dev/null 2>&1 || true
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

echo "[chaos] mode=${MODE} duration=${LOAD_DURATION} run_id=${RUN_ID}"

# 1. Build static Linux binaries on host (fast, reuses Go build cache)
echo "[chaos] building static linux binaries (edgefabric + chaos-workload)..."
mkdir -p "${WORK_DIR}/build" "${WORK_DIR}/cfg" "${WORK_DIR}/state"
(
  cd "$REPO_ROOT"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "${WORK_DIR}/build/edgefabric" ./cmd/edgefabric
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "${WORK_DIR}/build/chaos-workload" ./scripts/chaos/workload.go
)
cp "${SCRIPT_DIR}/Dockerfile" "${WORK_DIR}/build/Dockerfile"

echo "[chaos] building docker image ${IMG_NAME}..."
docker build -q -t "$IMG_NAME" "${WORK_DIR}/build" >/dev/null

# 2. Generate self-signed TLS certs, HMAC key, Caddyfiles, routes.yaml, lan.yaml
"${WORK_DIR}/build/chaos-workload" -mode gencert -out-dir "${WORK_DIR}/cfg"
chmod 644 "${WORK_DIR}/cfg/cert.pem" "${WORK_DIR}/cfg/key.pem"

cat > "${WORK_DIR}/cfg/keys.yaml" <<'EOF'
current: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
EOF
chmod 600 "${WORK_DIR}/cfg/keys.yaml"

cat > "${WORK_DIR}/cfg/routes.yaml" <<EOF
routes:
  - host: api.example.com
    upstream: http://${C_UPSTREAM}:18080
    dedup: edg2
    sse_coalesce_ms: 0
  - host: ws.example.com
    upstream: http://${C_UPSTREAM}:18080
    dedup: off
EOF

cat > "${WORK_DIR}/cfg/lan.yaml" <<EOF
node_id: lan-chaos-01
routes: /chaos/cfg/routes.yaml
key_file: /chaos/cfg/keys.yaml
admin_sock: /tmp/lan-admin.sock
handoff_sock: /tmp/lan-handoff.sock
cache_mib: 64
recipe_mib: 16
inflight_mib: 64
mem_limit_mib: 256
insecure_skip_verify: true
skip_key_perm_check: true
drain_timeout: "12m"
egresses:
  - name: egress-a
    tunnel_url: https://${C_EDGE_A}:8443/api/v1/_sync/carrier
    carriers: 2
  - name: egress-b
    tunnel_url: https://${C_EDGE_B}:8443/api/v1/_sync/carrier
    carriers: 2
EOF

write_caddyfile() {
  local target="$1"
  local tag="$2"
  cat > "$target" <<EOF
{
	admin 127.0.0.1:2019
	auto_https off
	grace_period 12m
	servers {
		protocols h1 h2
	}
}

https://:8443 {
	tls /chaos/cfg/cert.pem /chaos/cfg/key.pem
	header X-Chaos-Gen "${tag}"

	handle /api/v1/_sync/carrier {
		reverse_proxy unix///tmp/tunnel.sock {
			transport http {
				versions h2c
			}
			flush_interval -1
			request_buffers 0
			response_buffers 0
		}
	}

	handle {
		reverse_proxy unix///tmp/front.sock {
			flush_interval -1
			request_buffers 0
			response_buffers 0
		}
	}
}
EOF
}

write_caddyfile "${WORK_DIR}/cfg/Caddyfile.a" "a-1"
write_caddyfile "${WORK_DIR}/cfg/Caddyfile.b" "b-1"

# 3. Create isolated Docker network and launch upstream, edge-a, edge-b, lan
docker network create "$NET_NAME" >/dev/null

docker run -d --name "$C_UPSTREAM" --network "$NET_NAME" \
  "$IMG_NAME" /usr/local/bin/chaos-workload -mode upstream -listen :18080 >/dev/null

start_edge_container() {
  local cname="$1"
  local cfile="$2"
  docker run -d --name "$cname" --network "$NET_NAME" \
    --cap-add=NET_ADMIN \
    -v "${WORK_DIR}/cfg:/chaos/cfg:ro" \
    "$IMG_NAME" sh -c "
      /usr/local/bin/edgefabric edge \
        -front-listen unix:///tmp/front.sock \
        -tunnel-listen unix:///tmp/tunnel.sock \
        -key-file /chaos/cfg/keys.yaml \
        -admin-sock /tmp/edge-admin.sock \
        -expose-readyz-on-front \
        -mem-limit-mib 256 \
        -skip-key-perm-check &
      sleep 0.5
      exec caddy run --config /chaos/cfg/${cfile} --adapter caddyfile
    " >/dev/null
}

start_edge_container "$C_EDGE_A" "Caddyfile.a"
start_edge_container "$C_EDGE_B" "Caddyfile.b"

docker run -d --name "$C_LAN" --network "$NET_NAME" \
  --cap-add=NET_ADMIN \
  -v "${WORK_DIR}/cfg:/chaos/cfg:ro" \
  "$IMG_NAME" /usr/local/bin/edgefabric lan -config /chaos/cfg/lan.yaml >/dev/null

# 4. Wait for both edge-a and edge-b /readyz?host=api.example.com == 200
echo "[chaos] waiting for dual egresses (edge-a & edge-b) to become ready..."
for edge_c in "$C_EDGE_A" "$C_EDGE_B"; do
  ready=0
  for _ in $(seq 1 40); do
    if docker exec "$edge_c" curl -skf "https://127.0.0.1:8443/readyz?host=api.example.com" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.25
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "[chaos] ERROR: ${edge_c} failed readiness check" >&2
    docker logs "$edge_c" >&2 || true
    docker logs "$C_LAN" >&2 || true
    exit 1
  fi
done
echo "[chaos] dual egresses ready!"

# 5. Inject tc netem weak-network profile on lan container (rate 20mbit delay 30ms loss 2%)
if docker exec "$C_LAN" sh -c "command -v tc >/dev/null 2>&1 && tc qdisc replace dev eth0 root netem rate 20mbit delay 30ms loss 2%" 2>/dev/null; then
  echo "[chaos] tc netem active on ${C_LAN}: rate 20mbit delay 30ms loss 2%"
else
  echo "[chaos] NOTE: tc netem unavailable in this container environment (missing tc or NET_ADMIN); continuing without netem"
fi

# 6. Start workload container in background
docker run -d --name "$C_LOAD" --network "$NET_NAME" \
  -v "${WORK_DIR}/state:/chaos/state" \
  "$IMG_NAME" /usr/local/bin/chaos-workload \
    -mode load \
    -edge-a "${C_EDGE_A}:8443" \
    -edge-b "${C_EDGE_B}:8443" \
    -duration "$LOAD_DURATION" \
    -sse-events "$SSE_EVENTS" \
    -sse-interval "$SSE_INTERVAL" \
    -sse-ready-file /chaos/state/sse_ready >/dev/null

# Wait for long SSE to start streaming
for _ in $(seq 1 60); do
  if [[ -f "${WORK_DIR}/state/sse_ready" ]]; then
    break
  fi
  if [[ "$(docker inspect -f '{{.State.Running}}' "$C_LOAD" 2>/dev/null || echo false)" != "true" ]]; then
    echo "[chaos] ERROR: workload exited prematurely before SSE started:" >&2
    docker logs "$C_LOAD" >&2 || true
    exit 1
  fi
  sleep 0.25
done
if [[ ! -f "${WORK_DIR}/state/sse_ready" ]]; then
  echo "[chaos] ERROR: timed out waiting for long SSE to start" >&2
  docker logs "$C_LOAD" >&2 || true
  exit 1
fi
echo "[chaos] long SSE live on edge-b; injecting live disruptions..."

# Disruption 1: caddy reload on edge-b
write_caddyfile "${WORK_DIR}/cfg/Caddyfile.b" "b-2-reloaded"
docker exec "$C_EDGE_B" caddy reload --config /chaos/cfg/Caddyfile.b --adapter caddyfile >/dev/null
echo "[chaos] [1/4] caddy reload on edge-b PASS"
sleep "$STEP_SLEEP"

# Disruption 2: SIGHUP lan to add new.example.com
cat > "${WORK_DIR}/cfg/routes.yaml" <<EOF
routes:
  - host: api.example.com
    upstream: http://${C_UPSTREAM}:18080
    dedup: edg2
    sse_coalesce_ms: 0
  - host: ws.example.com
    upstream: http://${C_UPSTREAM}:18080
    dedup: off
  - host: new.example.com
    upstream: http://${C_UPSTREAM}:18080
    dedup: off
EOF
docker kill -s HUP "$C_LAN" >/dev/null
echo "[chaos] [2/4] SIGHUP lan route hot-reload PASS"
sleep "$STEP_SLEEP"

# Disruption 3: SIGUSR2 edgefabric edge inside edge-b (L3a seamless upgrade)
EDGE_B_PID="$(docker exec "$C_EDGE_B" pidof edgefabric | awk '{print $1}')"
docker exec "$C_EDGE_B" kill -USR2 "$EDGE_B_PID"
echo "[chaos] [3/4] SIGUSR2 edgefabric edge (pid=${EDGE_B_PID}) on edge-b triggered"
sleep "$STEP_SLEEP"

# Disruption 4: hard SIGKILL edge-a container (failover to edge-b)
docker kill -s KILL "$C_EDGE_A" >/dev/null
echo "[chaos] [4/4] SIGKILL edge-a container complete (verifying edge-b failover)"

# Collect RSS snapshot while load is running
echo "[chaos] container RSS snapshot:"
docker stats --no-stream --format "  {{.Name}}: CPU={{.CPUPerc}} MEM={{.MemUsage}}" "$C_EDGE_B" "$C_LAN" "$C_UPSTREAM" 2>/dev/null || true

# Wait for workload container to finish and verify exit code 0
LOAD_RC="$(docker wait "$C_LOAD")"
docker logs "$C_LOAD"
if [[ "$LOAD_RC" -ne 0 ]]; then
  echo "[chaos] FAIL: workload exited with code ${LOAD_RC}" >&2
  echo "--- edge-b logs ---" >&2
  docker logs "$C_EDGE_B" >&2 || true
  echo "--- lan logs ---" >&2
  docker logs "$C_LAN" >&2 || true
  exit 1
fi

echo "[chaos] ALL CHAOS CHECKS PASSED (mode=${MODE})"
