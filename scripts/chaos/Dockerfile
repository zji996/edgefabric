# EdgeFabric Local Docker + tc netem Chaos Lab Image
# Uses local caddy:2-alpine (Caddy v2.11.4) + host-built static Go binaries for fast builds.
FROM caddy:2-alpine

# Install iproute2 (for `tc netem` weak-network simulation) if network is available.
RUN apk add --no-cache iproute2 ca-certificates >/dev/null 2>&1 || true

COPY edgefabric /usr/local/bin/edgefabric
COPY chaos-workload /usr/local/bin/chaos-workload

RUN chmod +x /usr/local/bin/edgefabric /usr/local/bin/chaos-workload

WORKDIR /chaos
