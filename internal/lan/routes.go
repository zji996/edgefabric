package lan

import (
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/zji996/edgefabric/internal/edgeproto"
)

// routeTable holds the LAN node's declarative route table with atomic updates
// and monotonic generation numbering (§5.2).
//
// Lookup always returns a value copy of edgeproto.Route so that subsequent
// route reloads or host deletions never interfere with in-flight streams.
type routeTable struct {
	mu        sync.RWMutex
	gen       uint64
	routes    []edgeproto.Route
	byHost    map[string]edgeproto.Route
	tcpRoutes []edgeproto.TCPRoute
	tcpByName map[string]edgeproto.TCPRoute
}

func newRouteTable() *routeTable {
	return &routeTable{
		byHost:    make(map[string]edgeproto.Route),
		tcpByName: make(map[string]edgeproto.TCPRoute),
	}
}

// Apply validates cfg atomically (leaving the previous table untouched on error),
// replaces the active routes, increments Gen, and returns the new generation.
func (t *routeTable) Apply(cfg *edgeproto.RoutesConfig) (uint64, error) {
	var raw []edgeproto.Route
	var rawTCP []edgeproto.TCPRoute
	if cfg != nil {
		raw = cfg.Routes
		rawTCP = cfg.TCPRoutes
	}

	norm := make([]edgeproto.Route, 0, len(raw))
	byHost := make(map[string]edgeproto.Route, len(raw))
	for i := range raw {
		r := raw[i]
		if err := r.NormalizeAndValidate(); err != nil {
			return 0, fmt.Errorf("route[%d]: %w", i, err)
		}
		if _, dup := byHost[r.Host]; dup {
			return 0, fmt.Errorf("%w: %s", edgeproto.ErrDuplicateHost, r.Host)
		}
		byHost[r.Host] = r
		norm = append(norm, r)
	}

	normTCP := make([]edgeproto.TCPRoute, 0, len(rawTCP))
	tcpByName := make(map[string]edgeproto.TCPRoute, len(rawTCP))
	for i := range rawTCP {
		tr := rawTCP[i]
		if err := tr.NormalizeAndValidate(); err != nil {
			return 0, fmt.Errorf("tcp_route[%d]: %w", i, err)
		}
		if _, dup := tcpByName[tr.Name]; dup {
			return 0, fmt.Errorf("%w: %s", edgeproto.ErrDuplicateTCPRoute, tr.Name)
		}
		tcpByName[tr.Name] = tr
		normTCP = append(normTCP, tr)
	}

	t.mu.Lock()
	t.gen++
	gen := t.gen
	t.routes = norm
	t.byHost = byHost
	t.tcpRoutes = normTCP
	t.tcpByName = tcpByName
	t.mu.Unlock()
	return gen, nil
}

// LoadFile parses and validates routes.yaml at path and atomically replaces the
// active route table. On any error, the existing table remains intact.
func (t *routeTable) LoadFile(path string) (uint64, error) {
	cfg, err := edgeproto.LoadRoutesFile(path)
	if err != nil {
		return 0, err
	}
	return t.Apply(cfg)
}

// Lookup returns a value copy of the Route for host and the route generation
// active at lookup time. Optional :port suffixes, uppercase letters, and trailing
// dots are normalized.
func (t *routeTable) Lookup(host string) (edgeproto.Route, uint64, bool) {
	key := normalizeHostLookup(host)
	if key == "" {
		return edgeproto.Route{}, 0, false
	}
	t.mu.RLock()
	r, ok := t.byHost[key]
	gen := t.gen
	t.mu.RUnlock()
	return r, gen, ok
}

// LookupTCP returns a value copy of the TCPRoute for name and the route
// generation active at lookup time.
func (t *routeTable) LookupTCP(name string) (edgeproto.TCPRoute, uint64, bool) {
	if name == "" {
		return edgeproto.TCPRoute{}, 0, false
	}
	t.mu.RLock()
	tr, ok := t.tcpByName[name]
	gen := t.gen
	t.mu.RUnlock()
	return tr, gen, ok
}

// SyncPayload builds a RouteSyncPayload snapshot for transmission via FrameRouteSync.
func (t *routeTable) SyncPayload(nodeID string) edgeproto.RouteSyncPayload {
	return t.SyncPayloadFiltered(nodeID, nil)
}

// SyncPayloadFiltered builds a RouteSyncPayload containing only routes whose
// host is in allowedHosts (or all routes when allowedHosts is empty).
func (t *routeTable) SyncPayloadFiltered(nodeID string, allowedHosts map[string]struct{}) edgeproto.RouteSyncPayload {
	t.mu.RLock()
	gen := t.gen
	var routesCopy []edgeproto.Route
	if len(allowedHosts) == 0 {
		routesCopy = make([]edgeproto.Route, len(t.routes))
		copy(routesCopy, t.routes)
	} else {
		routesCopy = make([]edgeproto.Route, 0, len(allowedHosts))
		for _, r := range t.routes {
			if _, ok := allowedHosts[r.Host]; ok {
				routesCopy = append(routesCopy, r)
			}
		}
	}
	var tcpRoutesCopy []edgeproto.TCPRoute
	if len(t.tcpRoutes) > 0 {
		tcpRoutesCopy = make([]edgeproto.TCPRoute, len(t.tcpRoutes))
		copy(tcpRoutesCopy, t.tcpRoutes)
	}
	t.mu.RUnlock()
	return edgeproto.RouteSyncPayload{
		NodeID:    nodeID,
		Gen:       gen,
		Routes:    routesCopy,
		TCPRoutes: tcpRoutesCopy,
	}
}

// SyncPayloadForEgress builds a RouteSyncPayload containing only routes matching
// the given egress by name, tags, and host allowlist (logical AND).
func (t *routeTable) SyncPayloadForEgress(nodeID, egressName string, egressTags, egressHosts []string) edgeproto.RouteSyncPayload {
	t.mu.RLock()
	gen := t.gen
	routesCopy := make([]edgeproto.Route, 0, len(t.routes))
	for _, r := range t.routes {
		if edgeproto.RouteMatchesEgress(r, egressName, egressTags, egressHosts) {
			routesCopy = append(routesCopy, r)
		}
	}
	var tcpRoutesCopy []edgeproto.TCPRoute
	if len(t.tcpRoutes) > 0 {
		tcpRoutesCopy = make([]edgeproto.TCPRoute, 0, len(t.tcpRoutes))
		for _, tr := range t.tcpRoutes {
			if edgeproto.TCPRouteMatchesEgress(tr, egressName, egressTags) {
				tcpRoutesCopy = append(tcpRoutesCopy, tr)
			}
		}
	}
	t.mu.RUnlock()
	return edgeproto.RouteSyncPayload{
		NodeID:    nodeID,
		Gen:       gen,
		Routes:    routesCopy,
		TCPRoutes: tcpRoutesCopy,
	}
}

// SnapshotMeta returns the current generation and total route count (HTTP + TCP).
func (t *routeTable) SnapshotMeta() (gen uint64, count int) {
	t.mu.RLock()
	gen = t.gen
	count = len(t.routes) + len(t.tcpRoutes)
	t.mu.RUnlock()
	return gen, count
}

// InheritGen ensures the route table generation is at least minGen (used across
// L3b hot handoff so ROUTE_SYNC is never rejected as stale after prior SIGHUPs).
func (t *routeTable) InheritGen(minGen uint64) {
	t.mu.Lock()
	if minGen > t.gen {
		t.gen = minGen
	}
	t.mu.Unlock()
}

func normalizeHostLookup(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if stripped, _, err := net.SplitHostPort(h); err == nil {
		h = stripped
	}
	return strings.ToLower(strings.TrimRight(h, "."))
}
