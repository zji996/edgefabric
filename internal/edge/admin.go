package edge

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// NodeStats reports per-node carrier, cache, and dedup statistics.
type NodeStats struct {
	BaseEpoch           string  `json:"base_epoch"`
	InstanceGen         uint64  `json:"instance_gen"`
	Carriers            int     `json:"carriers"`
	HealthyCarriers     int     `json:"healthy_carriers"`
	ActiveStreams       int     `json:"active_streams"`
	KnownEntries        int     `json:"known_entries"`
	KnownBytes          int64   `json:"known_bytes"`
	KnownCapacity       int64   `json:"known_capacity"`
	KnownHitRate        float64 `json:"known_hit_rate"`
	RecipeEntries       int     `json:"recipe_entries"`
	Requests            uint64  `json:"requests"`
	EDG2Requests        uint64  `json:"edg2_requests"`
	ZstdRequests        uint64  `json:"zstd_requests"`
	PassthroughRequests uint64  `json:"passthrough_requests"`
	UpgradeRequests     uint64  `json:"upgrade_requests"`
	FallbackRequests    uint64  `json:"fallback_requests"`
	TCPConnections      uint64  `json:"tcp_connections"`
	OrigBytes           uint64  `json:"orig_bytes"`
	WireBytes           uint64  `json:"wire_bytes"`
	DedupRatio          float64 `json:"dedup_ratio"`
	EDG2Missing                 uint64            `json:"edg2_missing"`
	EDG2Resets                  uint64            `json:"edg2_resets"`
	EDG2Errors                  uint64            `json:"edg2_errors"`
	EDG2StreamRequests          uint64            `json:"edg2_stream_requests"`
	EDG2StreamSegments          uint64            `json:"edg2_stream_segments"`
	EDG2StreamSegmentRetries    uint64            `json:"edg2_stream_segment_retries"`
	PlainBypassRequestsByReason map[string]uint64 `json:"plain_bypass_requests_by_reason"`
	PlainBypassBytesByReason    map[string]uint64 `json:"plain_bypass_bytes_by_reason"`
	ZstdBypassRequestsByReason  map[string]uint64 `json:"zstd_bypass_requests_by_reason"`
	ZstdBypassBytesByReason     map[string]uint64 `json:"zstd_bypass_bytes_by_reason"`
	Rejected400CorruptEncoding  uint64            `json:"rejected_400_corrupt_encoding"`
	Rejected413Requests         uint64            `json:"rejected_413_requests"`
	Rejected413Bytes            uint64            `json:"rejected_413_bytes"`
	Rejected503Busy             uint64            `json:"rejected_503_busy"`
	Rejected503ByReason         map[string]uint64 `json:"rejected_503_by_reason"`
}

// ShadowStats reports Shadow UDS receiver metrics (§6.1).
type ShadowStats struct {
	Sent        uint64 `json:"shadow_sent"`
	Dropped     uint64 `json:"shadow_dropped"`
	Errors      uint64 `json:"shadow_errors"`
	QueuedBytes int64  `json:"shadow_queued_bytes"`
}

// StatsSnapshot is returned by Engine.Stats() and GET /stats on admin.sock.
type StatsSnapshot struct {
	Draining              bool                 `json:"draining"`
	StrictDedup           bool                 `json:"strict_dedup"`
	TotalPlainBypassBytes uint64               `json:"total_plain_bypass_bytes"`
	UplinkAsymmetryRatio  float64              `json:"uplink_asymmetry_ratio"`
	Routes                int                  `json:"routes"`
	TCPRoutes             int                  `json:"tcp_routes"`
	InflightUsed          int64                `json:"inflight_used"`
	InflightLimit         int64                `json:"inflight_limit"`
	Shadow                ShadowStats          `json:"shadow"`
	ReclaimedNodes        uint64               `json:"reclaimed_nodes,omitempty"`
	Dial                  *DialStats           `json:"dial,omitempty"`
	Nodes                 map[string]NodeStats `json:"nodes"`
}

// Stats returns a point-in-time snapshot of engine metrics across all nodes.
func (e *Engine) Stats() StatsSnapshot {
	e.nodesMu.RLock()
	nodes := make(map[string]*NodeEncoderState, len(e.nodes))
	for k, v := range e.nodes {
		nodes[k] = v
	}
	e.nodesMu.RUnlock()

	nodeStats := make(map[string]NodeStats, len(nodes))
	var totalPlainBypassBytes uint64
	var totalOrigBytes uint64
	var totalWireBytes uint64
	for id, ns := range nodes {
		carriers := e.pool.List(id)
		healthy := 0
		activeStreams := 0
		for _, c := range carriers {
			if c.IsHealthy() {
				healthy++
			}
			activeStreams += c.ActiveStreams()
		}

		ns.mu.RLock()
		baseEpoch := ns.baseEpoch
		instanceGen := ns.instanceGen
		enc := ns.GetEncoder()
		ns.mu.RUnlock()

		var knownEntries, recipeEntries int
		var knownBytes, knownCap int64
		var hitRate float64
		if enc != nil {
			if enc.Known != nil {
				ks := enc.Known.Metrics()
				knownEntries = ks.Entries
				knownBytes = ks.UsedBytes
				knownCap = ks.Capacity
				hitRate = ks.HitRate()
			}
			if enc.Recipes != nil {
				recipeEntries = enc.Recipes.Metrics().Entries
			}
		}

		orig := ns.origBytes.Load()
		wire := ns.wireBytes.Load()
		var ratio float64
		if wire > 0 {
			ratio = float64(orig) / float64(wire)
		}
		totalOrigBytes += orig
		totalWireBytes += wire

		plainReqByReason := make(map[string]uint64, numPlainBypassReasons)
		plainBytesByReason := make(map[string]uint64, numPlainBypassReasons)
		for i := plainBypassReason(0); i < numPlainBypassReasons; i++ {
			name := plainBypassReasonNames[i]
			plainReqByReason[name] = ns.plainBypassRequests[i].Load()
			b := ns.plainBypassBytes[i].Load()
			plainBytesByReason[name] = b
			totalPlainBypassBytes += b
		}
		zstdReqByReason := make(map[string]uint64, numZstdBypassReasons)
		zstdBytesByReason := make(map[string]uint64, numZstdBypassReasons)
		for i := zstdBypassReason(0); i < numZstdBypassReasons; i++ {
			name := zstdBypassReasonNames[i]
			zstdReqByReason[name] = ns.zstdBypassRequests[i].Load()
			zstdBytesByReason[name] = ns.zstdBypassBytes[i].Load()
		}
		reject503ByReason := make(map[string]uint64, numReject503Reasons)
		for i := reject503Reason(0); i < numReject503Reasons; i++ {
			reject503ByReason[reject503ReasonNames[i]] = ns.rejected503ByReason[i].Load()
		}

		nodeStats[id] = NodeStats{
			BaseEpoch:                   baseEpoch,
			InstanceGen:                 instanceGen,
			Carriers:                    len(carriers),
			HealthyCarriers:             healthy,
			ActiveStreams:               activeStreams,
			KnownEntries:                knownEntries,
			KnownBytes:                  knownBytes,
			KnownCapacity:               knownCap,
			KnownHitRate:                hitRate,
			RecipeEntries:               recipeEntries,
			Requests:                    ns.requests.Load(),
			EDG2Requests:                ns.edg2Requests.Load(),
			ZstdRequests:                ns.zstdRequests.Load(),
			PassthroughRequests:         ns.passthroughRequests.Load(),
			UpgradeRequests:             ns.upgradeRequests.Load(),
			FallbackRequests:            ns.fallbackRequests.Load(),
			TCPConnections:              ns.tcpConnections.Load(),
			OrigBytes:                   orig,
			WireBytes:                   wire,
			DedupRatio:                  ratio,
			EDG2Missing:                 ns.edg2MissingCount.Load(),
			EDG2Resets:                  ns.edg2ResetCount.Load(),
			EDG2Errors:                  ns.edg2Errors.Load(),
			EDG2StreamRequests:          ns.edg2StreamRequests.Load(),
			EDG2StreamSegments:          ns.edg2StreamSegments.Load(),
			EDG2StreamSegmentRetries:    ns.edg2StreamSegmentRetries.Load(),
			PlainBypassRequestsByReason: plainReqByReason,
			PlainBypassBytesByReason:    plainBytesByReason,
			ZstdBypassRequestsByReason:  zstdReqByReason,
			ZstdBypassBytesByReason:     zstdBytesByReason,
			Rejected400CorruptEncoding:  ns.rejected400CorruptEncoding.Load(),
			Rejected413Requests:         ns.rejected413Requests.Load(),
			Rejected413Bytes:            ns.rejected413Bytes.Load(),
			Rejected503Busy:             ns.rejected503Busy.Load(),
			Rejected503ByReason:         reject503ByReason,
		}
	}

	var uplinkAsymmetry float64
	if denom := totalWireBytes + totalPlainBypassBytes; denom > 0 {
		uplinkAsymmetry = float64(totalOrigBytes+totalPlainBypassBytes) / float64(denom)
	}

	var dialStats *DialStats
	if e.dialEnabled() {
		s := e.dialGuard.stats(time.Now())
		dialStats = &s
	}

	return StatsSnapshot{
		Draining:              e.draining.Load(),
		StrictDedup:           e.cfg.StrictDedup,
		TotalPlainBypassBytes: totalPlainBypassBytes,
		UplinkAsymmetryRatio:  uplinkAsymmetry,
		Routes:                len(e.registry.Snapshot()),
		TCPRoutes:             len(e.registry.TCPSnapshot()),
		InflightUsed:          e.budget.Used(),
		InflightLimit:         e.budget.Limit(),
		Shadow: ShadowStats{
			Sent:        e.shadowSent.Load(),
			Dropped:     e.shadowDropped.Load(),
			Errors:      e.shadowErrors.Load(),
			QueuedBytes: e.shadowUsed.Load(),
		},
		ReclaimedNodes: e.reclaimedNodes.Load(),
		Dial:           dialStats,
		Nodes:          nodeStats,
	}
}

func (e *Engine) newAdminServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", e.handleAdminHealthz)
	mux.HandleFunc("GET /readyz", e.handleReadyz)
	mux.HandleFunc("GET /stats", e.handleAdminStats)
	mux.HandleFunc("POST /upgrade", e.handleAdminUpgrade)
	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
}

// IsReady evaluates business readiness for external DNS/LB health checks.
//   - If the engine is draining or closed, returns (false, "draining", 0).
//   - If host is non-empty, checks RouteRegistry.Lookup(host) and verifies that
//     the bound node has at least one healthy non-draining Carrier.
//   - If host is empty, checks that at least one route is synced and at least
//     one healthy non-draining Carrier exists globally.
func (e *Engine) IsReady(host string) (ready bool, reason string, healthyCarriers int) {
	if e.draining.Load() || e.closed.Load() {
		return false, "draining", 0
	}
	host = strings.TrimSpace(host)
	if host != "" {
		binding, ok := e.registry.Lookup(host)
		if !ok {
			return false, "route_not_found", 0
		}
		healthy := e.pool.HealthyCount(binding.NodeID)
		if healthy <= 0 {
			return false, "no_healthy_carrier", 0
		}
		return true, "", healthy
	}
	if len(e.registry.Snapshot()) == 0 && len(e.registry.TCPSnapshot()) == 0 {
		return false, "no_routes", 0
	}
	healthy := e.pool.TotalHealthyCount()
	if healthy <= 0 {
		return false, "no_healthy_carrier", 0
	}
	return true, "", healthy
}

// IsTCPReady evaluates readiness for a named static L4 TCP route.
//   - If the engine is draining or closed, returns (false, "draining", 0).
//   - If name is non-empty, checks RouteRegistry.LookupTCP(name) and verifies that
//     the bound node has at least one healthy non-draining Carrier.
//   - If name is empty, delegates to IsReady("").
func (e *Engine) IsTCPReady(name string) (ready bool, reason string, healthyCarriers int) {
	if e.draining.Load() || e.closed.Load() {
		return false, "draining", 0
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return e.IsReady("")
	}
	binding, ok := e.registry.LookupTCP(name)
	if !ok {
		return false, "route_not_found", 0
	}
	healthy := e.pool.HealthyCount(binding.NodeID)
	if healthy <= 0 {
		return false, "no_healthy_carrier", 0
	}
	return true, "", healthy
}

type readyzResponse struct {
	Ready           bool   `json:"ready"`
	Reason          string `json:"reason,omitempty"`
	HealthyCarriers int    `json:"healthy_carriers"`
	Host            string `json:"host,omitempty"`
	TCP             string `json:"tcp,omitempty"`
}

func (e *Engine) handleReadyz(w http.ResponseWriter, r *http.Request) {
	tcpName := strings.TrimSpace(r.URL.Query().Get("tcp"))
	host := strings.TrimSpace(r.URL.Query().Get("host"))

	var (
		ready   bool
		reason  string
		healthy int
	)
	if tcpName != "" {
		ready, reason, healthy = e.IsTCPReady(tcpName)
	} else {
		ready, reason, healthy = e.IsReady(host)
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if !ready {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(readyzResponse{
			Ready:           false,
			Reason:          reason,
			HealthyCarriers: 0,
			Host:            host,
			TCP:             tcpName,
		})
		return
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(readyzResponse{
		Ready:           true,
		HealthyCarriers: healthy,
		Host:            host,
		TCP:             tcpName,
	})
}

func (e *Engine) handleAdminHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if e.closed.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "closed"})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":   "ok",
		"draining": e.draining.Load(),
	})
}

func (e *Engine) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(e.Stats())
}

func (e *Engine) handleAdminUpgrade(w http.ResponseWriter, r *http.Request) {
	pid, err := e.TriggerUpgrade(r.Context())
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"pid": pid})
}
