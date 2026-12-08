package edge

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/pkg/webpstage"
)

const (
	hotStateMagic     = "EFHS" // EdgeFabric Hot State
	hotStateVersion   = byte(2)
	hotStateChunkSize = 64 << 10 // 64 KiB streaming chunk; avoids whole-blob buffering
)

var (
	// ErrCorruptHotState indicates a malformed or checksum-failed L3a hot state stream.
	ErrCorruptHotState = errors.New("edge: corrupt hot state")
	hotStateCRC32C     = crc32.MakeTable(crc32.Castagnoli)
)

// NodeEncoderState isolates all per-node encoding indexes, WebP transcode stage,
// epoch tracking, and metrics so distinct LAN nodes never interfere (§5.3).
type NodeEncoderState struct {
	NodeID string

	mu             sync.RWMutex
	baseEpoch      string
	instanceGen    uint64
	indexBytes     int64
	recipeBytes    int64
	routeGen       uint64
	hasRouteGen    bool
	disconnectedAt time.Time

	encoder atomic.Pointer[edg2.EncoderState]
	WebP    *webpstage.Stage

	// Per-node request and dedup counters.
	requests            atomic.Uint64
	edg2Requests        atomic.Uint64
	zstdRequests        atomic.Uint64
	passthroughRequests atomic.Uint64
	upgradeRequests     atomic.Uint64
	fallbackRequests    atomic.Uint64
	tcpConnections      atomic.Uint64
	origBytes           atomic.Uint64
	wireBytes           atomic.Uint64
	edg2MissingCount    atomic.Uint64
	edg2ResetCount      atomic.Uint64
	edg2Errors          atomic.Uint64

	// Streaming EDG2 and guardrail ledger counters (lock-free atomics).
	edg2StreamRequests         atomic.Uint64
	edg2StreamSegments         atomic.Uint64
	edg2StreamSegmentRetries   atomic.Uint64
	plainBypassRequests        [numPlainBypassReasons]atomic.Uint64
	plainBypassBytes           [numPlainBypassReasons]atomic.Uint64
	zstdBypassRequests         [numZstdBypassReasons]atomic.Uint64
	zstdBypassBytes            [numZstdBypassReasons]atomic.Uint64
	rejected400CorruptEncoding atomic.Uint64
	rejected413Requests        atomic.Uint64
	rejected413Bytes           atomic.Uint64
	rejected503Busy            atomic.Uint64
	rejected503ByReason        [numReject503Reasons]atomic.Uint64
}

func (n *NodeEncoderState) recordPlainBypass(reason plainBypassReason, nbytes uint64) {
	if n == nil || reason < 0 || reason >= numPlainBypassReasons {
		return
	}
	if nbytes > 0 {
		n.plainBypassRequests[reason].Add(1)
		n.plainBypassBytes[reason].Add(nbytes)
	}
}

func (n *NodeEncoderState) recordZstdBypass(reason zstdBypassReason, nbytes uint64) {
	if n == nil || reason < 0 || reason >= numZstdBypassReasons {
		return
	}
	n.zstdBypassRequests[reason].Add(1)
	if nbytes > 0 {
		n.zstdBypassBytes[reason].Add(nbytes)
	}
}

func (n *NodeEncoderState) recordReject400CorruptEncoding() {
	if n == nil {
		return
	}
	n.rejected400CorruptEncoding.Add(1)
}

func (n *NodeEncoderState) recordReject413(nbytes uint64) {
	if n == nil {
		return
	}
	n.rejected413Requests.Add(1)
	if nbytes > 0 {
		n.rejected413Bytes.Add(nbytes)
	}
}

func (n *NodeEncoderState) recordReject503(reason reject503Reason) {
	if n == nil || reason < 0 || reason >= numReject503Reasons {
		return
	}
	if reason == reject503Busy {
		n.rejected503Busy.Add(1)
	}
	n.rejected503ByReason[reason].Add(1)
}

// BaseEpoch returns the node's current base_epoch.
func (n *NodeEncoderState) BaseEpoch() string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.baseEpoch
}

// InstanceGen returns the node's current instance_gen.
func (n *NodeEncoderState) InstanceGen() uint64 {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.instanceGen
}

// IndexBytes returns the node's aligned encoder index byte budget.
func (n *NodeEncoderState) IndexBytes() int64 {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.indexBytes
}

// GetEncoder returns the node's current EDG2 encoder state concurrency-safely.
func (n *NodeEncoderState) GetEncoder() *edg2.EncoderState {
	if n == nil {
		return nil
	}
	return n.encoder.Load()
}

// SetEncoder atomically replaces the node's EDG2 encoder state.
func (n *NodeEncoderState) SetEncoder(enc *edg2.EncoderState) {
	if n == nil {
		return
	}
	n.encoder.Store(enc)
}

// ResetEncoder clears Known and Recipes and records the new epoch/gen.
func (n *NodeEncoderState) ResetEncoder(baseEpoch string, instanceGen uint64) {
	n.mu.Lock()
	if enc := n.encoder.Load(); enc != nil {
		enc.Reset()
	}
	if baseEpoch != "" {
		n.baseEpoch = baseEpoch
	}
	if instanceGen > 0 {
		n.instanceGen = instanceGen
	}
	n.mu.Unlock()
	n.edg2ResetCount.Add(1)
}

func (n *NodeEncoderState) acceptRouteGen(gen uint64) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.hasRouteGen && gen < n.routeGen {
		return false
	}
	n.routeGen = gen
	n.hasRouteGen = true
	return true
}

func (n *NodeEncoderState) resetRouteGen() {
	n.mu.Lock()
	n.routeGen = 0
	n.hasRouteGen = false
	n.mu.Unlock()
}

// DisconnectedAt returns the timestamp when all Carriers for this node became
// disconnected, or the zero time if the node is currently active.
func (n *NodeEncoderState) DisconnectedAt() time.Time {
	if n == nil {
		return time.Time{}
	}
	n.mu.RLock()
	t := n.disconnectedAt
	n.mu.RUnlock()
	return t
}

func (n *NodeEncoderState) clearDisconnected() {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.disconnectedAt = time.Time{}
	n.mu.Unlock()
}

func (n *NodeEncoderState) close() {
	if n == nil {
		return
	}
	if n.WebP != nil {
		n.WebP.Close()
	}
	n.SetEncoder(nil)
}

func (e *Engine) newWebPStage() (*webpstage.Stage, error) {
	if e.cfg.WebPConfig.Mode == "" || e.cfg.WebPConfig.Mode == webpstage.ModeOff {
		return nil, nil
	}
	return webpstage.New(e.cfg.WebPConfig)
}

// getOrCreateNode returns the isolated NodeEncoderState for nodeID, aligning
// indexBytes <= 0.90 * remoteCacheBytes and enforcing the base_epoch / instance_gen
// reset rules (§5.3, §5.4).
func (e *Engine) getOrCreateNode(nodeID, baseEpoch string, instanceGen uint64, remoteCacheBytes, remoteRecipeBytes int64) (*NodeEncoderState, int64, error) {
	alignedIndex := edg2.AlignIndexBytes(e.cfg.IndexBytes, remoteCacheBytes)
	alignedRecipe := e.cfg.RecipeBytes
	if remoteRecipeBytes > 0 && alignedRecipe > remoteRecipeBytes {
		alignedRecipe = remoteRecipeBytes
	}
	if alignedRecipe <= 0 {
		alignedRecipe = edg2.DefaultRecipeBytes
	}

	e.nodesMu.Lock()
	ns, exists := e.nodes[nodeID]
	if !exists {
		stage, err := e.newWebPStage()
		if err != nil {
			e.nodesMu.Unlock()
			return nil, 0, err
		}
		ns = &NodeEncoderState{
			NodeID:      nodeID,
			baseEpoch:   baseEpoch,
			instanceGen: instanceGen,
			indexBytes:  alignedIndex,
			recipeBytes: alignedRecipe,
			WebP:        stage,
		}
		ns.SetEncoder(edg2.NewEncoderState(alignedIndex, alignedRecipe))
		e.nodes[nodeID] = ns
		e.nodesMu.Unlock()
		return ns, alignedIndex, nil
	}
	// Clear disconnectedAt under nodesMu -> ns.mu before releasing nodesMu so a
	// concurrent reapIdleNodes sweep cannot evict ns while this Carrier is
	// attaching to it.
	ns.clearDisconnected()
	e.nodesMu.Unlock()

	ns.mu.Lock()
	resetRouteGen := false

	switch {
	case ns.baseEpoch != "" && baseEpoch != "" && ns.baseEpoch != baseEpoch:
		// Cold restart on LAN node: reset Known, Recipes, and routeGen scope.
		ns.baseEpoch = baseEpoch
		ns.instanceGen = instanceGen
		if alignedIndex != ns.indexBytes || alignedRecipe != ns.recipeBytes {
			ns.indexBytes = alignedIndex
			ns.recipeBytes = alignedRecipe
			ns.SetEncoder(edg2.NewEncoderState(alignedIndex, alignedRecipe))
		} else if enc := ns.GetEncoder(); enc != nil {
			enc.Reset()
		}
		ns.edg2ResetCount.Add(1)
		resetRouteGen = true
	case ns.baseEpoch == "" && baseEpoch != "":
		ns.baseEpoch = baseEpoch
		if instanceGen > ns.instanceGen {
			ns.instanceGen = instanceGen
			resetRouteGen = true
		}
	default:
		// Same BaseEpoch (e.g. L3b UDS hot handoff): NEVER reset Known or Recipes,
		// but bind routeGen monotonicity strictly to (baseEpoch, instanceGen).
		if instanceGen > ns.instanceGen {
			ns.instanceGen = instanceGen
			resetRouteGen = true
		}
	}
	idxBytes := ns.indexBytes
	ns.mu.Unlock()

	if resetRouteGen {
		e.routeSyncMu.Lock()
		e.routeGens[nodeID] = 0
		ns.resetRouteGen()
		e.routeSyncMu.Unlock()
	}

	return ns, idxBytes, nil
}

// GetNodeState returns the NodeEncoderState for nodeID if it exists.
func (e *Engine) GetNodeState(nodeID string) (*NodeEncoderState, bool) {
	e.nodesMu.RLock()
	ns, ok := e.nodes[nodeID]
	e.nodesMu.RUnlock()
	return ns, ok
}

func (e *Engine) hasNodes() bool {
	e.nodesMu.RLock()
	n := len(e.nodes)
	e.nodesMu.RUnlock()
	return n > 0
}

// markNodeDisconnectedIfIdle records the disconnect timestamp on nodeID's state
// if and only if no Carriers remain in the pool for nodeID. Checking the pool
// under ns.mu serializes against concurrent Carrier attach/clearDisconnected.
func (e *Engine) markNodeDisconnectedIfIdle(nodeID string, now time.Time) {
	e.nodesMu.RLock()
	ns, ok := e.nodes[nodeID]
	e.nodesMu.RUnlock()
	if !ok {
		return
	}
	ns.mu.Lock()
	if len(e.pool.List(nodeID)) == 0 && ns.disconnectedAt.IsZero() {
		ns.disconnectedAt = now
	}
	ns.mu.Unlock()
}

// reapIdleNodes lazily reclaims NodeEncoderState entries whose Carriers have
// all been disconnected for at least NodeIdleTTL. It returns the number of
// reclaimed nodes.
func (e *Engine) reapIdleNodes(now time.Time) int {
	ttl := e.cfg.NodeIdleTTL
	if ttl <= 0 {
		return 0
	}

	type reapedEntry struct {
		id      string
		ns      *NodeEncoderState
		idleFor time.Duration
	}
	var reaped []reapedEntry

	// Lock order: nodesMu -> ns.mu -> pool.mu (never acquire routeSyncMu or
	// proactiveDrainMu while holding nodesMu).
	e.nodesMu.Lock()
	for id, ns := range e.nodes {
		ns.mu.RLock()
		disconnAt := ns.disconnectedAt
		idle := !disconnAt.IsZero() && now.Sub(disconnAt) >= ttl && len(e.pool.List(id)) == 0
		ns.mu.RUnlock()
		if !idle {
			continue
		}
		delete(e.nodes, id)
		reaped = append(reaped, reapedEntry{
			id:      id,
			ns:      ns,
			idleFor: now.Sub(disconnAt),
		})
	}
	e.nodesMu.Unlock()

	if len(reaped) == 0 {
		return 0
	}

	for _, entry := range reaped {
		removedRoutes := 0
		e.routeSyncMu.Lock()
		// Re-verify under routeSyncMu that the node did not reconnect right
		// after deletion before pruning its route generation and routes.
		if _, exists := e.GetNodeState(entry.id); !exists && len(e.pool.List(entry.id)) == 0 {
			delete(e.routeGens, entry.id)
			removedRoutes = e.registry.RemoveNode(entry.id)
		}
		e.routeSyncMu.Unlock()

		if _, exists := e.GetNodeState(entry.id); !exists {
			e.proactiveDrainMu.Lock()
			delete(e.proactiveDrainAt, entry.id)
			e.proactiveDrainMu.Unlock()
		}

		// Close WebP workers and release encoder references outside all locks.
		entry.ns.close()

		e.cfg.Logger.Info("edge: reclaimed idle node state",
			"node_id", entry.id,
			"idle_for", entry.idleFor.Round(time.Millisecond),
			"removed_routes", removedRoutes,
		)
	}

	e.reclaimedNodes.Add(uint64(len(reaped)))
	return len(reaped)
}

func (e *Engine) runIdleReaper(ctx context.Context) {
	defer e.bgWG.Done()
	ticker := time.NewTicker(e.cfg.NodeIdleCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			e.reapIdleNodes(now)
		}
	}
}

// ExportHotState streams all per-node encoder states (BaseEpoch, InstanceGen,
// EncoderState index snapshots, and WebP stage snapshots) plus the full
// RouteRegistry snapshot into a compact CRC32C-protected binary stream suitable
// for L3a SIGUSR2 anonymous os.Pipe() handoff without buffering 128 MiB blobs.
func (e *Engine) ExportHotState(w io.Writer) error {
	e.nodesMu.RLock()
	nodeIDs := make([]string, 0, len(e.nodes))
	snapshot := make(map[string]*NodeEncoderState, len(e.nodes))
	for id, ns := range e.nodes {
		nodeIDs = append(nodeIDs, id)
		snapshot[id] = ns
	}
	e.nodesMu.RUnlock()
	sort.Strings(nodeIDs)

	routesSnap := e.registry.ExportSnapshot()

	bw := bufio.NewWriterSize(w, 256<<10)
	crc := crc32.New(hotStateCRC32C)
	mw := io.MultiWriter(bw, crc)

	var hdr [9]byte
	copy(hdr[0:4], hotStateMagic)
	hdr[4] = hotStateVersion
	binary.BigEndian.PutUint32(hdr[5:9], uint32(len(nodeIDs)))
	if _, err := mw.Write(hdr[:]); err != nil {
		return err
	}

	var flagBuf [1]byte
	for _, id := range nodeIDs {
		ns := snapshot[id]
		ns.mu.RLock()
		baseEpoch := ns.baseEpoch
		instanceGen := ns.instanceGen
		indexBytes := ns.indexBytes
		recipeBytes := ns.recipeBytes
		routeGen := ns.routeGen
		hasRouteGen := ns.hasRouteGen
		enc := ns.GetEncoder()
		webp := ns.WebP
		ns.mu.RUnlock()

		if err := writeStringU16(mw, id); err != nil {
			return err
		}
		if err := writeStringU16(mw, baseEpoch); err != nil {
			return err
		}

		var meta [33]byte
		binary.BigEndian.PutUint64(meta[0:8], instanceGen)
		binary.BigEndian.PutUint64(meta[8:16], uint64(indexBytes))
		binary.BigEndian.PutUint64(meta[16:24], uint64(recipeBytes))
		binary.BigEndian.PutUint64(meta[24:32], routeGen)
		if hasRouteGen {
			meta[32] = 1
		}
		if _, err := mw.Write(meta[:]); err != nil {
			return err
		}

		if enc != nil {
			flagBuf[0] = 1
			if _, err := mw.Write(flagBuf[:]); err != nil {
				return err
			}
			cw := newChunkedWriter(mw, hotStateChunkSize)
			if err := enc.ExportIndexSnapshot(cw); err != nil {
				return fmt.Errorf("edge: export encoder snapshot for %q: %w", id, err)
			}
			if err := cw.Close(); err != nil {
				return err
			}
		} else {
			flagBuf[0] = 0
			if _, err := mw.Write(flagBuf[:]); err != nil {
				return err
			}
		}

		if webp != nil {
			flagBuf[0] = 1
			if _, err := mw.Write(flagBuf[:]); err != nil {
				return err
			}
			cw := newChunkedWriter(mw, hotStateChunkSize)
			if err := webp.ExportSnapshot(cw); err != nil {
				return fmt.Errorf("edge: export webp snapshot for %q: %w", id, err)
			}
			if err := cw.Close(); err != nil {
				return err
			}
		} else {
			flagBuf[0] = 0
			if _, err := mw.Write(flagBuf[:]); err != nil {
				return err
			}
		}
	}

	// Append RouteRegistry snapshot so the L3a child has complete routing tables
	// before accepting any Front traffic.
	var routeCountBuf [4]byte
	binary.BigEndian.PutUint32(routeCountBuf[:], uint32(len(routesSnap)))
	if _, err := mw.Write(routeCountBuf[:]); err != nil {
		return err
	}
	for _, rs := range routesSnap {
		raw, err := json.Marshal(rs)
		if err != nil {
			return fmt.Errorf("edge: marshal route snapshot for %q: %w", rs.NodeID, err)
		}
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw)))
		if _, err := mw.Write(lenBuf[:]); err != nil {
			return err
		}
		if len(raw) > 0 {
			if _, err := mw.Write(raw); err != nil {
				return err
			}
		}
	}

	var trailer [4]byte
	binary.BigEndian.PutUint32(trailer[:], crc.Sum32())
	if _, err := bw.Write(trailer[:]); err != nil {
		return err
	}
	return bw.Flush()
}

// ImportHotState restores per-node encoder states, WebP format-pinning caches,
// and RouteRegistry bindings from a stream produced by ExportHotState. On any
// format or checksum error, existing state is left untouched and an error
// wrapping ErrCorruptHotState is returned.
func (e *Engine) ImportHotState(r io.Reader) error {
	br := bufio.NewReaderSize(r, 256<<10)
	crc := crc32.New(hotStateCRC32C)
	tr := io.TeeReader(br, crc)

	var hdr [9]byte
	if _, err := io.ReadFull(tr, hdr[:]); err != nil {
		return fmt.Errorf("%w: read header: %v", ErrCorruptHotState, err)
	}
	if string(hdr[0:4]) != hotStateMagic {
		return fmt.Errorf("%w: bad magic %q", ErrCorruptHotState, string(hdr[0:4]))
	}
	if hdr[4] != hotStateVersion {
		return fmt.Errorf("%w: unsupported version %d", ErrCorruptHotState, hdr[4])
	}
	nodeCount := binary.BigEndian.Uint32(hdr[5:9])
	if nodeCount > 10000 {
		return fmt.Errorf("%w: excessive node count %d", ErrCorruptHotState, nodeCount)
	}

	imported := make(map[string]*NodeEncoderState, nodeCount)
	importNow := time.Now()
	cleanupImported := func() {
		for _, ns := range imported {
			ns.close()
		}
	}

	var flagBuf [1]byte
	for i := uint32(0); i < nodeCount; i++ {
		nodeID, err := readStringU16(tr)
		if err != nil {
			cleanupImported()
			return fmt.Errorf("%w: read node_id: %v", ErrCorruptHotState, err)
		}
		baseEpoch, err := readStringU16(tr)
		if err != nil {
			cleanupImported()
			return fmt.Errorf("%w: read base_epoch: %v", ErrCorruptHotState, err)
		}

		var meta [33]byte
		if _, err := io.ReadFull(tr, meta[:]); err != nil {
			cleanupImported()
			return fmt.Errorf("%w: read node meta: %v", ErrCorruptHotState, err)
		}
		instanceGen := binary.BigEndian.Uint64(meta[0:8])
		indexBytes := int64(binary.BigEndian.Uint64(meta[8:16]))
		recipeBytes := int64(binary.BigEndian.Uint64(meta[16:24]))
		routeGen := binary.BigEndian.Uint64(meta[24:32])
		hasRouteGen := meta[32] != 0

		if indexBytes <= 0 {
			indexBytes = e.cfg.IndexBytes
		}
		if recipeBytes <= 0 {
			recipeBytes = e.cfg.RecipeBytes
		}

		enc := edg2.NewEncoderState(indexBytes, recipeBytes)
		if _, err := io.ReadFull(tr, flagBuf[:]); err != nil {
			cleanupImported()
			return fmt.Errorf("%w: read encoder presence flag: %v", ErrCorruptHotState, err)
		}
		if flagBuf[0] == 1 {
			cr := newChunkedReader(tr)
			if err := enc.ImportIndexSnapshot(cr); err != nil {
				cleanupImported()
				return fmt.Errorf("%w: import encoder snapshot for %q: %v", ErrCorruptHotState, nodeID, err)
			}
			if _, err := io.Copy(io.Discard, cr); err != nil {
				cleanupImported()
				return fmt.Errorf("%w: drain encoder stream: %v", ErrCorruptHotState, err)
			}
		} else if flagBuf[0] != 0 {
			cleanupImported()
			return fmt.Errorf("%w: invalid encoder presence flag %d", ErrCorruptHotState, flagBuf[0])
		}

		var stage *webpstage.Stage
		if _, err := io.ReadFull(tr, flagBuf[:]); err != nil {
			cleanupImported()
			return fmt.Errorf("%w: read webp presence flag: %v", ErrCorruptHotState, err)
		}
		if flagBuf[0] == 1 {
			cr := newChunkedReader(tr)
			stage, err = e.newWebPStage()
			if err != nil {
				cleanupImported()
				return fmt.Errorf("edge: init webp stage for %q: %w", nodeID, err)
			}
			if stage != nil {
				if err := stage.ImportSnapshot(cr); err != nil {
					stage.Close()
					cleanupImported()
					return fmt.Errorf("%w: import webp snapshot for %q: %v", ErrCorruptHotState, nodeID, err)
				}
			}
			if _, err := io.Copy(io.Discard, cr); err != nil {
				if stage != nil {
					stage.Close()
				}
				cleanupImported()
				return fmt.Errorf("%w: drain webp stream: %v", ErrCorruptHotState, err)
			}
		} else if flagBuf[0] == 0 {
			stage, err = e.newWebPStage()
			if err != nil {
				cleanupImported()
				return fmt.Errorf("edge: init webp stage for %q: %w", nodeID, err)
			}
		} else {
			cleanupImported()
			return fmt.Errorf("%w: invalid webp presence flag %d", ErrCorruptHotState, flagBuf[0])
		}

		var disconnAt time.Time
		if len(e.pool.List(nodeID)) == 0 {
			disconnAt = importNow
		}
		ns := &NodeEncoderState{
			NodeID:         nodeID,
			baseEpoch:      baseEpoch,
			instanceGen:    instanceGen,
			indexBytes:     indexBytes,
			recipeBytes:    recipeBytes,
			routeGen:       routeGen,
			hasRouteGen:    hasRouteGen,
			disconnectedAt: disconnAt,
			WebP:           stage,
		}
		ns.SetEncoder(enc)
		imported[nodeID] = ns
	}

	var routeCountBuf [4]byte
	if _, err := io.ReadFull(tr, routeCountBuf[:]); err != nil {
		cleanupImported()
		return fmt.Errorf("%w: read route count: %v", ErrCorruptHotState, err)
	}
	routeCount := binary.BigEndian.Uint32(routeCountBuf[:])
	if routeCount > 10000 {
		cleanupImported()
		return fmt.Errorf("%w: excessive route node count %d", ErrCorruptHotState, routeCount)
	}
	importedRoutes := make([]edgeproto.RouteSyncPayload, 0, routeCount)
	for i := uint32(0); i < routeCount; i++ {
		var lenBuf [4]byte
		if _, err := io.ReadFull(tr, lenBuf[:]); err != nil {
			cleanupImported()
			return fmt.Errorf("%w: read route entry length: %v", ErrCorruptHotState, err)
		}
		n := binary.BigEndian.Uint32(lenBuf[:])
		if n > 16<<20 {
			cleanupImported()
			return fmt.Errorf("%w: route entry too large (%d)", ErrCorruptHotState, n)
		}
		raw := make([]byte, n)
		if _, err := io.ReadFull(tr, raw); err != nil {
			cleanupImported()
			return fmt.Errorf("%w: read route entry payload: %v", ErrCorruptHotState, err)
		}
		var rs edgeproto.RouteSyncPayload
		if err := json.Unmarshal(raw, &rs); err != nil {
			cleanupImported()
			return fmt.Errorf("%w: decode route snapshot: %v", ErrCorruptHotState, err)
		}
		importedRoutes = append(importedRoutes, rs)
	}

	var trailer [4]byte
	if _, err := io.ReadFull(br, trailer[:]); err != nil {
		cleanupImported()
		return fmt.Errorf("%w: read checksum: %v", ErrCorruptHotState, err)
	}
	wantCRC := binary.BigEndian.Uint32(trailer[:])
	if gotCRC := crc.Sum32(); gotCRC != wantCRC {
		cleanupImported()
		return fmt.Errorf("%w: checksum mismatch (got %#08x, want %#08x)", ErrCorruptHotState, gotCRC, wantCRC)
	}

	if err := e.registry.RestoreSnapshot(importedRoutes); err != nil {
		cleanupImported()
		return fmt.Errorf("%w: restore route registry: %v", ErrCorruptHotState, err)
	}

	e.routeSyncMu.Lock()
	newRouteGens := make(map[string]uint64, len(importedRoutes))
	for id, ns := range imported {
		if ns.hasRouteGen {
			newRouteGens[id] = ns.routeGen
		}
	}
	for _, rs := range importedRoutes {
		if rs.Gen > newRouteGens[rs.NodeID] {
			newRouteGens[rs.NodeID] = rs.Gen
		}
	}
	e.routeGens = newRouteGens
	e.routeSyncMu.Unlock()

	e.nodesMu.Lock()
	oldNodes := e.nodes
	e.nodes = imported
	e.nodesMu.Unlock()

	for _, old := range oldNodes {
		old.close()
	}
	return nil
}

func writeStringU16(w io.Writer, s string) error {
	if len(s) > 0xffff {
		return fmt.Errorf("edge: string too long (%d)", len(s))
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(s)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	if len(s) > 0 {
		if _, err := io.WriteString(w, s); err != nil {
			return err
		}
	}
	return nil
}

func readStringU16(r io.Reader) (string, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 {
		return "", nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

// chunkedWriter frames an arbitrarily large sub-stream into fixed-cap length-prefixed
// chunks terminated by a 0-length chunk, avoiding whole-blob buffering in memory while
// giving readers exact stream boundaries (safe for inner bufio.Readers).
type chunkedWriter struct {
	w   io.Writer
	buf []byte
}

func newChunkedWriter(w io.Writer, maxChunk int) *chunkedWriter {
	if maxChunk <= 0 {
		maxChunk = hotStateChunkSize
	}
	return &chunkedWriter{
		w:   w,
		buf: make([]byte, 0, maxChunk),
	}
}

func (cw *chunkedWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		space := cap(cw.buf) - len(cw.buf)
		if len(cw.buf) == 0 && len(p) >= cap(cw.buf) {
			chunk := p[:cap(cw.buf)]
			if err := writeChunk(cw.w, chunk); err != nil {
				return written, err
			}
			p = p[len(chunk):]
			written += len(chunk)
			continue
		}
		n := len(p)
		if n > space {
			n = space
		}
		cw.buf = append(cw.buf, p[:n]...)
		p = p[n:]
		written += n
		if len(cw.buf) == cap(cw.buf) {
			if err := writeChunk(cw.w, cw.buf); err != nil {
				return written, err
			}
			cw.buf = cw.buf[:0]
		}
	}
	return written, nil
}

func (cw *chunkedWriter) Close() error {
	if len(cw.buf) > 0 {
		if err := writeChunk(cw.w, cw.buf); err != nil {
			return err
		}
		cw.buf = cw.buf[:0]
	}
	var zero [4]byte
	_, err := cw.w.Write(zero[:])
	return err
}

func writeChunk(w io.Writer, data []byte) error {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

type chunkedReader struct {
	r   io.Reader
	rem uint32
	eof bool
}

func newChunkedReader(r io.Reader) *chunkedReader {
	return &chunkedReader{r: r}
}

func (cr *chunkedReader) Read(p []byte) (int, error) {
	if cr.eof {
		return 0, io.EOF
	}
	for cr.rem == 0 {
		var lenBuf [4]byte
		if _, err := io.ReadFull(cr.r, lenBuf[:]); err != nil {
			return 0, err
		}
		n := binary.BigEndian.Uint32(lenBuf[:])
		if n == 0 {
			cr.eof = true
			return 0, io.EOF
		}
		cr.rem = n
	}
	toRead := len(p)
	if uint64(toRead) > uint64(cr.rem) {
		toRead = int(cr.rem)
	}
	n, err := cr.r.Read(p[:toRead])
	cr.rem -= uint32(n)
	return n, err
}
