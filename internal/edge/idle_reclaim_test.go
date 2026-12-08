package edge

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/pkg/webpstage"
)

func TestConfigNodeIdleTTLNormalization(t *testing.T) {
	t.Parallel()

	def := (Config{}).normalized()
	if def.NodeIdleTTL != DefaultNodeIdleTTL {
		t.Fatalf("default NodeIdleTTL = %v, want %v", def.NodeIdleTTL, DefaultNodeIdleTTL)
	}
	if def.NodeIdleCheckInterval != maxNodeIdleCheckInterval {
		t.Fatalf("default NodeIdleCheckInterval = %v, want %v", def.NodeIdleCheckInterval, maxNodeIdleCheckInterval)
	}

	disabled := (Config{NodeIdleTTL: -1 * time.Second}).normalized()
	if disabled.NodeIdleTTL != 0 {
		t.Fatalf("negative NodeIdleTTL normalized to %v, want 0", disabled.NodeIdleTTL)
	}

	short := (Config{NodeIdleTTL: 20 * time.Millisecond}).normalized()
	if short.NodeIdleCheckInterval != minNodeIdleCheckInterval {
		t.Fatalf("short TTL check interval = %v, want floor %v", short.NodeIdleCheckInterval, minNodeIdleCheckInterval)
	}

	medium := (Config{NodeIdleTTL: 400 * time.Millisecond}).normalized()
	if medium.NodeIdleCheckInterval != 100*time.Millisecond {
		t.Fatalf("medium TTL check interval = %v, want 100ms", medium.NodeIdleCheckInterval)
	}

	explicit := (Config{
		NodeIdleTTL:           10 * time.Minute,
		NodeIdleCheckInterval: 5 * time.Second,
	}).normalized()
	if explicit.NodeIdleCheckInterval != 5*time.Second {
		t.Fatalf("explicit NodeIdleCheckInterval = %v, want 5s", explicit.NodeIdleCheckInterval)
	}
}

func startIdleReclaimTestEngine(t *testing.T, ttl, interval time.Duration, withWebP bool) (*Engine, []byte) {
	t.Helper()
	secret := []byte("idle-reclaim-test-secret-key-32b!")
	kr, err := edgeproto.NewKeyRing(secret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	var webpCfg webpstage.Config
	if withWebP {
		webpCfg = webpstage.Config{
			Mode:       webpstage.ModeWebP,
			Quality:    75,
			Workers:    1,
			Wait:       50 * time.Millisecond,
			CacheBytes: 1 << 20,
			Transcode: func(b64 []byte) ([]byte, error) {
				return b64, nil
			},
		}
	}

	eng := New(Config{
		TunnelNetwork:         "tcp",
		TunnelAddr:            "127.0.0.1:0",
		Keys:                  kr,
		IndexBytes:            1 << 20,
		RecipeBytes:           256 << 10,
		NodeIdleTTL:           ttl,
		NodeIdleCheckInterval: interval,
		WebPConfig:            webpCfg,
	})
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}
	t.Cleanup(func() {
		_ = eng.Close()
	})
	return eng, secret
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestIdleReclaim_AfterAllCarriersDisconnect(t *testing.T) {
	eng, secret := startIdleReclaimTestEngine(t, 60*time.Millisecond, 15*time.Millisecond, true)

	nodeID := "node-retire"
	mc := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, edgeproto.HelloPayload{
		NodeID:      nodeID,
		BaseEpoch:   "ep-retire",
		InstanceGen: 1,
		CacheBytes:  4 << 20,
		RecipeBytes: 512 << 10,
	}, nil)

	waitUntil(t, 2*time.Second, "carrier registered", func() bool {
		return len(eng.Pool().List(nodeID)) == 1
	})

	ns, ok := eng.GetNodeState(nodeID)
	if !ok {
		t.Fatalf("expected node state for %q", nodeID)
	}
	if !ns.DisconnectedAt().IsZero() {
		t.Fatalf("active node should have zero DisconnectedAt, got %v", ns.DisconnectedAt())
	}
	if ns.WebP == nil {
		t.Fatalf("expected non-nil WebP stage")
	}
	if ns.GetEncoder() == nil {
		t.Fatalf("expected non-nil EDG2 encoder")
	}

	// Sync a route and seed proactiveDrainAt so we verify all auxiliary maps are cleaned.
	syncBytes, err := edgeproto.EncodeRouteSync(edgeproto.RouteSyncPayload{
		NodeID: nodeID,
		Gen:    7,
		Routes: []edgeproto.Route{
			{Host: "retire.example.test", Upstream: "http://127.0.0.1:8080"},
		},
	})
	if err != nil {
		t.Fatalf("EncodeRouteSync: %v", err)
	}
	eng.handleRouteSync(nodeID, syncBytes)
	eng.proactiveDrainMu.Lock()
	eng.proactiveDrainAt[nodeID] = time.Now()
	eng.proactiveDrainMu.Unlock()

	if _, ok := eng.Registry().Lookup("retire.example.test"); !ok {
		t.Fatalf("expected synced route to be present before disconnect")
	}

	// Disconnect the only carrier.
	mc.Close()

	// Wait for the background reaper to finish reclaiming the node (including
	// closing its encoder/WebP stage and updating ReclaimedNodes).
	waitUntil(t, 2*time.Second, "idle node reclaimed", func() bool {
		_, exists := eng.GetNodeState(nodeID)
		return !exists && eng.Stats().ReclaimedNodes >= 1
	})

	if ns.GetEncoder() != nil {
		t.Fatalf("reclaimed node encoder should be cleared (nil)")
	}
	// Closing WebP stage again must be idempotent and non-blocking.
	ns.WebP.Close()

	eng.routeSyncMu.Lock()
	_, hasRouteGen := eng.routeGens[nodeID]
	eng.routeSyncMu.Unlock()
	if hasRouteGen {
		t.Fatalf("expected routeGens[%q] to be deleted", nodeID)
	}

	eng.proactiveDrainMu.Lock()
	_, hasDrainAt := eng.proactiveDrainAt[nodeID]
	eng.proactiveDrainMu.Unlock()
	if hasDrainAt {
		t.Fatalf("expected proactiveDrainAt[%q] to be deleted", nodeID)
	}

	if _, ok := eng.Registry().Lookup("retire.example.test"); ok {
		t.Fatalf("expected stale route for reclaimed node to be removed from registry")
	}

	if got := eng.Stats().ReclaimedNodes; got != 1 {
		t.Fatalf("Stats().ReclaimedNodes = %d, want 1", got)
	}
}

func TestIdleReclaim_ReconnectBeforeTTLCancelsReclaim(t *testing.T) {
	eng, secret := startIdleReclaimTestEngine(t, 250*time.Millisecond, 20*time.Millisecond, false)

	nodeID := "node-flaky"
	hello := edgeproto.HelloPayload{
		NodeID:      nodeID,
		BaseEpoch:   "ep-stable",
		InstanceGen: 1,
		CacheBytes:  4 << 20,
		RecipeBytes: 512 << 10,
	}

	c1 := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, hello, nil)
	waitUntil(t, 2*time.Second, "c1 registered", func() bool {
		return len(eng.Pool().List(nodeID)) == 1
	})

	ns, ok := eng.GetNodeState(nodeID)
	if !ok {
		t.Fatalf("expected node state")
	}
	origEnc := ns.GetEncoder()
	if origEnc == nil {
		t.Fatalf("expected encoder")
	}

	// Populate encoder Known index so we can assert zero reset across reconnect.
	payload := bytes.Repeat([]byte("edgefabric-dedup-block-"), 1024)
	res, err := origEnc.EncodeFrame2(payload, edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatalf("EncodeFrame2: %v", err)
	}
	res.Settle(true)
	if origEnc.Known.Metrics().Entries == 0 {
		t.Fatalf("expected non-empty Known index after EncodeFrame2")
	}
	origResets := ns.edg2ResetCount.Load()

	// Disconnect c1 and wait until disconnectedAt is recorded.
	c1.Close()
	waitUntil(t, 2*time.Second, "node marked disconnected", func() bool {
		return len(eng.Pool().List(nodeID)) == 0 && !ns.DisconnectedAt().IsZero()
	})

	// Reconnect c2 before TTL expires.
	c2 := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, hello, nil)
	defer c2.Close()
	waitUntil(t, 2*time.Second, "c2 registered and disconnectedAt cleared", func() bool {
		return len(eng.Pool().List(nodeID)) == 1 && ns.DisconnectedAt().IsZero()
	})

	// Wait beyond TTL and also invoke reapIdleNodes with far-future timestamp.
	time.Sleep(300 * time.Millisecond)
	if reaped := eng.reapIdleNodes(time.Now().Add(time.Hour)); reaped != 0 {
		t.Fatalf("reapIdleNodes reaped %d active nodes, want 0", reaped)
	}

	nsAfter, ok := eng.GetNodeState(nodeID)
	if !ok {
		t.Fatalf("reconnected node was unexpectedly reclaimed")
	}
	if nsAfter != ns {
		t.Fatalf("expected same NodeEncoderState instance to be preserved")
	}
	if nsAfter.GetEncoder() != origEnc {
		t.Fatalf("expected same EncoderState instance to be preserved")
	}
	if origEnc.Known.Metrics().Entries == 0 {
		t.Fatalf("expected encoder Known index to be preserved without reset")
	}
	if nsAfter.edg2ResetCount.Load() != origResets {
		t.Fatalf("edg2ResetCount changed from %d to %d", origResets, nsAfter.edg2ResetCount.Load())
	}
}

func TestIdleReclaim_ActiveCarrierPreventsReclaim(t *testing.T) {
	eng, secret := startIdleReclaimTestEngine(t, 50*time.Millisecond, 15*time.Millisecond, false)

	nodeID := "node-dual"
	hello := edgeproto.HelloPayload{
		NodeID:      nodeID,
		BaseEpoch:   "ep-dual",
		InstanceGen: 1,
		CacheBytes:  4 << 20,
		RecipeBytes: 512 << 10,
	}

	c1 := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, hello, nil)
	c2 := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, hello, nil)
	defer c2.Close()

	waitUntil(t, 2*time.Second, "two carriers registered", func() bool {
		return len(eng.Pool().List(nodeID)) == 2
	})

	// Disconnect one carrier; the other stays active.
	c1.Close()
	waitUntil(t, 2*time.Second, "carrier count dropped to 1", func() bool {
		return len(eng.Pool().List(nodeID)) == 1
	})

	time.Sleep(120 * time.Millisecond)
	if reaped := eng.reapIdleNodes(time.Now().Add(time.Hour)); reaped != 0 {
		t.Fatalf("reapIdleNodes reaped %d nodes while a carrier is still active", reaped)
	}

	ns, ok := eng.GetNodeState(nodeID)
	if !ok {
		t.Fatalf("node with active carrier was unexpectedly reclaimed")
	}
	if !ns.DisconnectedAt().IsZero() {
		t.Fatalf("expected zero DisconnectedAt while 1 carrier remains, got %v", ns.DisconnectedAt())
	}
	if got := eng.Stats().ReclaimedNodes; got != 0 {
		t.Fatalf("Stats().ReclaimedNodes = %d, want 0", got)
	}
}

func TestIdleReclaim_DisabledWhenNegativeTTL(t *testing.T) {
	eng, secret := startIdleReclaimTestEngine(t, -1*time.Second, 10*time.Millisecond, false)

	nodeID := "node-keep"
	c1 := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, edgeproto.HelloPayload{
		NodeID:      nodeID,
		BaseEpoch:   "ep-keep",
		InstanceGen: 1,
		CacheBytes:  4 << 20,
		RecipeBytes: 512 << 10,
	}, nil)

	waitUntil(t, 2*time.Second, "carrier registered", func() bool {
		return len(eng.Pool().List(nodeID)) == 1
	})

	ns, ok := eng.GetNodeState(nodeID)
	if !ok {
		t.Fatalf("expected node state")
	}

	c1.Close()
	waitUntil(t, 2*time.Second, "carrier removed and node marked disconnected", func() bool {
		return len(eng.Pool().List(nodeID)) == 0 && !ns.DisconnectedAt().IsZero()
	})

	time.Sleep(50 * time.Millisecond)
	if reaped := eng.reapIdleNodes(time.Now().Add(24 * time.Hour)); reaped != 0 {
		t.Fatalf("reapIdleNodes reaped %d nodes when TTL disabled, want 0", reaped)
	}
	if _, ok := eng.GetNodeState(nodeID); !ok {
		t.Fatalf("node should not be reclaimed when NodeIdleTTL < 0")
	}
}

func TestIdleReclaim_ImportHotStateReclaimsRetiredNode(t *testing.T) {
	engSrc := New(Config{
		IndexBytes:  1 << 20,
		RecipeBytes: 256 << 10,
	})
	defer engSrc.Close()

	nodeID := "node-imported-retired"
	if _, _, err := engSrc.getOrCreateNode(nodeID, "ep-old", 3, 4<<20, 512<<10); err != nil {
		t.Fatalf("getOrCreateNode: %v", err)
	}
	syncBytes, err := edgeproto.EncodeRouteSync(edgeproto.RouteSyncPayload{
		NodeID: nodeID,
		Gen:    5,
		Routes: []edgeproto.Route{
			{Host: "imported.example.test", Upstream: "http://127.0.0.1:8081"},
		},
	})
	if err != nil {
		t.Fatalf("EncodeRouteSync: %v", err)
	}
	engSrc.handleRouteSync(nodeID, syncBytes)

	var buf bytes.Buffer
	if err := engSrc.ExportHotState(&buf); err != nil {
		t.Fatalf("ExportHotState: %v", err)
	}

	engDst := New(Config{
		IndexBytes:            1 << 20,
		RecipeBytes:           256 << 10,
		NodeIdleTTL:           50 * time.Millisecond,
		NodeIdleCheckInterval: 15 * time.Millisecond,
	})
	defer engDst.Close()

	if err := engDst.ImportHotState(&buf); err != nil {
		t.Fatalf("ImportHotState: %v", err)
	}

	ns, ok := engDst.GetNodeState(nodeID)
	if !ok {
		t.Fatalf("expected imported node state for %q", nodeID)
	}
	disconnAt := ns.DisconnectedAt()
	if disconnAt.IsZero() {
		t.Fatalf("expected imported node without active carriers to have non-zero DisconnectedAt")
	}

	// Before TTL: not reaped.
	if reaped := engDst.reapIdleNodes(disconnAt.Add(20 * time.Millisecond)); reaped != 0 {
		t.Fatalf("reaped %d before TTL, want 0", reaped)
	}
	// At/after TTL: reaped.
	if reaped := engDst.reapIdleNodes(disconnAt.Add(60 * time.Millisecond)); reaped != 1 {
		t.Fatalf("reaped %d after TTL, want 1", reaped)
	}
	if _, ok := engDst.GetNodeState(nodeID); ok {
		t.Fatalf("expected retired imported node to be reclaimed")
	}
	if _, ok := engDst.Registry().Lookup("imported.example.test"); ok {
		t.Fatalf("expected stale route from imported retired node to be removed")
	}
}

func TestIdleReclaim_ConcurrentDisconnectReconnectReapRace(t *testing.T) {
	eng := New(Config{
		IndexBytes:            512 << 10,
		RecipeBytes:           128 << 10,
		NodeIdleTTL:           1 * time.Millisecond,
		NodeIdleCheckInterval: 1 * time.Millisecond,
		Logger:                slog.New(slog.NewTextHandler(io.Discard, nil)),
		WebPConfig: webpstage.Config{
			Mode:       webpstage.ModeWebP,
			Quality:    75,
			Workers:    1,
			Wait:       20 * time.Millisecond,
			CacheBytes: 256 << 10,
			Transcode: func(b64 []byte) ([]byte, error) {
				return b64, nil
			},
		},
	})
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()

	nodeIDs := []string{"race-node-a", "race-node-b", "race-node-c"}
	done := make(chan struct{})

	// Background reaper hammering reapIdleNodes continuously.
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			eng.reapIdleNodes(time.Now().Add(2 * time.Millisecond))
		}
	}()

	// Concurrent churners simulating Carrier connect, route sync, stats, disconnect.
	errCh := make(chan error, len(nodeIDs))
	for idx, id := range nodeIDs {
		nodeID := id
		workerIdx := idx
		go func() {
			var gen uint64
			for ctx.Err() == nil {
				gen++
				ns, _, err := eng.getOrCreateNode(nodeID, "ep-race", 1, 2<<20, 256<<10)
				if err != nil {
					errCh <- err
					return
				}
				cid := nodeID + "-c"
				c := &edgeproto.Carrier{
					NodeID:      nodeID,
					CarrierID:   cid,
					BaseEpoch:   "ep-race",
					InstanceGen: 1,
					ConnectedAt: time.Now(),
				}
				_ = eng.Pool().Add(c)
				ns.clearDisconnected()

				if gen%3 == 0 {
					if syncBytes, err := edgeproto.EncodeRouteSync(edgeproto.RouteSyncPayload{
						NodeID: nodeID,
						Gen:    gen,
						Routes: []edgeproto.Route{
							{Host: nodeID + ".race.test", Upstream: "http://127.0.0.1:8080"},
						},
					}); err == nil {
						eng.handleRouteSync(nodeID, syncBytes)
					}
				}
				if (gen+uint64(workerIdx))%5 == 0 {
					_ = eng.Stats()
				}

				eng.Pool().Remove(nodeID, cid)
				eng.markNodeDisconnectedIfIdle(nodeID, time.Now().Add(-2*time.Millisecond))
			}
			errCh <- nil
		}()
	}

	for range nodeIDs {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent worker error: %v", err)
		}
	}
	<-done
}
