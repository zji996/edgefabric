package edgeproto

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zji996/edgefabric/internal/edgemux"
)

func TestCarrierPoolP2CPrefersLowStreamsAndLowRTT(t *testing.T) {
	pool := NewCarrierPool(nil)

	// 2 carriers: cFast has low streams & low RTT, cSlow has high streams & high RTT.
	cFast := &Carrier{NodeID: "lan-1", CarrierID: "c-fast"}
	cFast.SetActiveStreams(1)
	cFast.ObserveRTT(10 * time.Millisecond)

	cSlow := &Carrier{NodeID: "lan-1", CarrierID: "c-slow"}
	cSlow.SetActiveStreams(20)
	cSlow.ObserveRTT(100 * time.Millisecond)

	if err := pool.Add(cFast); err != nil {
		t.Fatalf("Add cFast: %v", err)
	}
	if err := pool.Add(cSlow); err != nil {
		t.Fatalf("Add cSlow: %v", err)
	}

	// With exactly 2 carriers, P2C always inspects both and must always pick cFast.
	for i := 0; i < 200; i++ {
		got, err := pool.Pick("lan-1")
		if err != nil {
			t.Fatalf("Pick: %v", err)
		}
		if got.CarrierID != "c-fast" {
			t.Fatalf("expected c-fast, got %s", got.CarrierID)
		}
	}

	// Add a third carrier with equal streams to cFast but higher RTT: cFast should win majority.
	cMed := &Carrier{NodeID: "lan-1", CarrierID: "c-med"}
	cMed.SetActiveStreams(1)
	cMed.ObserveRTT(80 * time.Millisecond)
	_ = pool.Add(cMed)

	counts := map[string]int{}
	for i := 0; i < 1000; i++ {
		got, err := pool.Pick("lan-1")
		if err != nil {
			t.Fatalf("Pick: %v", err)
		}
		counts[got.CarrierID]++
	}
	if counts["c-fast"] <= counts["c-med"] || counts["c-slow"] != 0 {
		t.Fatalf("unexpected P2C distribution: %v (expected c-fast > c-med and c-slow == 0)", counts)
	}
}

func TestCarrierPoolDegradationAndDrain(t *testing.T) {
	var degradedCalls atomic.Int32
	var lastDegradedID atomic.Value

	pool := NewCarrierPool(&PoolConfig{
		RTTThreshold:   150 * time.Millisecond,
		ErrorThreshold: 3,
		ErrorWindow:    10 * time.Second,
		OnDegraded: func(c *Carrier, reason string) {
			degradedCalls.Add(1)
			lastDegradedID.Store(c.CarrierID)
		},
	})

	c1 := &Carrier{NodeID: "lan-1", CarrierID: "c1"}
	c2 := &Carrier{NodeID: "lan-1", CarrierID: "c2"}
	c1.ObserveRTT(10 * time.Millisecond)
	c2.ObserveRTT(10 * time.Millisecond)
	_ = pool.Add(c1)
	_ = pool.Add(c2)

	// Trigger error threshold degradation on c1.
	pool.RecordError("lan-1", "c1")
	pool.RecordError("lan-1", "c1")
	if c1.IsDegraded() {
		t.Fatalf("c1 degraded prematurely before threshold")
	}
	pool.RecordError("lan-1", "c1")
	if !c1.IsDegraded() {
		t.Fatalf("c1 should be degraded after 3 errors")
	}
	if degradedCalls.Load() != 1 || lastDegradedID.Load() != "c1" {
		t.Fatalf("OnDegraded callback mismatch: calls=%d id=%v", degradedCalls.Load(), lastDegradedID.Load())
	}

	// With 2 carriers and c1 degraded, P2C must always pick healthy c2.
	for i := 0; i < 100; i++ {
		got, err := pool.Pick("lan-1")
		if err != nil {
			t.Fatalf("Pick: %v", err)
		}
		if got.CarrierID != "c2" {
			t.Fatalf("expected healthy c2, got %s", got.CarrierID)
		}
	}

	// Drain c1 and c2 -> Pick returns ErrNoHealthyCarrier.
	if !pool.Drain("lan-1", "c1") {
		t.Fatalf("Drain c1 failed")
	}
	if got, err := pool.Pick("lan-1"); err != nil || got.CarrierID != "c2" {
		t.Fatalf("after draining c1, got %v err=%v", got, err)
	}
	if !pool.Drain("lan-1", "c2") {
		t.Fatalf("Drain c2 failed")
	}
	if _, err := pool.Pick("lan-1"); !errors.Is(err, ErrNoHealthyCarrier) {
		t.Fatalf("expected ErrNoHealthyCarrier when all drained, got %v", err)
	}
}

func TestCarrierPoolWithRealEdgemuxSession(t *testing.T) {
	cConn, sConn := net.Pipe()
	client := edgemux.NewClient(cConn, &edgemux.Config{DisablePing: true})
	server := edgemux.NewServer(sConn, &edgemux.Config{DisablePing: true})
	defer client.Close()
	defer server.Close()

	pool := NewCarrierPool(nil)
	carrier := &Carrier{
		Session:   client,
		NodeID:    "lan-real",
		CarrierID: "mux-1",
	}
	if err := pool.Add(carrier); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if pool.HealthyCount("lan-real") != 1 {
		t.Fatalf("HealthyCount = %d, want 1", pool.HealthyCount("lan-real"))
	}

	// Open a stream and verify Carrier.ActiveStreams() reflects live Session.Stats().
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	if carrier.ActiveStreams() != 1 {
		t.Fatalf("ActiveStreams = %d, want 1", carrier.ActiveStreams())
	}

	// Closing the session makes the carrier unhealthy immediately.
	_ = client.Close()
	if carrier.IsHealthy() {
		t.Fatalf("expected closed session carrier to be unhealthy")
	}
	if _, err := pool.Pick("lan-real"); !errors.Is(err, ErrNoHealthyCarrier) {
		t.Fatalf("expected ErrNoHealthyCarrier after session close, got %v", err)
	}
}

func TestCarrierPoolConcurrentRace(t *testing.T) {
	pool := NewCarrierPool(&PoolConfig{
		RTTThreshold:   100 * time.Millisecond,
		ErrorThreshold: 5,
		ErrorWindow:    5 * time.Second,
	})
	for i := 0; i < 6; i++ {
		c := &Carrier{NodeID: "lan-race", CarrierID: "c-" + string(rune('a'+i))}
		c.ObserveRTT(time.Duration(10+i*5) * time.Millisecond)
		_ = pool.Add(c)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_, _ = pool.Pick("lan-race")
				pool.RecordRTT("lan-race", "c-a", time.Duration(10+i%30)*time.Millisecond)
				if i%25 == 0 {
					pool.RecordError("lan-race", "c-b")
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			tmp := &Carrier{NodeID: "lan-race", CarrierID: "c-tmp"}
			_ = pool.Add(tmp)
			pool.Drain("lan-race", "c-tmp")
			pool.Remove("lan-race", "c-tmp")
		}
	}()
	wg.Wait()
}

func TestCarrierPoolTotalHealthyCount(t *testing.T) {
	pool := NewCarrierPool(nil)
	if got := pool.TotalHealthyCount(); got != 0 {
		t.Fatalf("empty pool TotalHealthyCount = %d, want 0", got)
	}

	c1 := &Carrier{NodeID: "lan-a", CarrierID: "c1"}
	c2 := &Carrier{NodeID: "lan-a", CarrierID: "c2"}
	c3 := &Carrier{NodeID: "lan-b", CarrierID: "c3"}
	_ = pool.Add(c1)
	_ = pool.Add(c2)
	_ = pool.Add(c3)

	if got := pool.TotalHealthyCount(); got != 3 {
		t.Fatalf("TotalHealthyCount = %d, want 3", got)
	}
	if got := pool.HealthyCount("lan-a"); got != 2 {
		t.Fatalf("HealthyCount(lan-a) = %d, want 2", got)
	}

	pool.Drain("lan-a", "c2")
	if got := pool.TotalHealthyCount(); got != 2 {
		t.Fatalf("after drain TotalHealthyCount = %d, want 2", got)
	}
	if got := pool.HealthyCount("lan-a"); got != 1 {
		t.Fatalf("after drain HealthyCount(lan-a) = %d, want 1", got)
	}

	c3.SetClosed(true)
	if got := pool.TotalHealthyCount(); got != 1 {
		t.Fatalf("after close TotalHealthyCount = %d, want 1", got)
	}
	if got := pool.HealthyCount("lan-b"); got != 0 {
		t.Fatalf("after close HealthyCount(lan-b) = %d, want 0", got)
	}
}

func TestCarrierPoolDefaultWANBufferbloatResistance(t *testing.T) {
	var degraded atomic.Int32
	pool := NewCarrierPool(&PoolConfig{
		OnDegraded: func(_ *Carrier, _ string) {
			degraded.Add(1)
		},
	})
	c := &Carrier{NodeID: "lan-wan", CarrierID: "c1"}
	c.ObserveRTT(26 * time.Millisecond)
	_ = pool.Add(c)

	// Typical WAN upload bufferbloat (90..240ms) must NOT trigger proactive L2 drain.
	for _, sample := range []time.Duration{
		110 * time.Millisecond,
		180 * time.Millisecond,
		220 * time.Millisecond,
		190 * time.Millisecond,
		120 * time.Millisecond,
		35 * time.Millisecond,
	} {
		if pool.RecordRTT("lan-wan", "c1", sample) {
			t.Fatalf("transient WAN bufferbloat sample %v prematurely degraded carrier", sample)
		}
	}
	if degraded.Load() != 0 {
		t.Fatalf("expected 0 degraded callbacks on normal bufferbloat, got %d", degraded.Load())
	}

	// Single severe spike followed by recovery resets streak without degrading.
	pool.RecordRTT("lan-wan", "c1", 900*time.Millisecond)
	pool.RecordRTT("lan-wan", "c1", 900*time.Millisecond)
	if c.IsDegraded() {
		t.Fatalf("2 severe samples should not yet degrade (need 3 consecutive)")
	}
	pool.RecordRTT("lan-wan", "c1", 30*time.Millisecond)
	if c.IsDegraded() {
		t.Fatalf("recovery sample should clear streak without degrading")
	}

	// Sustained blackhole / severe degradation (>= 3 consecutive high samples) MUST degrade.
	for i := 0; i < 6; i++ {
		pool.RecordRTT("lan-wan", "c1", 900*time.Millisecond)
	}
	if !c.IsDegraded() || degraded.Load() != 1 {
		t.Fatalf("sustained severe RTT failed to trigger degradation (degraded=%v calls=%d)", c.IsDegraded(), degraded.Load())
	}
}
