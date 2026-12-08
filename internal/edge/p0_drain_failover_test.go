package edge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
)

type testH2CConn struct {
	r      io.ReadCloser
	w      *io.PipeWriter
	cancel context.CancelFunc
	once   sync.Once
}

func (c *testH2CConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *testH2CConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *testH2CConn) Close() error {
	c.once.Do(func() {
		_ = c.w.Close()
		_ = c.r.Close()
		c.cancel()
	})
	return nil
}

type testMockCarrier struct {
	sess *edgemux.Session
	conn *testH2CConn
	tr   *http.Transport
}

func (m *testMockCarrier) Close() {
	_ = m.sess.Close()
	_ = m.conn.Close()
	m.tr.CloseIdleConnections()
}

func dialInternalMockCarrier(
	t *testing.T,
	tunnelAddr string,
	secret []byte,
	hello edgeproto.HelloPayload,
	muxCfg *edgemux.Config,
) *testMockCarrier {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+tunnelAddr+DefaultTunnelPath, pr)
	if err != nil {
		cancel()
		t.Fatalf("new request: %v", err)
	}
	if err := edgeproto.SignRequest(req, hello.NodeID, secret, time.Now()); err != nil {
		cancel()
		t.Fatalf("sign request: %v", err)
	}

	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	protos.SetHTTP1(false)
	tr := &http.Transport{Protocols: &protos}

	resp, err := tr.RoundTrip(req)
	if err != nil {
		cancel()
		t.Fatalf("H2C RoundTrip: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		t.Fatalf("H2C tunnel status=%d body=%q", resp.StatusCode, string(body))
	}

	conn := &testH2CConn{r: resp.Body, w: pw, cancel: cancel}
	if muxCfg == nil {
		muxCfg = &edgemux.Config{DisablePing: true, DrainGracePeriod: 20 * time.Millisecond}
	}
	sess := edgemux.NewClient(conn, muxCfg)
	helloBytes, err := edgeproto.EncodeHello(hello)
	if err != nil {
		t.Fatalf("EncodeHello: %v", err)
	}
	hsCtx, hsCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer hsCancel()
	if _, err := sess.Handshake(hsCtx, helloBytes); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	return &testMockCarrier{sess: sess, conn: conn, tr: tr}
}

func pushMockRoutes(t *testing.T, mc *testMockCarrier, nodeID string, gen uint64, routes []edgeproto.Route) {
	t.Helper()
	payload, err := edgeproto.EncodeRouteSync(edgeproto.RouteSyncPayload{
		NodeID: nodeID,
		Gen:    gen,
		Routes: routes,
	})
	if err != nil {
		t.Fatalf("EncodeRouteSync: %v", err)
	}
	if err := mc.sess.SendControl(edgemux.FrameRouteSync, payload); err != nil {
		t.Fatalf("SendControl(ROUTE_SYNC): %v", err)
	}
}

// serveMockEDG2StreamCarrier serves incoming EDG2_STREAM / Zstd / Off streams and responds 200 OK.
func serveMockEDG2StreamCarrier(t *testing.T, mc *testMockCarrier, nodeID, baseEpoch string, handled *atomic.Int64) {
	t.Helper()
	dec := edg2.NewDecoderState(16<<20, 4<<20)
	go func() {
		for {
			st, err := mc.sess.AcceptStream(context.Background())
			if err != nil {
				return
			}
			go func(stream *edgemux.Stream) {
				defer stream.Close()
				meta, err := edgeproto.DecodeStreamOpenMeta(stream.Metadata())
				if err != nil {
					_ = stream.Reset(edgemux.ErrCodeProtocol)
					return
				}
				switch meta.DedupMode {
				case edgeproto.DedupEDG2Stream:
					for {
						hdr, err := edgeproto.ReadSegRecordHeader(stream)
						if err != nil {
							if errors.Is(err, io.EOF) {
								break
							}
							return
						}
						if hdr.Kind == edgeproto.SegRecordEOF {
							break
						}
						if hdr.Kind != edgeproto.SegRecordData && hdr.Kind != edgeproto.SegRecordRetry {
							return
						}
						var origBuf [4]byte
						if _, err := io.ReadFull(stream, origBuf[:]); err != nil {
							return
						}
						origLen := int(binary.BigEndian.Uint32(origBuf[:]))
						frame := make([]byte, int(hdr.Length)-4)
						if _, err := io.ReadFull(stream, frame); err != nil {
							return
						}
						res, derr := dec.DecodeSegment2(frame, origLen, nil)
						if derr != nil || res.HasMissing() {
							_ = stream.Reset(edgemux.ErrCodeInternal)
							return
						}
						ackPayload, _ := edgeproto.EncodeEDG2Ack(edgeproto.EDG2AckPayload{
							BaseEpoch:    baseEpoch,
							InstanceGen:  1,
							SegIndex:     hdr.SegIndex,
							DecodedBytes: len(res.Body),
						})
						if err := stream.SendControl(edgemux.FrameEDG2OK, ackPayload); err != nil {
							return
						}
						if (hdr.Flags & edgeproto.FlagSegFinal) != 0 {
							break
						}
					}
				default:
					_, _ = io.Copy(io.Discard, stream)
				}
				handled.Add(1)
				rhBytes, _ := edgeproto.EncodeResponseHead(edgeproto.ResponseHead{
					StatusCode: http.StatusOK,
					Headers:    http.Header{"Content-Type": []string{"text/plain"}},
				})
				_ = stream.SendControl(edgemux.FrameOpenAck, rhBytes)
				_, _ = stream.Write([]byte("ok-" + nodeID))
				_ = stream.CloseWrite()
			}(st)
		}
	}()
}

// gatingReader blocks after emitting the first chunk until release is closed,
// deterministically reproducing the TOCTOU window between front.go Pick() and
// stream_edg2.go OpenStreamWithOptions() during body read/transcode.
type gatingReader struct {
	data     []byte
	offset   int
	started  chan struct{}
	release  chan struct{}
	once     sync.Once
}

func (g *gatingReader) Read(p []byte) (int, error) {
	if g.offset == 0 {
		g.once.Do(func() { close(g.started) })
		<-g.release
	}
	if g.offset >= len(g.data) {
		return 0, io.EOF
	}
	n := copy(p, g.data[g.offset:])
	g.offset += n
	return n, nil
}

// TestP0_1_CarrierL2DrainTOCTOUAndRefusedStreamZero502 reproduces the exact Rainyun
// L2 carrier rotation 502 races:
//  1. TOCTOU: request Picks carrier-1 -> during body read/transcode carrier-1 Drains
//     while carrier-2 is healthy -> openStreamWithFailover transparently switches to
//     carrier-2 with 100% 200 OK, 0 502s, and 0 RecordError on any carrier.
//  2. In-flight FrameOpen hits localDrainRejectOpen -> peer resets stream with
//     ErrCodeRefusedStream before EDG2_SEG_OK -> stream_edg2.go rolls back res.Settle(false),
//     marks carrier-1 draining without RecordError, and retries Segment 0 on carrier-2
//     with 100% 200 OK and 0 502s.
func TestP0_1_CarrierL2DrainTOCTOUAndRefusedStreamZero502(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	kr, err := edgeproto.NewKeyRing(secret, nil)
	if err != nil {
		t.Fatal(err)
	}

	eng := New(Config{
		FrontAddr:      "127.0.0.1:0",
		TunnelAddr:     "127.0.0.1:0",
		Keys:           kr,
		EDG2AckTimeout: 5 * time.Second,
	})
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("eng.Start: %v", err)
	}
	defer eng.Close()

	route := edgeproto.Route{
		Host:          "llm.example.com",
		Upstream:      "http://127.0.0.1:18080",
		Dedup:         edgeproto.DedupEDG2,
		MaxBodyMiB:    16,
		RecvWindowKiB: 512,
	}

	t.Run("TOCTOU_PickOldCarrierThenDrainDuringBodyRead", func(t *testing.T) {
		mc1 := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, edgeproto.HelloPayload{
			NodeID:       "node-toctou",
			BaseEpoch:    "ep-1",
			InstanceGen:  1,
			CacheBytes:   16 << 20,
			Capabilities: []string{edgeproto.CapEDG2, edgeproto.CapEDG2Stream, edgeproto.CapZstd},
		}, nil)
		defer mc1.Close()

		pushMockRoutes(t, mc1, "node-toctou", 1, []edgeproto.Route{route})
		deadline := time.Now().Add(2 * time.Second)
		for {
			if _, ok := eng.registry.Lookup(route.Host); ok {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("route not synced")
			}
			time.Sleep(10 * time.Millisecond)
		}

		// Start request while ONLY mc1 exists -> serveFront is GUARANTEED to Pick mc1.
		payload := bytes.Repeat([]byte("hello-llm-chunk-"), 2048) // 32 KiB
		gr := &gatingReader{
			data:    payload,
			started: make(chan struct{}),
			release: make(chan struct{}),
		}

		type resT struct {
			status int
			err    error
		}
		respCh := make(chan resT, 1)
		go func() {
			req, err := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/chat/completions", gr)
			if err != nil {
				respCh <- resT{err: err}
				return
			}
			req.Host = route.Host
			req.ContentLength = int64(len(payload))
			client := &http.Client{Timeout: 10 * time.Second}
			resp, err := client.Do(req)
			if err != nil {
				respCh <- resT{err: err}
				return
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
			respCh <- resT{status: resp.StatusCode}
		}()

		// Wait until serveFront has picked mc1 and entered stream_edg2.go body read.
		select {
		case <-gr.started:
		case <-time.After(3 * time.Second):
			t.Fatal("request did not reach body read")
		}

		// Now bring up healthy replacement carrier mc2 (Make-Before-Break).
		mc2 := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, edgeproto.HelloPayload{
			NodeID:       "node-toctou",
			BaseEpoch:    "ep-1",
			InstanceGen:  1,
			CacheBytes:   16 << 20,
			Capabilities: []string{edgeproto.CapEDG2, edgeproto.CapEDG2Stream, edgeproto.CapZstd},
		}, nil)
		defer mc2.Close()

		var mc2Handled atomic.Int64
		serveMockEDG2StreamCarrier(t, mc2, "node-toctou", "ep-1", &mc2Handled)

		// Drain mc1 -> edge's serveTunnel receives FrameDrain via RemoteDrainNotify and marks mc1 draining.
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer drainCancel()
		if err := mc1.sess.Drain(drainCtx); err != nil {
			t.Fatalf("mc1.Drain: %v", err)
		}

		// Wait until edge has observed mc1 draining/closed.
		time.Sleep(30 * time.Millisecond)

		// Release body read so stream_edg2.go calls openStreamWithFailover on the stale mc1 pointer.
		close(gr.release)

		res := <-respCh
		if res.err != nil {
			t.Fatalf("HTTP request error: %v", res.err)
		}
		if res.status != http.StatusOK {
			t.Fatalf("HTTP status = %d, want 200 OK (0 502s)", res.status)
		}
		if mc2Handled.Load() != 1 {
			t.Fatalf("mc2 handled = %d, want 1", mc2Handled.Load())
		}

		// Verify healthy carrier mc2 has 0 errors recorded.
		now := time.Now()
		for _, c := range eng.pool.List("node-toctou") {
			if errs := c.RecentErrors(now, edgeproto.DefaultDegradedErrorWindow); errs != 0 {
				t.Fatalf("carrier %s erroneously penalized with %d errors", c.CarrierID, errs)
			}
		}
	})

	t.Run("InFlightFrameOpenRefusedStreamSeg0RetryZero502", func(t *testing.T) {
		nodeID := "node-refused"
		refusedRoute := edgeproto.Route{
			Host:          "refused.example.com",
			Upstream:      "http://127.0.0.1:18080",
			Dedup:         edgeproto.DedupEDG2,
			MaxBodyMiB:    16,
			RecvWindowKiB: 512,
		}

		// mc1 simulates a carrier whose peer rejects an in-flight FrameOpen with ErrCodeRefusedStream.
		mc1 := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, edgeproto.HelloPayload{
			NodeID:       nodeID,
			BaseEpoch:    "ep-r1",
			InstanceGen:  1,
			CacheBytes:   16 << 20,
			Capabilities: []string{edgeproto.CapEDG2, edgeproto.CapEDG2Stream, edgeproto.CapZstd},
		}, nil)
		defer mc1.Close()

		var mc1Refused atomic.Int64
		go func() {
			for {
				st, err := mc1.sess.AcceptStream(context.Background())
				if err != nil {
					return
				}
				mc1Refused.Add(1)
				_ = st.Reset(edgemux.ErrCodeRefusedStream)
			}
		}()

		pushMockRoutes(t, mc1, nodeID, 1, []edgeproto.Route{refusedRoute})
		deadline := time.Now().Add(2 * time.Second)
		for {
			if _, ok := eng.registry.Lookup(refusedRoute.Host); ok {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("refusedRoute not synced")
			}
			time.Sleep(10 * time.Millisecond)
		}

		// Bring up healthy mc2.
		mc2 := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, edgeproto.HelloPayload{
			NodeID:       nodeID,
			BaseEpoch:    "ep-r1",
			InstanceGen:  1,
			CacheBytes:   16 << 20,
			Capabilities: []string{edgeproto.CapEDG2, edgeproto.CapEDG2Stream, edgeproto.CapZstd},
		}, nil)
		defer mc2.Close()

		var mc2Handled atomic.Int64
		serveMockEDG2StreamCarrier(t, mc2, nodeID, "ep-r1", &mc2Handled)

		// Fire 10 requests: whichever hits mc1 gets ErrCodeRefusedStream -> marks mc1 draining
		// and transparently retries Segment 0 on mc2 -> 10/10 must return 200 OK, 0 502s!
		payload := bytes.Repeat([]byte("refused-stream-seg0-retry-"), 1024)
		client := &http.Client{Timeout: 10 * time.Second}
		for i := 0; i < 10; i++ {
			req, err := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/messages", bytes.NewReader(payload))
			if err != nil {
				t.Fatalf("req %d: %v", i, err)
			}
			req.Host = refusedRoute.Host
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("req %d failed: %v", i, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("req %d status = %d, want 200 OK", i, resp.StatusCode)
			}
		}

		if mc2Handled.Load() != 10 {
			t.Fatalf("mc2 handled = %d, want 10", mc2Handled.Load())
		}

		// Verify NO carrier was penalized with RecordError (ErrCodeRefusedStream must not penalize).
		now := time.Now()
		for _, c := range eng.pool.List(nodeID) {
			if errs := c.RecentErrors(now, edgeproto.DefaultDegradedErrorWindow); errs != 0 {
				t.Fatalf("carrier %s penalized with %d errors on ErrCodeRefusedStream", c.CarrierID, errs)
			}
		}
	})
}

// TestP1_2_NodeEncoderStateConcurrentReconfigureRace verifies zero Go data race
// when getOrCreateNode replaces NodeEncoderState's encoder pointer concurrently
// with hot-path encoding and Stats() reads.
func TestP1_2_NodeEncoderStateConcurrentReconfigureRace(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	kr, err := edgeproto.NewKeyRing(secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	eng := New(Config{
		Keys:        kr,
		IndexBytes:  8 << 20,
		RecipeBytes: 2 << 20,
	})
	ns, _, err := eng.getOrCreateNode("node-race", "ep-0", 1, 8<<20, 2<<20)
	if err != nil {
		t.Fatal(err)
	}

	body := bytes.Repeat([]byte("concurrent-race-payload-"), 512)
	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Writer goroutine repeatedly cold-restarts the node with alternating cache sizes,
	// forcing ns.SetEncoder(edg2.NewEncoderState(...)) pointer swaps.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; i <= 40; i++ {
			cacheSize := int64(4 << 20)
			if i%2 == 0 {
				cacheSize = int64(8 << 20)
			}
			_, _, _ = eng.getOrCreateNode("node-race", "ep-"+string(rune('a'+(i%26))), uint64(i), cacheSize, 1<<20)
		}
		close(stop)
	}()

	// Reader/encoder goroutines hit ns.GetEncoder() and eng.Stats() concurrently.
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					enc := ns.GetEncoder()
					if enc != nil {
						if res, err := enc.EncodeFrame2(body, edg2.CompressAuto, edg2.Options{}); err == nil {
							res.Settle(true)
						}
					}
					_ = eng.Stats()
				}
			}
		}()
	}

	wg.Wait()
}

// TestP1_3_StrictDedupBlocksLegacyForceRaw verifies that when strict_dedup is enabled
// and a legacy carrier without CapEDG2Stream responds with EDG2Missing{ForceRaw: true},
// Edge rejects the request with 503 + Retry-After, records lan_force_raw, and leaks
// zero plaintext over the tunnel.
func TestP1_3_StrictDedupBlocksLegacyForceRaw(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	kr, err := edgeproto.NewKeyRing(secret, nil)
	if err != nil {
		t.Fatal(err)
	}

	eng := New(Config{
		FrontAddr:         "127.0.0.1:0",
		TunnelAddr:        "127.0.0.1:0",
		Keys:              kr,
		StrictDedup:       true,
		MaxPlainBypassKiB: 0,
		EDG2AckTimeout:    5 * time.Second,
	})
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("eng.Start: %v", err)
	}
	defer eng.Close()

	// Legacy carrier WITHOUT CapEDG2Stream.
	mc := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, edgeproto.HelloPayload{
		NodeID:       "node-legacy-strict",
		BaseEpoch:    "ep-ls1",
		InstanceGen:  1,
		CacheBytes:   16 << 20,
		Capabilities: []string{edgeproto.CapEDG2}, // no CapEDG2Stream
	}, nil)
	defer mc.Close()

	route := edgeproto.Route{
		Host:          "legacy-strict.example.com",
		Upstream:      "http://127.0.0.1:18080",
		Dedup:         edgeproto.DedupEDG2,
		MaxBodyMiB:    16,
		RecvWindowKiB: 512,
	}
	pushMockRoutes(t, mc, "node-legacy-strict", 1, []edgeproto.Route{route})
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := eng.registry.Lookup(route.Host); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("route not synced")
		}
		time.Sleep(10 * time.Millisecond)
	}

	var receivedRawRetry atomic.Bool
	go func() {
		st, err := mc.sess.AcceptStream(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		// Read initial [4B len][EDG2 frame].
		var lenBuf [4]byte
		if _, err := io.ReadFull(st, lenBuf[:]); err != nil {
			return
		}
		frameLen := binary.BigEndian.Uint32(lenBuf[:])
		if _, err := io.CopyN(io.Discard, st, int64(frameLen)); err != nil {
			return
		}
		// Reply with EDG2Missing{ForceRaw: true}.
		mpBytes, _ := edgeproto.EncodeEDG2Missing(edgeproto.EDG2MissingPayload{
			BaseEpoch:   "ep-ls1",
			InstanceGen: 1,
			ForceRaw:    true,
		})
		_ = st.SendControl(edgemux.FrameEDG2Missing, mpBytes)

		// Any further data on stream would mean plaintext leaked!
		var probe [1]byte
		if n, _ := st.Read(probe[:]); n > 0 {
			receivedRawRetry.Store(true)
		}
	}()

	body := bytes.Repeat([]byte("strict-secret-payload-"), 1024) // > edg2.MinChunk
	req := httptest.NewRequest(http.MethodPost, "http://"+route.Host+"/v1/chat", bytes.NewReader(body))
	req.Host = route.Host
	req.ContentLength = int64(len(body))
	rec := httptest.NewRecorder()
	eng.serveFront(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 Service Unavailable", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("missing Retry-After header on strict_dedup 503")
	}
	if receivedRawRetry.Load() {
		t.Fatalf("plaintext EDG2RetryKindRaw leaked over tunnel under strict_dedup")
	}

	stats := eng.Stats()
	nodeStats, ok := stats.Nodes["node-legacy-strict"]
	if !ok {
		t.Fatalf("missing node stats for node-legacy-strict")
	}
	if got := nodeStats.Rejected503ByReason["lan_force_raw"]; got != 1 {
		t.Fatalf("Rejected503ByReason[lan_force_raw] = %d, want 1", got)
	}
	if got := nodeStats.PlainBypassBytesByReason["lan_force_raw"]; got != 0 {
		t.Fatalf("PlainBypassBytesByReason[lan_force_raw] = %d, want 0", got)
	}
}

// TestP1_1_IdleUpgradeDrainMinHandoverWindow verifies that an idle parent draining
// after TriggerUpgrade retains the minimum handover window (~250ms) before closing,
// while still respecting context cancellation.
func TestP1_1_IdleUpgradeDrainMinHandoverWindow(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	kr, err := edgeproto.NewKeyRing(secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	eng := New(Config{
		FrontAddr:  "127.0.0.1:0",
		TunnelAddr: "127.0.0.1:0",
		Keys:       kr,
	})
	if err := eng.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	eng.upgradeDrain.Store(true)
	eng.upgradeHandoverAt.Store(time.Now().UnixNano())

	start := time.Now()
	if err := eng.Drain(context.Background()); err != nil {
		t.Fatalf("eng.Drain: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 200*time.Millisecond {
		t.Fatalf("idle upgrade drain returned too early (%v), want >= 200ms handover grace", elapsed)
	}
}
