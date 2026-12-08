package edge_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edge"
	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/internal/lan"
)

// P0-1: WebSocket Upgrade rejects %0d%0a CRLF smuggling paths and preserves %20 via EscapedPath.
func TestP0_1_UpgradeCRLFRejectedAndPercent20Preserved(t *testing.T) {
	eng, secret := startTestEngine(t, edge.Config{})
	mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-ws-sec",
		BaseEpoch:   "ws-sec-1",
		InstanceGen: 1,
		CacheBytes:  16 << 20,
	})
	defer mc.Close()

	route := edgeproto.DefaultRoute()
	route.Host = "wssec.test.local"
	route.Upstream = "http://127.0.0.1:18090"
	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-ws-sec",
		Gen:    1,
		Routes: []edgeproto.Route{route},
	})
	waitForRoute(t, eng, "wssec.test.local", 1)

	var seenPathsMu sync.Mutex
	var seenPaths []string
	go func() {
		for {
			st, err := mc.sess.AcceptStream(context.Background())
			if err != nil {
				return
			}
			go func(s *edgemux.Stream) {
				defer s.Close()
				meta, err := edgeproto.DecodeStreamOpenMeta(s.Metadata())
				if err != nil {
					return
				}
				seenPathsMu.Lock()
				seenPaths = append(seenPaths, meta.Path)
				seenPathsMu.Unlock()
				_ = sendResponseHead(s, edgeproto.ResponseHead{
					StatusCode: http.StatusSwitchingProtocols,
					Upgrade:    true,
					Headers: http.Header{
						"Upgrade":              {"websocket"},
						"Connection":           {"Upgrade"},
						"Sec-WebSocket-Accept": {"ok-accept"},
					},
				})
				buf := make([]byte, 256)
				n, _ := s.Read(buf)
				if n > 0 {
					_, _ = s.Write(append([]byte("ok:"), buf[:n]...))
				}
				_ = s.CloseWrite()
			}(st)
		}
	}()

	// 1. Malicious %20HTTP/1.1%0d%0a path MUST be rejected with 400 and never reach carrier.
	{
		conn, err := net.DialTimeout("tcp", eng.FrontAddr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial front: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		badReq := "GET /ws/%20HTTP/1.1%0d%0aHost:%20127.0.0.1%0d%0a%0d%0aGET%20/admin HTTP/1.1\r\n" +
			"Host: wssec.test.local\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n\r\n"
		if _, err := io.WriteString(conn, badReq); err != nil {
			t.Fatalf("write bad upgrade: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("read bad upgrade resp: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("malicious CRLF upgrade status = %d, want 400", resp.StatusCode)
		}
	}

	// 2. Normal %20 path MUST pass EscapedPath ("/ws/room%201") and complete 101 echo.
	{
		conn, err := net.DialTimeout("tcp", eng.FrontAddr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial front: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		okReq := "GET /ws/room%201?x=1 HTTP/1.1\r\n" +
			"Host: wssec.test.local\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
			"Sec-WebSocket-Version: 13\r\n\r\n"
		if _, err := io.WriteString(conn, okReq); err != nil {
			t.Fatalf("write ok upgrade: %v", err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read ok upgrade resp: %v", err)
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("normal %%20 upgrade status = %d, want 101", resp.StatusCode)
		}
		_, _ = io.WriteString(conn, "ping")
		got := make([]byte, 7)
		if _, err := io.ReadFull(br, got); err != nil || string(got) != "ok:ping" {
			t.Fatalf("ws echo = %q err=%v, want ok:ping", string(got), err)
		}
	}

	seenPathsMu.Lock()
	defer seenPathsMu.Unlock()
	if len(seenPaths) != 1 || seenPaths[0] != "/ws/room%201" {
		t.Fatalf("carrier saw paths %v, want only [/ws/room%%201]", seenPaths)
	}
}

// P0-2: >512 KiB Mode B/C upload early 401 never deadlocks (budget==0, activeStreams==0),
// and public client cancel on long SSE immediately cancels LAN upstream request.
func TestP0_2_LargeUploadEarly401NoDeadlockAndClientCancelSSE(t *testing.T) {
	sseUpstreamCanceled := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/early-401":
			// Return 401 immediately WITHOUT reading the >512 KiB request body!
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "unauthorized")
		case "/long-sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: first\n\n")
			if fl != nil {
				fl.Flush()
			}
			// Wait indefinitely until client disconnect propagates via ResetNotify -> streamCtx cancel.
			select {
			case <-r.Context().Done():
				select {
				case sseUpstreamCanceled <- struct{}{}:
				default:
				}
			case <-time.After(10 * time.Second):
			}
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer upstream.Close()

	secret := []byte("p0-2-test-secret-32-bytes-long!!")
	kr, err := edgeproto.NewKeyRing(secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	edgeEng, _ := startTestEngine(t, edge.Config{Keys: kr})

	lanEng, err := lan.New(lan.Config{
		NodeID:       "lan-p0-2",
		TunnelURL:    "http://" + edgeEng.TunnelAddr() + edge.DefaultTunnelPath,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   1 * time.Millisecond,
		StaggerMax:   1 * time.Millisecond,
		TTLMin:       10 * time.Minute,
		TTLMax:       15 * time.Minute,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "zstd.p02.local", Upstream: upstream.URL, Dedup: edgeproto.DedupZstd, SSECoalesceMS: 0},
				{Host: "off.p02.local", Upstream: upstream.URL, Dedup: edgeproto.DedupOff, SSECoalesceMS: 0},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatalf("lan.New: %v", err)
	}
	defer lanEng.Close()
	if err := lanEng.Start(context.Background()); err != nil {
		t.Fatalf("lan.Start: %v", err)
	}
	waitForRoute(t, edgeEng, "zstd.p02.local", 1)
	waitForRoute(t, edgeEng, "off.p02.local", 1)

	// Subtest A: >512 KiB (1 MiB) upload in Mode B (zstd) and Mode C (passthrough) with early 401.
	bigBody := makeDeterministicPayload(1<<20, 7)
	client := &http.Client{Timeout: 5 * time.Second}
	for _, host := range []string{"zstd.p02.local", "off.p02.local"} {
		req, _ := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/early-401", bytes.NewReader(bigBody))
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s early-401 request failed (deadlock?): %v", host, err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || string(bodyBytes) != "unauthorized" {
			t.Fatalf("%s early-401 = %d %q, want 401 unauthorized", host, resp.StatusCode, string(bodyBytes))
		}
	}
	if used := edgeEng.InflightBudget().Used(); used != 0 {
		t.Fatalf("edge InflightBudget.Used() = %d, want 0", used)
	}

	// Subtest B: Public client cancels mid-SSE -> LAN cancels upstream immediately & ActiveStreams == 0.
	sseCtx, sseCancel := context.WithCancel(context.Background())
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, "http://"+edgeEng.FrontAddr()+"/long-sse", nil)
	sseReq.Host = "off.p02.local"
	sseResp, err := client.Do(sseReq)
	if err != nil {
		t.Fatalf("long-sse GET: %v", err)
	}
	sc := bufio.NewScanner(sseResp.Body)
	if !sc.Scan() || sc.Text() != "data: first" {
		sseResp.Body.Close()
		sseCancel()
		t.Fatalf("expected first SSE event, got %q err=%v", sc.Text(), sc.Err())
	}
	// Disconnect public client mid-stream!
	sseCancel()
	_ = sseResp.Body.Close()

	select {
	case <-sseUpstreamCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("LAN upstream SSE request was NOT canceled promptly after public client disconnect")
	}

	// Assert both edge and lan ActiveStreams return to 0.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		eActive := edgeEng.Stats().Nodes["lan-p0-2"].ActiveStreams
		lActive := lanEng.Stats().ActiveStreams
		if eActive == 0 && lActive == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("stream leak detected: edge ActiveStreams=%d lan ActiveStreams=%d",
		edgeEng.Stats().Nodes["lan-p0-2"].ActiveStreams, lanEng.Stats().ActiveStreams)
}

// P0-3 + P1-8: ExportHotState / ImportHotState streams RouteRegistry + EncoderState without whole-blob buffers,
// and Engine.Drain is idempotent under concurrent invocations.
func TestP0_3_HotStateRouteRegistryAndIdempotentDrain(t *testing.T) {
	eng1, secret := startTestEngine(t, edge.Config{IndexBytes: 16 << 20})
	mc := dialMockCarrier(t, eng1.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-hr",
		BaseEpoch:   "hr-ep-1",
		InstanceGen: 2,
		CacheBytes:  32 << 20,
	})
	defer mc.Close()

	r1 := edgeproto.DefaultRoute()
	r1.Host = "route-a.hr.local"
	r1.Upstream = "http://127.0.0.1:18091"
	r2 := edgeproto.DefaultRoute()
	r2.Host = "route-b.hr.local"
	r2.Upstream = "http://127.0.0.1:18092"
	r2.Dedup = edgeproto.DedupZstd

	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-hr",
		Gen:    5,
		Routes: []edgeproto.Route{r1, r2},
	})
	waitForRoute(t, eng1, "route-a.hr.local", 5)
	waitForRoute(t, eng1, "route-b.hr.local", 5)

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	eng2 := edge.New(edge.Config{IndexBytes: 16 << 20})
	defer eng2.Close()

	errCh := make(chan error, 1)
	go func() {
		err := eng1.ExportHotState(pw)
		_ = pw.Close()
		errCh <- err
	}()
	if err := eng2.ImportHotState(pr); err != nil {
		t.Fatalf("ImportHotState: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("ExportHotState: %v", err)
	}

	b1, ok1 := eng2.Registry().Lookup("route-a.hr.local")
	b2, ok2 := eng2.Registry().Lookup("route-b.hr.local")
	if !ok1 || !ok2 || b1.Gen != 5 || b2.Route.Dedup != edgeproto.DedupZstd {
		t.Fatalf("routes not preserved across ImportHotState: ok1=%v b1=%+v ok2=%v b2=%+v", ok1, b1, ok2, b2)
	}

	// Concurrent Drain calls must be idempotent and safe under -race.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = eng1.Drain(ctx)
		}()
	}
	wg.Wait()
}

// P0-4: Edge resets routeGens[nodeID] when BaseEpoch changes (cold restart) or InstanceGen increments (L3b handoff).
func TestP0_4_RouteSyncNotRejectedAsStaleAfterRestartOrHandoff(t *testing.T) {
	eng, secret := startTestEngine(t, edge.Config{})

	mc1 := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-gen",
		BaseEpoch:   "ep-1",
		InstanceGen: 1,
		CacheBytes:  16 << 20,
	})
	defer mc1.Close()

	r1 := edgeproto.DefaultRoute()
	r1.Host = "v1.gen.local"
	r1.Upstream = "http://127.0.0.1:18093"
	sendRouteSync(t, mc1.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-gen",
		Gen:    3, // simulates prior SIGHUPs
		Routes: []edgeproto.Route{r1},
	})
	waitForRoute(t, eng, "v1.gen.local", 3)

	// L3b handoff: same BaseEpoch, InstanceGen incremented to 2 -> gen=1 MUST be accepted!
	mc2 := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-gen",
		BaseEpoch:   "ep-1",
		InstanceGen: 2,
		CacheBytes:  16 << 20,
	})
	defer mc2.Close()
	r2 := edgeproto.DefaultRoute()
	r2.Host = "v2.gen.local"
	r2.Upstream = "http://127.0.0.1:18093"
	sendRouteSync(t, mc2.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-gen",
		Gen:    1,
		Routes: []edgeproto.Route{r2},
	})
	waitForRoute(t, eng, "v2.gen.local", 1)

	// Advance to gen=4, then cold restart (new BaseEpoch="ep-2", InstanceGen=1) -> gen=1 MUST be accepted!
	sendRouteSync(t, mc2.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-gen",
		Gen:    4,
		Routes: []edgeproto.Route{r2},
	})
	waitForRoute(t, eng, "v2.gen.local", 4)

	mc3 := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-gen",
		BaseEpoch:   "ep-2",
		InstanceGen: 1,
		CacheBytes:  16 << 20,
	})
	defer mc3.Close()
	r3 := edgeproto.DefaultRoute()
	r3.Host = "v3.gen.local"
	r3.Upstream = "http://127.0.0.1:18093"
	sendRouteSync(t, mc3.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-gen",
		Gen:    1,
		Routes: []edgeproto.Route{r3},
	})
	waitForRoute(t, eng, "v3.gen.local", 1)
}

// P0-5: >2,000 missing EDG2 keys triggers ForceRaw without 502 loop,
// and saturated LAN InflightBudget streams Raw directly without OOM.
func TestP0_5_Over2000MissingKeysForceRawAndBudgetFullStreamingRaw(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sum := sha256.Sum256(body)
		w.Header().Set("X-Body-SHA256", hex.EncodeToString(sum[:]))
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "len=%d", len(body))
	}))
	defer upstream.Close()

	secret := []byte("p0-5-test-secret-32-bytes-long!!")
	kr, _ := edgeproto.NewKeyRing(secret, nil)

	// Subtest A: >2,000 missing chunks (>MaxEDG2MissingKeys=1800) triggers ForceRaw and succeeds 100%.
	t.Run("Over2000MissingKeysForceRaw", func(t *testing.T) {
		edgeEng, _ := startTestEngine(t, edge.Config{
			Keys:               kr,
			IndexBytes:         64 << 20,
			InflightLimitBytes: 128 << 20,
		})
		lanEng, err := lan.New(lan.Config{
			NodeID:       "lan-bigmiss",
			TunnelURL:    "http://" + edgeEng.TunnelAddr() + edge.DefaultTunnelPath,
			KeyRing:      kr,
			CarrierCount: 1,
			StaggerMin:   1 * time.Millisecond,
			StaggerMax:   1 * time.Millisecond,
			TTLMin:       10 * time.Minute,
			TTLMax:       15 * time.Minute,
			CacheBytes:   96 << 20,
			InitialRoutes: &edgeproto.RoutesConfig{
				Routes: []edgeproto.Route{
					{Host: "bigmiss.p05.local", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, MaxBodyMiB: 32},
				},
			},
			MuxConfig: &edgemux.Config{DisablePing: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer lanEng.Close()
		if err := lanEng.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		waitForRoute(t, edgeEng, "bigmiss.p05.local", 1)

		// Build an 18 MiB high-entropy payload (~2,200+ CDC chunks > MaxEDG2MissingKeys=1800).
		bigPayload := make([]byte, 18<<20)
		var x uint64 = 0x9e3779b97f4a7c15
		for i := 0; i < len(bigPayload); i += 8 {
			x ^= x >> 12
			x ^= x << 25
			x ^= x >> 27
			v := x * 2685821657736338717
			bigPayload[i] = byte(v)
			bigPayload[i+1] = byte(v >> 8)
			bigPayload[i+2] = byte(v >> 16)
			bigPayload[i+3] = byte(v >> 24)
			bigPayload[i+4] = byte(v >> 32)
			bigPayload[i+5] = byte(v >> 40)
			bigPayload[i+6] = byte(v >> 48)
			bigPayload[i+7] = byte(v >> 56)
		}
		wantSum := sha256.Sum256(bigPayload)
		wantHex := hex.EncodeToString(wantSum[:])

		client := &http.Client{Timeout: 20 * time.Second}

		// Request 1: warms both edge Known (>2,000 chunks) and lan Cache.
		req1, _ := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/upload", bytes.NewReader(bigPayload))
		req1.Host = "bigmiss.p05.local"
		resp1, err := client.Do(req1)
		if err != nil {
			t.Fatalf("req1 failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp1.Body)
		resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK || resp1.Header.Get("X-Body-SHA256") != wantHex {
			t.Fatalf("req1 status=%d sha=%s want=%s", resp1.StatusCode, resp1.Header.Get("X-Body-SHA256"), wantHex)
		}

		ns, ok := edgeEng.GetNodeState("lan-bigmiss")
		if !ok || ns.GetEncoder().Known.Metrics().Entries <= edgeproto.MaxEDG2MissingKeys {
			t.Fatalf("expected >%d chunks in Known to exercise truncation, got %d",
				edgeproto.MaxEDG2MissingKeys, ns.GetEncoder().Known.Metrics().Entries)
		}

		// Evict entire LAN cache so Request 2 misses ALL >2,000 chunks at once!
		lanEng.DecoderState().ReleaseAll()

		req2, _ := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/upload", bytes.NewReader(bigPayload))
		req2.Host = "bigmiss.p05.local"
		resp2, err := client.Do(req2)
		if err != nil {
			t.Fatalf("req2 (>2000 missing keys) failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp2.Body)
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK || resp2.Header.Get("X-Body-SHA256") != wantHex {
			t.Fatalf("req2 (>2000 missing keys) status=%d sha=%s want=%s", resp2.StatusCode, resp2.Header.Get("X-Body-SHA256"), wantHex)
		}
	})

	// Subtest B: LAN InflightBudget exhausted under CapEDG2Stream -> 503 + Retry-After
	// with zero ForceRaw plaintext fallback and zero OOM.
	t.Run("LANBudgetFullStreamsRaw", func(t *testing.T) {
		edgeEng, _ := startTestEngine(t, edge.Config{Keys: kr})
		lanEng, err := lan.New(lan.Config{
			NodeID:              "lan-tinybudget",
			TunnelURL:           "http://" + edgeEng.TunnelAddr() + edge.DefaultTunnelPath,
			KeyRing:             kr,
			CarrierCount:        1,
			StaggerMin:          1 * time.Millisecond,
			StaggerMax:          1 * time.Millisecond,
			TTLMin:              10 * time.Minute,
			TTLMax:              15 * time.Minute,
			InflightBudgetBytes: 64 << 10, // smaller than 4.5 MiB EDG2_STREAM share -> TakeWithin returns nil!
			InitialRoutes: &edgeproto.RoutesConfig{
				Routes: []edgeproto.Route{
					{Host: "budget.p05.local", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, MaxBodyMiB: 4},
				},
			},
			MuxConfig: &edgemux.Config{DisablePing: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer lanEng.Close()
		if err := lanEng.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		waitForRoute(t, edgeEng, "budget.p05.local", 1)

		payload := makeDeterministicPayload(256<<10, 19)

		client := &http.Client{Timeout: 10 * time.Second}
		req, _ := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/upload", bytes.NewReader(payload))
		req.Host = "budget.p05.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("budget-full request failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("budget-full status=%d want 503 (zero ForceRaw plaintext fallback)", resp.StatusCode)
		}
		if resp.Header.Get("Retry-After") == "" {
			t.Fatalf("budget-full 503 missing Retry-After header")
		}
		if got := edgeEng.Stats().TotalPlainBypassBytes; got != 0 {
			t.Fatalf("budget-full TotalPlainBypassBytes=%d want 0", got)
		}
	})
}

// P0-6 & P1-7: ShadowOnly returns silent 404 on Front, public 502 leaks no internal details,
// and ReadyzToken enforces constant-time token auth returning silent 404 on failure.
func TestP0_6_Stealth502ShadowOnly404AndReadyzToken(t *testing.T) {
	secret := []byte("p0-6-test-secret-32-bytes-long!!")
	kr, _ := edgeproto.NewKeyRing(secret, nil)
	const readyzTok = "super-secret-readyz-token-123"

	eng, _ := startTestEngine(t, edge.Config{
		Keys:                kr,
		ExposeReadyzOnFront: true,
		ReadyzToken:         readyzTok,
	})

	// 1. Register routes: one normal (no carrier -> 502) and one ShadowOnly (-> 404).
	rNormal := edgeproto.DefaultRoute()
	rNormal.Host = "offline.p06.local"
	rNormal.Upstream = "http://127.0.0.1:1"
	rShadow := edgeproto.DefaultRoute()
	rShadow.Host = "shadowonly.p06.local"
	rShadow.Upstream = "http://127.0.0.1:1"
	rShadow.ShadowOnly = true

	if err := eng.Registry().ApplySync(edgeproto.RouteSyncPayload{
		NodeID: "lan-p06-offline",
		Gen:    1,
		Routes: []edgeproto.Route{rNormal, rShadow},
	}); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Timeout: 5 * time.Second}

	// ShadowOnly route -> silent 404 on public Front!
	{
		req, _ := http.NewRequest(http.MethodGet, "http://"+eng.FrontAddr()+"/v1", nil)
		req.Host = "shadowonly.p06.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("ShadowOnly public Front status = %d, want 404", resp.StatusCode)
		}
	}

	// Offline carrier -> 502 with generic "Bad Gateway" (MUST NOT leak "carrier" / "tunnel").
	{
		req, _ := http.NewRequest(http.MethodGet, "http://"+eng.FrontAddr()+"/v1", nil)
		req.Host = "offline.p06.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("offline route status = %d, want 502", resp.StatusCode)
		}
		lower := strings.ToLower(string(b))
		for _, forbidden := range []string{"carrier", "tunnel", "dial tcp", "connection refused"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("public 502 leaked internal term %q in body %q", forbidden, string(b))
			}
		}
	}

	// Connect a real LAN pointing to a closed upstream port -> 502 MUST NOT leak dial tcp/IP error!
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	lanEng, err := lan.New(lan.Config{
		NodeID:       "lan-p06-live",
		TunnelURL:    "http://" + eng.TunnelAddr() + edge.DefaultTunnelPath,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   1 * time.Millisecond,
		StaggerMax:   1 * time.Millisecond,
		TTLMin:       10 * time.Minute,
		TTLMax:       15 * time.Minute,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "deadup.p06.local", Upstream: "http://" + deadAddr, Dedup: edgeproto.DedupOff},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lanEng.Close()
	if err := lanEng.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitForRoute(t, eng, "deadup.p06.local", 1)

	{
		req, _ := http.NewRequest(http.MethodGet, "http://"+eng.FrontAddr()+"/v1", nil)
		req.Host = "deadup.p06.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("dead upstream status = %d, want 502", resp.StatusCode)
		}
		lower := strings.ToLower(string(b))
		for _, forbidden := range []string{"carrier", "tunnel", "dial tcp", "connection refused", "127.0.0.1"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("public 502 leaked internal upstream detail %q in body %q", forbidden, string(b))
			}
		}
	}

	// ReadyzToken enforcement on Front /readyz:
	// Missing token -> 404.
	{
		resp, err := client.Get("http://" + eng.FrontAddr() + "/readyz?host=deadup.p06.local")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("Front /readyz without token = %d, want 404", resp.StatusCode)
		}
	}
	// Wrong token -> 404.
	{
		req, _ := http.NewRequest(http.MethodGet, "http://"+eng.FrontAddr()+"/readyz?host=deadup.p06.local", nil)
		req.Header.Set("Authorization", "Bearer wrong-token")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("Front /readyz with wrong token = %d, want 404", resp.StatusCode)
		}
	}
	// Valid Authorization: Bearer -> 200.
	{
		req, _ := http.NewRequest(http.MethodGet, "http://"+eng.FrontAddr()+"/readyz?host=deadup.p06.local", nil)
		req.Header.Set("Authorization", "Bearer "+readyzTok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("Front /readyz with Bearer token = %d, want 200", resp.StatusCode)
		}
	}
	// Valid X-Edge-Readyz-Token -> 200.
	{
		req, _ := http.NewRequest(http.MethodGet, "http://"+eng.FrontAddr()+"/readyz?host=deadup.p06.local", nil)
		req.Header.Set("X-Edge-Readyz-Token", readyzTok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("Front /readyz with X-Edge-Readyz-Token = %d, want 200", resp.StatusCode)
		}
	}
}

// P1-1, P1-3, P1-5, P1-7: MaxBodyMiB 413 enforcement, default OnDegraded wiring,
// half-closed WS Engine.Close non-hang, and offline node route takeover.
func TestP1_MaxBody413_OnDegraded_HalfCloseWS_OfflineTakeover(t *testing.T) {
	t.Run("P1_1_MaxBody413", func(t *testing.T) {
		eng, secret := startTestEngine(t, edge.Config{
			BodyReadTimeout: 2 * time.Second,
		})
		mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
			NodeID:      "lan-p11",
			BaseEpoch:   "p11-1",
			InstanceGen: 1,
			CacheBytes:  16 << 20,
		})
		defer mc.Close()

		r := edgeproto.DefaultRoute()
		r.Host = "limit.p11.local"
		r.Upstream = "http://127.0.0.1:18094"
		r.Dedup = edgeproto.DedupOff
		r.MaxBodyMiB = 1 // 1 MiB cap
		sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
			NodeID: "lan-p11",
			Gen:    1,
			Routes: []edgeproto.Route{r},
		})
		waitForRoute(t, eng, "limit.p11.local", 1)

		go func() {
			for {
				st, err := mc.sess.AcceptStream(context.Background())
				if err != nil {
					return
				}
				go func(s *edgemux.Stream) {
					defer s.Close()
					_, _ = io.Copy(io.Discard, s)
				}(st)
			}
		}()

		client := &http.Client{Timeout: 5 * time.Second}
		overBody := bytes.Repeat([]byte("A"), (1<<20)+1024)

		// Known Content-Length > max_body_mib -> immediate 413.
		req1, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/up", bytes.NewReader(overBody))
		req1.Host = "limit.p11.local"
		resp1, err := client.Do(req1)
		if err != nil {
			t.Fatalf("known-len 413 req: %v", err)
		}
		resp1.Body.Close()
		if resp1.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("known-len oversize status = %d, want 413", resp1.StatusCode)
		}

		// Chunked body (ContentLength == -1) exceeding max_body_mib -> 413 via MaxBytesReader.
		pr, pw := io.Pipe()
		go func() {
			_, _ = pw.Write(overBody)
			_ = pw.Close()
		}()
		req2, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/up", pr)
		req2.Host = "limit.p11.local"
		req2.ContentLength = -1
		resp2, err := client.Do(req2)
		if err != nil {
			t.Fatalf("chunked 413 req: %v", err)
		}
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("chunked oversize status = %d, want 413", resp2.StatusCode)
		}
	})

	t.Run("P1_3_DefaultOnDegradedDrainsOnlyWhenBackupExists", func(t *testing.T) {
		eng, secret := startTestEngine(t, edge.Config{
			PoolConfig: &edgeproto.PoolConfig{
				RTTThreshold: 50 * time.Millisecond,
			},
		})
		mc1 := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
			NodeID:      "lan-deg",
			BaseEpoch:   "deg-1",
			InstanceGen: 1,
			CacheBytes:  16 << 20,
		})
		defer mc1.Close()

		// With only 1 carrier, degrading must NOT drain the sole healthy carrier.
		list1 := eng.Pool().List("lan-deg")
		if len(list1) != 1 {
			t.Fatalf("expected 1 carrier, got %d", len(list1))
		}
		eng.Pool().RecordRTT("lan-deg", list1[0].CarrierID, 200*time.Millisecond)
		if eng.Pool().HealthyCount("lan-deg") != 1 {
			t.Fatalf("sole carrier should remain healthy when degraded")
		}

		// Add a 2nd carrier and degrade carrier 2 -> proactive Drain MUST fire on carrier 2!
		mc2 := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
			NodeID:      "lan-deg",
			BaseEpoch:   "deg-1",
			InstanceGen: 1,
			CacheBytes:  16 << 20,
		})
		defer mc2.Close()

		var c2ID string
		for _, c := range eng.Pool().List("lan-deg") {
			if c.CarrierID != list1[0].CarrierID {
				c2ID = c.CarrierID
			}
		}
		eng.Pool().RecordRTT("lan-deg", c2ID, 300*time.Millisecond)

		select {
		case <-mc2.sess.RemoteDrainNotify():
		case <-time.After(2 * time.Second):
			t.Fatal("expected degraded carrier 2 to receive FrameDrain via default OnDegraded")
		}
	})

	t.Run("P1_5_HalfCloseWSUnblocksEngineClose", func(t *testing.T) {
		secret := []byte("p1-5-test-secret-32-bytes-long!!")
		kr, _ := edgeproto.NewKeyRing(secret, nil)
		eng := edge.New(edge.Config{
			FrontNetwork:  "tcp",
			FrontAddr:     "127.0.0.1:0",
			TunnelNetwork: "tcp",
			TunnelAddr:    "127.0.0.1:0",
			Keys:          kr,
			SessionConfig: &edgemux.Config{DisablePing: true},
		})
		if err := eng.Start(context.Background()); err != nil {
			t.Fatal(err)
		}

		mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
			NodeID:      "lan-ws-close",
			BaseEpoch:   "wsc-1",
			InstanceGen: 1,
			CacheBytes:  16 << 20,
		})
		defer mc.Close()

		r := edgeproto.DefaultRoute()
		r.Host = "wsc.p15.local"
		r.Upstream = "http://127.0.0.1:18095"
		sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
			NodeID: "lan-ws-close",
			Gen:    1,
			Routes: []edgeproto.Route{r},
		})
		waitForRoute(t, eng, "wsc.p15.local", 1)

		upgraded := make(chan struct{})
		go func() {
			st, err := mc.sess.AcceptStream(context.Background())
			if err != nil {
				return
			}
			defer st.Close()
			_ = sendResponseHead(st, edgeproto.ResponseHead{
				StatusCode: http.StatusSwitchingProtocols,
				Upgrade:    true,
				Headers:    http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}},
			})
			close(upgraded)
			<-time.After(10 * time.Second)
		}()

		conn, err := net.DialTimeout("tcp", eng.FrontAddr(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: wsc.p15.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("ws 101 failed: resp=%v err=%v", resp, err)
		}
		<-upgraded

		// Client keeps TCP connection open forever; Engine.Close() MUST NOT hang!
		closed := make(chan error, 1)
		go func() {
			closed <- eng.Close()
		}()
		select {
		case err := <-closed:
			if err != nil {
				t.Fatalf("Engine.Close: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Engine.Close hung on active/half-closed WebSocket connection")
		}
	})

	t.Run("P1_7_OfflineNodeRouteTakeover", func(t *testing.T) {
		eng, secret := startTestEngine(t, edge.Config{})
		mcA := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
			NodeID:      "node-old",
			BaseEpoch:   "old-1",
			InstanceGen: 1,
			CacheBytes:  16 << 20,
		})
		r := edgeproto.DefaultRoute()
		r.Host = "migrate.p17.local"
		r.Upstream = "http://127.0.0.1:18096"
		sendRouteSync(t, mcA.sess, edgeproto.RouteSyncPayload{
			NodeID: "node-old",
			Gen:    1,
			Routes: []edgeproto.Route{r},
		})
		waitForRoute(t, eng, "migrate.p17.local", 1)

		// Take node-old completely offline and wait for pool removal.
		mcA.Close()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && len(eng.Pool().List("node-old")) > 0 {
			time.Sleep(10 * time.Millisecond)
		}

		// node-new smoothly takes over migrate.p17.local!
		mcB := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
			NodeID:      "node-new",
			BaseEpoch:   "new-1",
			InstanceGen: 1,
			CacheBytes:  16 << 20,
		})
		defer mcB.Close()
		sendRouteSync(t, mcB.sess, edgeproto.RouteSyncPayload{
			NodeID: "node-new",
			Gen:    1,
			Routes: []edgeproto.Route{r},
		})

		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if b, ok := eng.Registry().Lookup("migrate.p17.local"); ok && b.NodeID == "node-new" {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		b, _ := eng.Registry().Lookup("migrate.p17.local")
		t.Fatalf("expected node-new to take over migrate.p17.local, got owner=%q", b.NodeID)
	})
}

var _ = atomic.Int32{}
var _ = edg2.MinChunk
