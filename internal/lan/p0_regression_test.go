package lan

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
)

// P0-1 & P2-6: Upgrade uses standard http.Request.Write (zero CRLF smuggling),
// preserves %20 via EscapedPath, and joins upstream path prefixes cleanly.
func TestP0_1_P2_6_UpgradeReqWriteNoSmugglingAndPathPrefix(t *testing.T) {
	kr := mustKeyRing(t)
	edge := newMockEdgeServer(t, kr)

	var mu sync.Mutex
	var gotHTTPURI string
	var gotWSURI string
	var smuggledHits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "smuggled") {
			smuggledHits.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			mu.Lock()
			gotWSURI = r.RequestURI
			mu.Unlock()
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, brw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = brw.Flush()
			buf := make([]byte, 64)
			n, _ := brw.Read(buf)
			if n > 0 {
				_, _ = brw.Write(append([]byte("ws:"), buf[:n]...))
				_ = brw.Flush()
			}
			return
		}
		mu.Lock()
		gotHTTPURI = r.RequestURI
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, r.RequestURI)
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:       "lan-prefix",
		TunnelURL:    edge.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   1 * time.Millisecond,
		StaggerMax:   1 * time.Millisecond,
		TTLMin:       10 * time.Minute,
		TTLMax:       15 * time.Minute,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				// Upstream with a non-root path prefix (P2-6).
				{Host: "prefix.example.com", Upstream: upstream.URL + "/api", Dedup: edgeproto.DedupOff},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	s := edge.waitSessions(1, 3*time.Second)[0]
	edge.waitRouteGen(1, 2*time.Second)

	// 1. Standard HTTP request with %20 + upstream /api prefix.
	{
		meta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
			Method:    http.MethodGet,
			Host:      "prefix.example.com",
			Path:      "/v1/hello%20world",
			RawQuery:  "k=v",
			DedupMode: edgeproto.DedupOff,
		})
		st, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta})
		if err != nil {
			t.Fatal(err)
		}
		_ = st.CloseWrite()
		head := recvResponseHead(t, ctx, st)
		if head.StatusCode != http.StatusOK {
			t.Fatalf("prefix HTTP status = %d err=%s", head.StatusCode, head.Error)
		}
		_, _ = io.ReadAll(st)
		mu.Lock()
		uri := gotHTTPURI
		mu.Unlock()
		if uri != "/api/v1/hello%20world?k=v" {
			t.Fatalf("upstream HTTP RequestURI = %q, want /api/v1/hello%%20world?k=v", uri)
		}
	}

	// 2. Malicious Upgrade with %0d%0a MUST be rejected with 400 and cause 0 smuggled requests.
	{
		meta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
			Method:  http.MethodGet,
			Host:    "prefix.example.com",
			Path:    "/ws/%20HTTP/1.1%0d%0aHost:%20127.0.0.1%0d%0a%0d%0aGET%20/smuggled",
			Upgrade: "websocket",
		})
		st, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Flags: edgemux.FlagUpgrade, Metadata: meta})
		if err != nil {
			t.Fatal(err)
		}
		head := recvResponseHead(t, ctx, st)
		if head.StatusCode != http.StatusBadRequest {
			t.Fatalf("malicious CRLF upgrade status = %d, want 400", head.StatusCode)
		}
		_ = st.Close()
		if smuggledHits.Load() != 0 {
			t.Fatalf("smuggled request reached upstream (%d hits)", smuggledHits.Load())
		}
	}

	// 3. Normal %20 WebSocket Upgrade with /api prefix -> 101 + full-duplex echo + preserved %20!
	{
		meta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
			Method:   http.MethodGet,
			Host:     "prefix.example.com",
			Path:     "/ws/room%201",
			RawQuery: "tok=1",
			Upgrade:  "websocket",
			Headers: http.Header{
				"Upgrade":    {"websocket"},
				"Connection": {"Upgrade"},
			},
		})
		st, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Flags: edgemux.FlagUpgrade, Metadata: meta})
		if err != nil {
			t.Fatal(err)
		}
		head := recvResponseHead(t, ctx, st)
		if head.StatusCode != http.StatusSwitchingProtocols || !head.Upgrade {
			t.Fatalf("ws %%20 upgrade status = %d err=%s, want 101", head.StatusCode, head.Error)
		}
		_, _ = io.WriteString(st, "hi")
		_ = st.CloseWrite()
		got, _ := io.ReadAll(st)
		if string(got) != "ws:hi" {
			t.Fatalf("ws echo = %q, want ws:hi", string(got))
		}
		mu.Lock()
		wsURI := gotWSURI
		mu.Unlock()
		if wsURI != "/api/ws/room%201?tok=1" {
			t.Fatalf("upstream WS RequestURI = %q, want /api/ws/room%%201?tok=1", wsURI)
		}
	}
}

// P0-3: Receiving FrameDrain (RemoteDrainNotify) triggers 0ms Make-Before-Break dial
// while an active long SSE stream on the draining carrier finishes with 0 truncation.
func TestP0_3_RemoteDrainNotifyZeroBackoffMBBAndLongSSE(t *testing.T) {
	kr := mustKeyRing(t)
	edge := newMockEdgeServer(t, kr)

	sseStarted := make(chan struct{})
	sseRelease := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: part-1\n\n")
		if fl != nil {
			fl.Flush()
		}
		close(sseStarted)
		<-sseRelease
		_, _ = io.WriteString(w, "data: part-2\n\n")
		if fl != nil {
			fl.Flush()
		}
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:       "lan-rdrain",
		TunnelURL:    edge.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   1 * time.Millisecond,
		StaggerMax:   1 * time.Millisecond,
		TTLMin:       30 * time.Minute,
		TTLMax:       45 * time.Minute,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "rdrain.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupOff, SSECoalesceMS: 0},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	s1 := edge.waitSessions(1, 3*time.Second)[0]
	edge.waitRouteGen(1, 2*time.Second)

	// Start long SSE stream on s1 so s1 cannot close until sseRelease is closed.
	meta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodGet,
		Host:      "rdrain.example.com",
		Path:      "/sse",
		DedupMode: edgeproto.DedupOff,
	})
	st, err := s1.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.CloseWrite()
	head := recvResponseHead(t, ctx, st)
	if head.StatusCode != http.StatusOK {
		t.Fatalf("sse head status=%d", head.StatusCode)
	}
	<-sseStarted

	// Send FrameDrain from edge -> LAN MUST dial replacement Carrier immediately (not stuck for 30m TTL!).
	t0 := time.Now()
	if err := s1.sess.SendControl(edgemux.FrameDrain, nil); err != nil {
		t.Fatalf("SendControl(FrameDrain): %v", err)
	}
	s2 := edge.waitSessions(1, 2*time.Second)[0]
	if elapsed := time.Since(t0); elapsed > 1*time.Second {
		t.Fatalf("replacement carrier took %v after FrameDrain, expected immediate 0ms MBB", elapsed)
	}
	_ = s2

	// Unblock long SSE on draining carrier s1 -> must complete 100% intact.
	close(sseRelease)
	data, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("read draining SSE: %v", err)
	}
	if want := "data: part-1\n\ndata: part-2\n\n"; string(data) != want {
		t.Fatalf("draining SSE truncated: got %q, want %q", string(data), want)
	}
}

// P0-4: Same-socket L3b handoff (identical handoff_sock & admin_sock) preserves RouteGen,
// and single-egress outage does NOT hang StartWithHandoff.
func TestP0_4_SameSocketHandoffAndPartialEgressOutage(t *testing.T) {
	kr := mustKeyRing(t)
	edgeA := newMockEdgeServer(t, kr)

	// Allocate a permanently closed port to simulate an unreachable second egress.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadURL := "http://" + deadLn.Addr().String() + "/api/v1/_sync/carrier"
	_ = deadLn.Close()

	dir := t.TempDir()
	handoffSock := filepath.Join(dir, "lan-handoff.sock")
	adminSock := filepath.Join(dir, "lan-admin.sock")

	routesCfg := &edgeproto.RoutesConfig{
		Routes: []edgeproto.Route{
			{Host: "same.handoff.local", Upstream: "http://127.0.0.1:18080", Dedup: edgeproto.DedupEDG2},
		},
	}

	makeCfg := func() Config {
		return Config{
			NodeID:            "lan-same-sock",
			KeyRing:           kr,
			StaggerMin:        1 * time.Millisecond,
			StaggerMax:        1 * time.Millisecond,
			TTLMin:            10 * time.Minute,
			TTLMax:            15 * time.Minute,
			InitialRoutes:     routesCfg,
			HandoffSocketPath: handoffSock,
			AdminSocketPath:   adminSock,
			Egresses: []EgressConfig{
				{Name: "egress-a", TunnelURL: edgeA.url, KeyRing: kr, CarrierCount: 1},
				{Name: "egress-dead", TunnelURL: deadURL, KeyRing: kr, CarrierCount: 1},
			},
			MuxConfig: &edgemux.Config{DisablePing: true},
		}
	}

	oldLan, err := New(makeCfg())
	if err != nil {
		t.Fatalf("New oldLan: %v", err)
	}
	defer oldLan.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := oldLan.Start(ctx); err != nil {
		t.Fatalf("Start oldLan: %v", err)
	}
	_ = edgeA.waitSessions(1, 3*time.Second)
	edgeA.waitRouteGen(1, 2*time.Second)

	// Simulate prior SIGHUP advancing RouteGen to 3.
	if _, err := oldLan.UpdateRoutes(routesCfg); err != nil {
		t.Fatal(err)
	}
	if _, err := oldLan.UpdateRoutes(routesCfg); err != nil {
		t.Fatal(err)
	}
	if got := oldLan.Stats().RouteGen; got != 3 {
		t.Fatalf("oldLan RouteGen = %d, want 3", got)
	}

	// Start newLan with the EXACT SAME config (same handoffSock & adminSock) while egress-dead is offline!
	newLan, err := New(makeCfg())
	if err != nil {
		t.Fatalf("New newLan: %v", err)
	}
	defer newLan.Close()

	t0 := time.Now()
	if err := newLan.StartWithHandoff(ctx, handoffSock); err != nil {
		t.Fatalf("StartWithHandoff with identical handoff_sock/admin_sock failed: %v", err)
	}
	if elapsed := time.Since(t0); elapsed > 6*time.Second {
		t.Fatalf("StartWithHandoff took %v under single-egress outage (expected <= ~2-3s)", elapsed)
	}

	st := newLan.Stats()
	if st.RouteGen < 3 {
		t.Fatalf("newLan did not inherit RouteGen >= 3: got %d", st.RouteGen)
	}
	// Verify newLan bound adminSock cleanly and responds 200 OK on /healthz.
	adminClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", adminSock)
			},
		},
		Timeout: 2 * time.Second,
	}
	resp, err := adminClient.Get("http://unix/healthz")
	if err != nil {
		t.Fatalf("GET newLan admin /healthz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("newLan admin /healthz = %d, want 200", resp.StatusCode)
	}
}

// P1-7: Secondary defense on LAN rejects non-shadow traffic to ShadowOnly routes.
func TestP1_7_ShadowOnlySecondaryDefenseOnLAN(t *testing.T) {
	kr := mustKeyRing(t)
	edge := newMockEdgeServer(t, kr)

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:       "lan-shadowonly",
		TunnelURL:    edge.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   1 * time.Millisecond,
		StaggerMax:   1 * time.Millisecond,
		TTLMin:       10 * time.Minute,
		TTLMax:       15 * time.Minute,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "shonly.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupOff, ShadowOnly: true},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	s := edge.waitSessions(1, 3*time.Second)[0]
	edge.waitRouteGen(1, 2*time.Second)

	meta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodGet,
		Host:      "shonly.example.com",
		Path:      "/secret",
		DedupMode: edgeproto.DedupOff,
		Shadow:    false,
	})
	st, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.CloseWrite()
	head := recvResponseHead(t, ctx, st)
	_ = st.Close()
	if head.StatusCode != http.StatusNotFound {
		t.Fatalf("LAN non-shadow stream on ShadowOnly route status = %d, want 404", head.StatusCode)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("real upstream hit %d times on ShadowOnly route, want 0", upstreamHits.Load())
	}
}

// P1-8: ReloadEgresses refreshes per-egress KeyRing in-place without disconnecting carriers.
func TestP1_8_ReloadEgressesHotKeyRefreshNoDisconnect(t *testing.T) {
	kr1, err := edgeproto.NewKeyRing([]byte("secret-one-0123456789abcdef01234"), nil)
	if err != nil {
		t.Fatal(err)
	}
	edge := newMockEdgeServer(t, kr1)

	eng, err := New(Config{
		NodeID:       "lan-keyhot",
		KeyRing:      kr1,
		StaggerMin:   1 * time.Millisecond,
		StaggerMax:   1 * time.Millisecond,
		TTLMin:       10 * time.Minute,
		TTLMax:       15 * time.Minute,
		Egresses: []EgressConfig{
			{Name: "egress-a", TunnelURL: edge.url, KeyRing: kr1, CarrierCount: 1},
		},
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "keyhot.example.com", Upstream: "http://127.0.0.1:18080", Dedup: edgeproto.DedupOff},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	s1 := edge.waitSessions(1, 3*time.Second)[0]
	edge.waitRouteGen(1, 2*time.Second)

	// Pass a brand new *KeyRing pointer with rotated secret; existing carrier MUST stay up!
	kr2, err := edgeproto.NewKeyRing([]byte("secret-two-fedcba9876543210fedcb"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.ReloadEgresses([]EgressConfig{
		{Name: "egress-a", TunnelURL: edge.url, KeyRing: kr2, CarrierCount: 1},
	}); err != nil {
		t.Fatalf("ReloadEgresses: %v", err)
	}

	time.Sleep(100 * time.Millisecond)
	if s1.sess.Stats().Closed || s1.sess.Stats().Draining {
		t.Fatalf("existing carrier was disconnected/drained on in-place KeyRing refresh!")
	}
	if got := string(kr1.Current()); got != "secret-two-fedcba9876543210fedcb" {
		t.Fatalf("existing KeyRing was not updated in-place via SetKeys: got %q", got)
	}
	if len(edge.sessions) != 1 {
		t.Fatalf("expected still 1 session (no reconnect), got %d", len(edge.sessions))
	}
}

// P1-3: handleZstdStream must cap decompressed bytes at route.MaxBodyMiB to stop zstd bombs.
func TestP1_3_HandleZstdStreamDecompressionBombRejected413(t *testing.T) {
	kr := mustKeyRing(t)
	edge := newMockEdgeServer(t, kr)

	var upstreamBytes atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		upstreamBytes.Add(n)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:       "lan-zstdbomb",
		TunnelURL:    edge.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   1 * time.Millisecond,
		StaggerMax:   1 * time.Millisecond,
		TTLMin:       10 * time.Minute,
		TTLMax:       15 * time.Minute,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{
					Host:       "zstdbomb.example.com",
					Upstream:   upstream.URL,
					Dedup:      edgeproto.DedupZstd,
					MaxBodyMiB: 1, // 1 MiB decompressed cap
				},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatal(err)
	}
	s := edge.waitSessions(1, 3*time.Second)[0]
	edge.waitRouteGen(1, 2*time.Second)

	// Compress 3 MiB of zeros into a tiny zstd payload (< 1 KiB).
	bombPlain := make([]byte, 3<<20)
	bombCompressed := edg2.EncodeZstd(bombPlain)
	if len(bombCompressed) > 16<<10 {
		t.Fatalf("expected tiny compressed bomb, got %d bytes", len(bombCompressed))
	}

	meta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:        http.MethodPost,
		Host:          "zstdbomb.example.com",
		Path:          "/upload",
		ContentLength: int64(len(bombCompressed)),
		DedupMode:     edgeproto.DedupZstd,
	})
	st, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = st.WriteContext(ctx, bombCompressed)
		_ = st.CloseWrite()
	}()

	head := recvResponseHead(t, ctx, st)
	_ = st.Close()
	if head.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("zstd bomb status = %d, want 413 Request Entity Too Large", head.StatusCode)
	}
	if got := upstreamBytes.Load(); got > (1<<20)+(64<<10) {
		t.Fatalf("upstream received %d bytes, expected <= 1 MiB cap", got)
	}
}

var _ = fmt.Sprintf
var _ = bufio.NewReader
