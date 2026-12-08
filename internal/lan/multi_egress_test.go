package lan_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zji996/edgefabric/internal/edge"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/internal/lan"
)

func buildConversationBody(turns int, tail string) []byte {
	var b strings.Builder
	b.WriteString(`{"model":"test-model","messages":[`)
	for i := 0; i < turns; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"role":"user","content":"turn-%04d: deterministic-prefix-block-%04d-abcdefghijklmnopqrstuvwxyz0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"}`, i, i)
	}
	fmt.Fprintf(&b, `,{"role":"user","content":"%s"}]}`, tail)
	return []byte(b.String())
}

func startRealEdge(t *testing.T, kr *edgeproto.KeyRing, shadowSock string) *edge.Engine {
	t.Helper()
	eng := edge.New(edge.Config{
		FrontAddr:           "127.0.0.1:0",
		TunnelAddr:          "127.0.0.1:0",
		ShadowSocket:        shadowSock,
		ExposeReadyzOnFront: true,
		Keys:                kr,
		IndexBytes:          16 << 20,
		RecipeBytes:         4 << 20,
		InflightLimitBytes:  32 << 20,
		HandshakeTimeout:    3 * time.Second,
		EDG2AckTimeout:      5 * time.Second,
		DrainTimeout:        5 * time.Second,
	})
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("edge.Start: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	return eng
}

func waitEdgeReady(t *testing.T, eng *edge.Engine, host string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ready, _, _ := eng.IsReady(host); ready {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	ready, reason, hc := eng.IsReady(host)
	t.Fatalf("edge %s not ready for host=%q within %v: ready=%v reason=%q healthy_carriers=%d",
		eng.FrontAddr(), host, timeout, ready, reason, hc)
}

func checkReadyzHTTP(t *testing.T, frontAddr, host string) (int, bool, int) {
	t.Helper()
	u := "http://" + frontAddr + "/readyz"
	if host != "" {
		u += "?host=" + host
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	defer resp.Body.Close()
	var body struct {
		Ready           bool `json:"ready"`
		HealthyCarriers int  `json:"healthy_carriers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode %s: %v", u, err)
	}
	return resp.StatusCode, body.Ready, body.HealthyCarriers
}

func postThroughEdge(t *testing.T, frontAddr, host, path string, payload []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+frontAddr+path, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = host
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s%s: %v", frontAddr, path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return resp.StatusCode, body
}

// TestEdgeLanEndToEndSingleEgress runs a real edge.Engine against a real lan.Engine
// and verifies:
//   - Multi-turn EDG2 deduplication (turn 2 wire bytes drop dramatically + EDG2_OK early budget release)
//   - Induced missing chunks triggering EDG2_MISSING + unified WriteEDG2RetryFrame/ReadEDG2RetryFrame retransmit
//   - SSE micro-batch coalescing
//   - WebSocket 101 full-duplex bidirectional upgrade
//   - Shadow Sink zero-upstream-request invariant
func TestEdgeLanEndToEndSingleEgress(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	kr, err := edgeproto.NewKeyRing(secret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	var upstreamHits atomic.Int64
	var shadowPathHits atomic.Int64

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.URL.Path == "/shadow-only" {
			shadowPathHits.Add(1)
		}

		// Mode D: WebSocket / HTTP 101 Upgrade echo.
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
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
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Echo: ok\r\n\r\n")
			_ = brw.Flush()
			_, _ = io.Copy(conn, brw)
			return
		}

		// SSE endpoint.
		if r.URL.Path == "/sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			for i := 1; i <= 6; i++ {
				fmt.Fprintf(w, "data: token-%d\n\n", i)
				if fl != nil {
					fl.Flush()
				}
				time.Sleep(5 * time.Millisecond)
			}
			return
		}

		// Standard JSON echo returning SHA-256 of decoded request body.
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(edgeproto.ComputePreEncodeSHA256(body)))
	}))
	defer upstream.Close()

	shadowSock := filepath.Join(t.TempDir(), "shadow.sock")
	edgeEng := startRealEdge(t, kr, shadowSock)

	lanEng, err := lan.New(lan.Config{
		NodeID:       "lan-e2e-1",
		TunnelURL:    "http://" + edgeEng.TunnelAddr() + edge.DefaultTunnelPath,
		KeyRing:      kr,
		CarrierCount: 2,
		StaggerMin:   5 * time.Millisecond,
		StaggerMax:   15 * time.Millisecond,
		TTLMin:       5 * time.Minute,
		TTLMax:       10 * time.Minute,
		CacheBytes:   32 << 20,
		RecipeBytes:  4 << 20,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{
					Host:          "api.example.com",
					Upstream:      upstream.URL,
					Dedup:         edgeproto.DedupEDG2,
					MaxBodyMiB:    16,
					SSECoalesceMS: 10,
				},
			},
		},
		ShadowSSEDuration: 200 * time.Millisecond,
		ShadowSSEInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("lan.New: %v", err)
	}
	defer lanEng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := lanEng.Start(ctx); err != nil {
		t.Fatalf("lan.Start: %v", err)
	}
	if err := lanEng.WaitReady(ctx); err != nil {
		t.Fatalf("lan.WaitReady: %v", err)
	}
	waitEdgeReady(t, edgeEng, "api.example.com", 3*time.Second)

	// 1. Multi-turn EDG2 deduplication + EDG2_OK early memory release.
	turn1 := buildConversationBody(600, "first-turn-unique-question")
	turn2 := buildConversationBody(600, "second-turn-followup-question")

	code, gotHash := postThroughEdge(t, edgeEng.FrontAddr(), "api.example.com", "/v1/chat", turn1)
	if code != http.StatusOK || string(gotHash) != edgeproto.ComputePreEncodeSHA256(turn1) {
		t.Fatalf("turn1 failed: code=%d got=%q want=%q", code, gotHash, edgeproto.ComputePreEncodeSHA256(turn1))
	}
	ns1 := edgeEng.Stats().Nodes["lan-e2e-1"]
	wireAfterTurn1 := ns1.WireBytes

	code, gotHash = postThroughEdge(t, edgeEng.FrontAddr(), "api.example.com", "/v1/chat", turn2)
	if code != http.StatusOK || string(gotHash) != edgeproto.ComputePreEncodeSHA256(turn2) {
		t.Fatalf("turn2 failed: code=%d got=%q want=%q", code, gotHash, edgeproto.ComputePreEncodeSHA256(turn2))
	}
	ns2 := edgeEng.Stats().Nodes["lan-e2e-1"]
	wireTurn2 := ns2.WireBytes - wireAfterTurn1
	if wireTurn2 >= uint64(len(turn2))/4 {
		t.Fatalf("expected turn2 EDG2 wire bytes (%d) to be < 25%% of orig (%d) [turn1 wire=%d]",
			wireTurn2, len(turn2), wireAfterTurn1)
	}
	if used := edgeEng.InflightBudget().Used(); used != 0 {
		t.Fatalf("expected edge InflightBudget.Used() == 0 after EDG2_OK, got %d", used)
	}

	// 2. Deliberately clear LAN DecoderState cache to induce EDG2_MISSING and
	// exercise unified WriteEDG2RetryFrame / ReadEDG2RetryFrame same-stream retransmit.
	lanEng.DecoderState().ReleaseAll()
	turn3 := buildConversationBody(600, "third-turn-after-cache-clear")
	code, gotHash = postThroughEdge(t, edgeEng.FrontAddr(), "api.example.com", "/v1/chat", turn3)
	if code != http.StatusOK || string(gotHash) != edgeproto.ComputePreEncodeSHA256(turn3) {
		t.Fatalf("turn3 (EDG2_MISSING reframe) failed: code=%d got=%q want=%q", code, gotHash, edgeproto.ComputePreEncodeSHA256(turn3))
	}
	if got := edgeEng.Stats().Nodes["lan-e2e-1"].EDG2Missing; got < 1 {
		t.Fatalf("expected edge EDG2Missing >= 1, got %d", got)
	}
	if got := lanEng.Stats().EDG2Missing; got < 1 {
		t.Fatalf("expected lan EDG2Missing >= 1, got %d", got)
	}

	// 3. SSE micro-batching end-to-end.
	sseReq, _ := http.NewRequest(http.MethodGet, "http://"+edgeEng.FrontAddr()+"/sse", nil)
	sseReq.Host = "api.example.com"
	sseResp, err := (&http.Client{Timeout: 5 * time.Second}).Do(sseReq)
	if err != nil {
		t.Fatalf("GET /sse: %v", err)
	}
	sseBytes, err := io.ReadAll(sseResp.Body)
	sseResp.Body.Close()
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE response failed: code=%d err=%v", sseResp.StatusCode, err)
	}
	for i := 1; i <= 6; i++ {
		want := fmt.Sprintf("data: token-%d\n\n", i)
		if !strings.Contains(string(sseBytes), want) {
			t.Fatalf("SSE stream missing %q, got:\n%s", want, string(sseBytes))
		}
	}

	// 4. WebSocket 101 full-duplex upgrade end-to-end.
	rawConn, err := net.DialTimeout("tcp", edgeEng.FrontAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial front for upgrade: %v", err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(rawConn, "GET /ws HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if err != nil {
		t.Fatalf("write upgrade request: %v", err)
	}
	br := bufio.NewReader(rawConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 Switching Protocols, got %q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read upgrade headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	msg := "hello-edge-lan-websocket-duplex"
	if _, err := rawConn.Write([]byte(msg)); err != nil {
		t.Fatalf("write ws payload: %v", err)
	}
	echoBuf := make([]byte, len(msg))
	if _, err := io.ReadFull(br, echoBuf); err != nil {
		t.Fatalf("read ws echo: %v", err)
	}
	if string(echoBuf) != msg {
		t.Fatalf("ws echo = %q, want %q", string(echoBuf), msg)
	}
	_ = rawConn.Close()

	// 5. Shadow Sink: zero requests to real upstream!
	hitsBeforeShadow := upstreamHits.Load()
	sConn, err := net.DialTimeout("unix", shadowSock, 2*time.Second)
	if err != nil {
		t.Fatalf("dial shadow socket: %v", err)
	}
	shadowBody := buildConversationBody(300, "shadow-zero-upstream-check")
	err = edgeproto.WriteShadowEnvelope(sConn, &edgeproto.ShadowEnvelope{
		Method: http.MethodPost,
		Host:   "api.example.com",
		Path:   "/shadow-only",
		Headers: http.Header{
			"Content-Type": {"application/json"},
		},
		Body: shadowBody,
	})
	_ = sConn.Close()
	if err != nil {
		t.Fatalf("WriteShadowEnvelope: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if lanEng.Stats().ShadowOK >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	lanStats := lanEng.Stats()
	if lanStats.ShadowOK < 1 || lanStats.ShadowMismatch != 0 {
		t.Fatalf("unexpected shadow stats: ok=%d mismatch=%d", lanStats.ShadowOK, lanStats.ShadowMismatch)
	}
	if shadowPathHits.Load() != 0 || upstreamHits.Load() != hitsBeforeShadow {
		t.Fatalf("shadow request leaked to real upstream! shadowPathHits=%d upstreamHits=%d (before=%d)",
			shadowPathHits.Load(), upstreamHits.Load(), hitsBeforeShadow)
	}
}

// TestMultiEgressLoadBalancingAndFailover verifies:
//   - 1 lan.Engine connected simultaneously to 2 real edge.Engine servers (edge-a, edge-b)
//   - Both edges report /readyz?host=api.example.com == 200 OK
//   - Requests routed via edge-a and edge-b both succeed and share the single LAN DecoderState
//   - Killing edge-a while a long SSE is streaming through edge-b causes ZERO interruption on edge-b,
//     edge-a becomes unavailable immediately, and subsequent multi-turn requests on edge-b succeed with 0 missing chunks
//   - ReloadEgresses dynamically adds edge-c and removes edge-a; edge-c auto-connects, syncs routes, and /readyz turns 200 OK
func TestMultiEgressLoadBalancingAndFailover(t *testing.T) {
	secretA := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	secretB := []byte("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	secretC := []byte("cccccccccccccccccccccccccccccccc")
	krA, _ := edgeproto.NewKeyRing(secretA, nil)
	krB, _ := edgeproto.NewKeyRing(secretB, nil)
	krC, _ := edgeproto.NewKeyRing(secretC, nil)

	sseStarted := make(chan struct{}, 1)
	releaseSSE := make(chan struct{})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/long-sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)

			fmt.Fprintf(w, "data: chunk-start\n\n")
			if fl != nil {
				fl.Flush()
			}
			select {
			case sseStarted <- struct{}{}:
			default:
			}

			// Wait until edge-a has been killed by the test.
			<-releaseSSE
			for i := 1; i <= 5; i++ {
				fmt.Fprintf(w, "data: chunk-after-failover-%d\n\n", i)
				if fl != nil {
					fl.Flush()
				}
				time.Sleep(10 * time.Millisecond)
			}
			return
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(edgeproto.ComputePreEncodeSHA256(body)))
	}))
	defer upstream.Close()

	edgeA := startRealEdge(t, krA, "")
	edgeB := startRealEdge(t, krB, "")

	egressA := lan.EgressConfig{
		Name:         "egress-a",
		TunnelURL:    "http://" + edgeA.TunnelAddr() + edge.DefaultTunnelPath,
		KeyRing:      krA,
		CarrierCount: 2,
	}
	egressB := lan.EgressConfig{
		Name:         "egress-b",
		TunnelURL:    "http://" + edgeB.TunnelAddr() + edge.DefaultTunnelPath,
		KeyRing:      krB,
		CarrierCount: 2,
	}

	lanEng, err := lan.New(lan.Config{
		NodeID:     "lan-multi-1",
		Egresses:   []lan.EgressConfig{egressA, egressB},
		StaggerMin: 5 * time.Millisecond,
		StaggerMax: 15 * time.Millisecond,
		TTLMin:     5 * time.Minute,
		TTLMax:     10 * time.Minute,
		CacheBytes: 32 << 20,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{
					Host:          "api.example.com",
					Upstream:      upstream.URL,
					Dedup:         edgeproto.DedupEDG2,
					MaxBodyMiB:    16,
					SSECoalesceMS: 10,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("lan.New multi-egress: %v", err)
	}
	defer lanEng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := lanEng.Start(ctx); err != nil {
		t.Fatalf("lan.Start: %v", err)
	}
	if err := lanEng.WaitAllReady(ctx); err != nil {
		t.Fatalf("lan.WaitAllReady: %v", err)
	}
	waitEdgeReady(t, edgeA, "api.example.com", 3*time.Second)
	waitEdgeReady(t, edgeB, "api.example.com", 3*time.Second)

	// Verify /readyz?host=api.example.com on both edges returns 200 OK.
	if code, ready, hc := checkReadyzHTTP(t, edgeA.FrontAddr(), "api.example.com"); code != http.StatusOK || !ready || hc < 1 {
		t.Fatalf("edge-a /readyz = %d ready=%v hc=%d, want 200 ready=true", code, ready, hc)
	}
	if code, ready, hc := checkReadyzHTTP(t, edgeB.FrontAddr(), "api.example.com"); code != http.StatusOK || !ready || hc < 1 {
		t.Fatalf("edge-b /readyz = %d ready=%v hc=%d, want 200 ready=true", code, ready, hc)
	}

	// Verify LAN Stats reports both egresses cleanly.
	st := lanEng.Stats()
	if len(st.Egresses) != 2 {
		t.Fatalf("expected 2 egresses in Stats, got %+v", st.Egresses)
	}

	// Request 1 via edge-a, Request 2 via edge-b (both share LAN's single DecoderState).
	body1 := buildConversationBody(400, "via-edge-a-turn-1")
	body2 := buildConversationBody(400, "via-edge-b-turn-2")

	code, h1 := postThroughEdge(t, edgeA.FrontAddr(), "api.example.com", "/v1/chat", body1)
	if code != http.StatusOK || string(h1) != edgeproto.ComputePreEncodeSHA256(body1) {
		t.Fatalf("edge-a request failed: code=%d got=%q", code, h1)
	}
	code, h2 := postThroughEdge(t, edgeB.FrontAddr(), "api.example.com", "/v1/chat", body2)
	if code != http.StatusOK || string(h2) != edgeproto.ComputePreEncodeSHA256(body2) {
		t.Fatalf("edge-b request failed: code=%d got=%q", code, h2)
	}
	if miss := lanEng.Stats().EDG2Missing; miss != 0 {
		t.Fatalf("expected 0 EDG2Missing across edge-a & edge-b, got %d", miss)
	}

	// Start a long-lived SSE stream through edge-b.
	sseDone := make(chan error, 1)
	var ssePayload []byte
	go func() {
		req, _ := http.NewRequest(http.MethodGet, "http://"+edgeB.FrontAddr()+"/long-sse", nil)
		req.Host = "api.example.com"
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			sseDone <- err
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			sseDone <- fmt.Errorf("unexpected SSE status %d", resp.StatusCode)
			return
		}
		b, err := io.ReadAll(resp.Body)
		ssePayload = b
		sseDone <- err
	}()

	select {
	case <-sseStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for edge-b SSE stream to start")
	}

	// Hard-kill edge-a while edge-b's SSE stream is in flight!
	_ = edgeA.Close()

	// Verify edge-a is immediately unavailable (IsReady=false and HTTP probe fails).
	if ready, _, _ := edgeA.IsReady("api.example.com"); ready {
		t.Fatalf("expected closed edge-a IsReady=false")
	}
	if resp, err := (&http.Client{Timeout: 500 * time.Millisecond}).Get("http://" + edgeA.FrontAddr() + "/readyz?host=api.example.com"); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("expected closed edge-a /readyz to fail or be non-200, got 200")
		}
	}

	// Release edge-b SSE stream and verify it completes with ZERO interruption.
	close(releaseSSE)
	if err := <-sseDone; err != nil {
		t.Fatalf("edge-b in-flight SSE interrupted after edge-a crash: %v", err)
	}
	if !strings.Contains(string(ssePayload), "data: chunk-start\n\n") ||
		!strings.Contains(string(ssePayload), "data: chunk-after-failover-5\n\n") {
		t.Fatalf("edge-b SSE payload incomplete:\n%s", string(ssePayload))
	}

	// Subsequent multi-turn requests switched onto edge-b succeed 100% with 0 missing chunks.
	for i := 3; i <= 5; i++ {
		b := buildConversationBody(400, fmt.Sprintf("failover-turn-%d", i))
		code, got := postThroughEdge(t, edgeB.FrontAddr(), "api.example.com", "/v1/chat", b)
		if code != http.StatusOK || string(got) != edgeproto.ComputePreEncodeSHA256(b) {
			t.Fatalf("failover turn %d on edge-b failed: code=%d got=%q", i, code, got)
		}
	}
	if miss := lanEng.Stats().EDG2Missing; miss != 0 {
		t.Fatalf("expected 0 EDG2Missing after failover to edge-b, got %d", miss)
	}

	// Dynamically add edge-c and retire edge-a via ReloadEgresses.
	edgeC := startRealEdge(t, krC, "")
	egressC := lan.EgressConfig{
		Name:         "egress-c",
		TunnelURL:    "http://" + edgeC.TunnelAddr() + edge.DefaultTunnelPath,
		KeyRing:      krC,
		CarrierCount: 2,
	}
	if err := lanEng.ReloadEgresses([]lan.EgressConfig{egressB, egressC}); err != nil {
		t.Fatalf("ReloadEgresses: %v", err)
	}
	waitEdgeReady(t, edgeC, "api.example.com", 3*time.Second)

	if code, ready, hc := checkReadyzHTTP(t, edgeC.FrontAddr(), "api.example.com"); code != http.StatusOK || !ready || hc < 1 {
		t.Fatalf("edge-c /readyz = %d ready=%v hc=%d, want 200 ready=true", code, ready, hc)
	}

	// Verify traffic flows cleanly through newly added edge-c as well.
	bodyC := buildConversationBody(400, "via-edge-c-after-reload")
	code, hcResp := postThroughEdge(t, edgeC.FrontAddr(), "api.example.com", "/v1/chat", bodyC)
	if code != http.StatusOK || string(hcResp) != edgeproto.ComputePreEncodeSHA256(bodyC) {
		t.Fatalf("edge-c request failed: code=%d got=%q", code, hcResp)
	}
}

// TestMultiEgressHostSubsetAndHandoff verifies per-egress Hosts filtering and
// L3b StartWithHandoff across multiple egress servers.
func TestMultiEgressHostSubsetAndHandoff(t *testing.T) {
	secret := []byte("1234567890abcdef1234567890abcdef")
	kr, _ := edgeproto.NewKeyRing(secret, nil)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(r.Host + ":" + edgeproto.ComputePreEncodeSHA256(body)))
	}))
	defer upstream.Close()

	edgeA := startRealEdge(t, kr, "")
	edgeB := startRealEdge(t, kr, "")

	handoffSock := filepath.Join(t.TempDir(), "lan-handoff.sock")
	egresses := []lan.EgressConfig{
		{
			Name:         "egress-a",
			TunnelURL:    "http://" + edgeA.TunnelAddr() + edge.DefaultTunnelPath,
			CarrierCount: 1,
			Hosts:        []string{"alpha.example.com"},
		},
		{
			Name:         "egress-b",
			TunnelURL:    "http://" + edgeB.TunnelAddr() + edge.DefaultTunnelPath,
			CarrierCount: 1,
			Hosts:        []string{"beta.example.com"},
		},
	}
	routes := &edgeproto.RoutesConfig{
		Routes: []edgeproto.Route{
			{Host: "alpha.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, MaxBodyMiB: 16},
			{Host: "beta.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, MaxBodyMiB: 16},
		},
	}

	oldLan, err := lan.New(lan.Config{
		NodeID:            "lan-sub-1",
		KeyRing:           kr,
		Egresses:          egresses,
		StaggerMin:        5 * time.Millisecond,
		StaggerMax:        10 * time.Millisecond,
		TTLMin:            5 * time.Minute,
		TTLMax:            10 * time.Minute,
		CacheBytes:        16 << 20,
		InitialRoutes:     routes,
		HandoffSocketPath: handoffSock,
	})
	if err != nil {
		t.Fatalf("oldLan.New: %v", err)
	}
	defer oldLan.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := oldLan.Start(ctx); err != nil {
		t.Fatalf("oldLan.Start: %v", err)
	}
	if err := oldLan.WaitAllReady(ctx); err != nil {
		t.Fatalf("oldLan.WaitAllReady: %v", err)
	}
	waitEdgeReady(t, edgeA, "alpha.example.com", 3*time.Second)
	waitEdgeReady(t, edgeB, "beta.example.com", 3*time.Second)

	// Verify host subset isolation: edge-a must NOT have beta.example.com and vice versa.
	if ready, reason, _ := edgeA.IsReady("beta.example.com"); ready || reason != "route_not_found" {
		t.Fatalf("edge-a should not serve beta.example.com, got ready=%v reason=%q", ready, reason)
	}
	if ready, reason, _ := edgeB.IsReady("alpha.example.com"); ready || reason != "route_not_found" {
		t.Fatalf("edge-b should not serve alpha.example.com, got ready=%v reason=%q", ready, reason)
	}

	// Warm shared cache via edge-a.
	warmBody := buildConversationBody(300, "warm-before-handoff")
	code, resp := postThroughEdge(t, edgeA.FrontAddr(), "alpha.example.com", "/warm", warmBody)
	if code != http.StatusOK || string(resp) != "alpha.example.com:"+edgeproto.ComputePreEncodeSHA256(warmBody) {
		t.Fatalf("warm request failed: code=%d resp=%q", code, resp)
	}
	oldEpoch, oldGen := oldLan.Identity()

	// Start new LAN with L3b StartWithHandoff across both egresses.
	newLan, err := lan.New(lan.Config{
		NodeID:        "lan-sub-1",
		KeyRing:       kr,
		Egresses:      egresses,
		StaggerMin:    5 * time.Millisecond,
		StaggerMax:    10 * time.Millisecond,
		TTLMin:        5 * time.Minute,
		TTLMax:        10 * time.Minute,
		CacheBytes:    16 << 20,
		InitialRoutes: routes,
	})
	if err != nil {
		t.Fatalf("newLan.New: %v", err)
	}
	defer newLan.Close()

	if err := newLan.StartWithHandoff(ctx, handoffSock); err != nil {
		t.Fatalf("newLan.StartWithHandoff: %v", err)
	}
	newEpoch, newGen := newLan.Identity()
	if newEpoch != oldEpoch || newGen != oldGen+1 {
		t.Fatalf("handoff identity mismatch: got (%s, %d), want (%s, %d)", newEpoch, newGen, oldEpoch, oldGen+1)
	}

	// Verify oldLan released cache and both edges remain ready via newLan.
	if got := oldLan.DecoderState().Cache.Metrics().Entries; got != 0 {
		t.Fatalf("expected oldLan cache released after handoff, got %d entries", got)
	}
	waitEdgeReady(t, edgeA, "alpha.example.com", 3*time.Second)
	waitEdgeReady(t, edgeB, "beta.example.com", 3*time.Second)

	// Send follow-up request through edge-a and edge-b after handoff.
	afterBody := buildConversationBody(300, "after-handoff-zero-miss")
	code, resp = postThroughEdge(t, edgeA.FrontAddr(), "alpha.example.com", "/after", afterBody)
	if code != http.StatusOK || string(resp) != "alpha.example.com:"+edgeproto.ComputePreEncodeSHA256(afterBody) {
		t.Fatalf("post-handoff edge-a request failed: code=%d resp=%q", code, resp)
	}
	code, resp = postThroughEdge(t, edgeB.FrontAddr(), "beta.example.com", "/after", afterBody)
	if code != http.StatusOK || string(resp) != "beta.example.com:"+edgeproto.ComputePreEncodeSHA256(afterBody) {
		t.Fatalf("post-handoff edge-b request failed: code=%d resp=%q", code, resp)
	}
}

// TestMultiEgressTagsAndEgressesIsolation verifies end-to-end multi-egress
// Route.EgressTags and Route.Egresses isolation with real edge.Engine servers
// and dynamic ReloadEgresses tag updates.
func TestMultiEgressTagsAndEgressesIsolation(t *testing.T) {
	secret := []byte("fedcba9876543210fedcba9876543210")
	kr, err := edgeproto.NewKeyRing(secret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(r.Host + ":" + edgeproto.ComputePreEncodeSHA256(body)))
	}))
	defer upstream.Close()

	edgeStrict := startRealEdge(t, kr, "")
	edgeHK := startRealEdge(t, kr, "")

	lanEng, err := lan.New(lan.Config{
		NodeID:     "lan-tags-e2e",
		KeyRing:    kr,
		StaggerMin: 5 * time.Millisecond,
		StaggerMax: 10 * time.Millisecond,
		TTLMin:     5 * time.Minute,
		TTLMax:     10 * time.Minute,
		CacheBytes: 16 << 20,
		Egresses: []lan.EgressConfig{
			{
				Name:         "egress-strict",
				TunnelURL:    "http://" + edgeStrict.TunnelAddr() + edge.DefaultTunnelPath,
				CarrierCount: 1,
				Tags:         []string{"strict-dedup", "primary"},
			},
			{
				Name:         "egress-hk",
				TunnelURL:    "http://" + edgeHK.TunnelAddr() + edge.DefaultTunnelPath,
				CarrierCount: 1,
				Tags:         []string{"hk", "bulk-ok"},
			},
		},
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{
					Host:       "llm.example.com",
					Upstream:   upstream.URL,
					Dedup:      edgeproto.DedupEDG2,
					MaxBodyMiB: 16,
					EgressTags: []string{"strict-dedup"},
				},
				{
					Host:       "bulk.example.com",
					Upstream:   upstream.URL,
					Dedup:      edgeproto.DedupZstd,
					MaxBodyMiB: 16,
					EgressTags: []string{"hk"},
				},
				{
					Host:       "pinned.example.com",
					Upstream:   upstream.URL,
					Dedup:      edgeproto.DedupOff,
					MaxBodyMiB: 16,
					Egresses:   []string{"egress-hk"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("lan.New: %v", err)
	}
	defer lanEng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := lanEng.Start(ctx); err != nil {
		t.Fatalf("lan.Start: %v", err)
	}
	if err := lanEng.WaitAllReady(ctx); err != nil {
		t.Fatalf("lan.WaitAllReady: %v", err)
	}

	waitEdgeReady(t, edgeStrict, "llm.example.com", 3*time.Second)
	waitEdgeReady(t, edgeHK, "bulk.example.com", 3*time.Second)
	waitEdgeReady(t, edgeHK, "pinned.example.com", 3*time.Second)

	// Verify control-plane isolation via edge IsReady + HTTP 404.
	if ready, reason, _ := edgeStrict.IsReady("bulk.example.com"); ready || reason != "route_not_found" {
		t.Fatalf("edgeStrict should not have bulk.example.com, got ready=%v reason=%q", ready, reason)
	}
	if ready, reason, _ := edgeStrict.IsReady("pinned.example.com"); ready || reason != "route_not_found" {
		t.Fatalf("edgeStrict should not have pinned.example.com, got ready=%v reason=%q", ready, reason)
	}
	if ready, reason, _ := edgeHK.IsReady("llm.example.com"); ready || reason != "route_not_found" {
		t.Fatalf("edgeHK should not have llm.example.com, got ready=%v reason=%q", ready, reason)
	}

	payload := []byte(`{"prompt":"hello multi-egress tags"}`)
	wantHash := edgeproto.ComputePreEncodeSHA256(payload)

	if code, _ := postThroughEdge(t, edgeStrict.FrontAddr(), "bulk.example.com", "/v1/bulk", payload); code != http.StatusNotFound {
		t.Fatalf("edgeStrict bulk.example.com status=%d, want 404", code)
	}
	if code, _ := postThroughEdge(t, edgeHK.FrontAddr(), "llm.example.com", "/v1/llm", payload); code != http.StatusNotFound {
		t.Fatalf("edgeHK llm.example.com status=%d, want 404", code)
	}
	if code, resp := postThroughEdge(t, edgeStrict.FrontAddr(), "llm.example.com", "/v1/llm", payload); code != http.StatusOK || string(resp) != "llm.example.com:"+wantHash {
		t.Fatalf("edgeStrict llm.example.com failed: code=%d resp=%q", code, resp)
	}
	if code, resp := postThroughEdge(t, edgeHK.FrontAddr(), "bulk.example.com", "/v1/bulk", payload); code != http.StatusOK || string(resp) != "bulk.example.com:"+wantHash {
		t.Fatalf("edgeHK bulk.example.com failed: code=%d resp=%q", code, resp)
	}
	if code, resp := postThroughEdge(t, edgeHK.FrontAddr(), "pinned.example.com", "/v1/pinned", payload); code != http.StatusOK || string(resp) != "pinned.example.com:"+wantHash {
		t.Fatalf("edgeHK pinned.example.com failed: code=%d resp=%q", code, resp)
	}

	// ReloadEgresses: grant "hk" tag to egress-strict and verify it starts serving bulk.example.com.
	if err := lanEng.ReloadEgresses([]lan.EgressConfig{
		{
			Name:         "egress-strict",
			TunnelURL:    "http://" + edgeStrict.TunnelAddr() + edge.DefaultTunnelPath,
			CarrierCount: 1,
			Tags:         []string{"strict-dedup", "primary", "hk"},
		},
		{
			Name:         "egress-hk",
			TunnelURL:    "http://" + edgeHK.TunnelAddr() + edge.DefaultTunnelPath,
			CarrierCount: 1,
			Tags:         []string{"hk", "bulk-ok"},
		},
	}); err != nil {
		t.Fatalf("ReloadEgresses: %v", err)
	}
	waitEdgeReady(t, edgeStrict, "bulk.example.com", 3*time.Second)
	if code, resp := postThroughEdge(t, edgeStrict.FrontAddr(), "bulk.example.com", "/v1/bulk", payload); code != http.StatusOK || string(resp) != "bulk.example.com:"+wantHash {
		t.Fatalf("after ReloadEgresses, edgeStrict bulk.example.com failed: code=%d resp=%q", code, resp)
	}
}
