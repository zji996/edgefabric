package edge_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edge"
	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/pkg/webpstage"
)

// h2cClientConn wraps a full-duplex H2C POST stream (io.PipeWriter for request body +
// resp.Body for response body) as an io.ReadWriteCloser for edgemux.NewClient.
type h2cClientConn struct {
	r      io.ReadCloser
	w      *io.PipeWriter
	cancel context.CancelFunc
	once   sync.Once
}

func (c *h2cClientConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *h2cClientConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *h2cClientConn) Close() error {
	c.once.Do(func() {
		_ = c.w.Close()
		_ = c.r.Close()
		c.cancel()
	})
	return nil
}

func newH2CTransport() *http.Transport {
	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	protos.SetHTTP1(false)
	return &http.Transport{
		Protocols: &protos,
	}
}

type mockLANCarrier struct {
	sess        *edgemux.Session
	remoteHello edgeproto.HelloPayload
	conn        *h2cClientConn
	tr          *http.Transport
}

func (m *mockLANCarrier) Close() {
	_ = m.sess.Close()
	_ = m.conn.Close()
	m.tr.CloseIdleConnections()
}

func dialMockCarrier(
	t *testing.T,
	tunnelAddr string,
	tunnelPath string,
	secret []byte,
	hello edgeproto.HelloPayload,
) *mockLANCarrier {
	t.Helper()
	if tunnelPath == "" {
		tunnelPath = edge.DefaultTunnelPath
	}

	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+tunnelAddr+tunnelPath, pr)
	if err != nil {
		cancel()
		t.Fatalf("new request: %v", err)
	}
	if err := edgeproto.SignRequest(req, hello.NodeID, secret, time.Now()); err != nil {
		cancel()
		t.Fatalf("sign request: %v", err)
	}

	tr := newH2CTransport()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		cancel()
		tr.CloseIdleConnections()
		t.Fatalf("dial h2c carrier: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		cancel()
		_ = resp.Body.Close()
		tr.CloseIdleConnections()
		t.Fatalf("carrier status = %d, want 200", resp.StatusCode)
	}

	conn := &h2cClientConn{r: resp.Body, w: pw, cancel: cancel}
	sess := edgemux.NewClient(conn, &edgemux.Config{DisablePing: true})

	helloBytes, err := edgeproto.EncodeHello(hello)
	if err != nil {
		_ = sess.Close()
		t.Fatalf("encode hello: %v", err)
	}
	hsCtx, hsCancel := context.WithTimeout(context.Background(), 2*time.Second)
	remoteBytes, err := sess.Handshake(hsCtx, helloBytes)
	hsCancel()
	if err != nil {
		_ = sess.Close()
		t.Fatalf("carrier handshake: %v", err)
	}
	remoteHello, err := edgeproto.DecodeHello(remoteBytes)
	if err != nil {
		_ = sess.Close()
		t.Fatalf("decode remote hello: %v", err)
	}

	return &mockLANCarrier{
		sess:        sess,
		remoteHello: remoteHello,
		conn:        conn,
		tr:          tr,
	}
}

func sendRouteSync(t *testing.T, sess *edgemux.Session, payload edgeproto.RouteSyncPayload) {
	t.Helper()
	data, err := edgeproto.EncodeRouteSync(payload)
	if err != nil {
		t.Fatalf("encode route sync: %v", err)
	}
	if err := sess.SendControl(edgemux.FrameRouteSync, data); err != nil {
		t.Fatalf("send route sync: %v", err)
	}
}

func waitForRoute(t *testing.T, eng *edge.Engine, host string, wantGen uint64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b, ok := eng.Registry().Lookup(host); ok && b.Gen == wantGen {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for route %q gen=%d", host, wantGen)
}

func startTestEngine(t *testing.T, cfg edge.Config) (*edge.Engine, []byte) {
	t.Helper()
	secret := []byte("test-edgefabric-hmac-secret-32bytes!")
	if cfg.Keys == nil {
		kr, err := edgeproto.NewKeyRing(secret, nil)
		if err != nil {
			t.Fatalf("new keyring: %v", err)
		}
		cfg.Keys = kr
	}
	if cfg.FrontAddr == "" {
		cfg.FrontNetwork = "tcp"
		cfg.FrontAddr = "127.0.0.1:0"
	}
	if cfg.TunnelAddr == "" {
		cfg.TunnelNetwork = "tcp"
		cfg.TunnelAddr = "127.0.0.1:0"
	}
	if cfg.SessionConfig == nil {
		cfg.SessionConfig = &edgemux.Config{DisablePing: true}
	}

	eng := edge.New(cfg)
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("engine start: %v", err)
	}
	t.Cleanup(func() {
		_ = eng.Close()
	})
	return eng, secret
}

func makeDeterministicPayload(size int, seed byte) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte((i*31 + int(seed)*17 + (i >> 7)) & 0xff)
	}
	return out
}

func readInitialEDG2Frame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func sendResponseHead(st *edgemux.Stream, rh edgeproto.ResponseHead) error {
	b, err := edgeproto.EncodeResponseHead(rh)
	if err != nil {
		return err
	}
	return st.SendControl(edgemux.FrameOpenAck, b)
}

// 1. Full-duplex H2C Carrier connect, HELLO/HELLO_ACK & ROUTE_SYNC + Mode B/C loop.
func TestCarrierHandshakeRouteSyncAndForwarding(t *testing.T) {
	eng, secret := startTestEngine(t, edge.Config{
		IndexBytes: 32 << 20,
	})

	mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-a",
		BaseEpoch:   "epoch-1",
		InstanceGen: 1,
		CacheBytes:  10 << 20, // 10 MiB -> edge aligns index_bytes to <= 9 MiB
		RecipeBytes: 4 << 20,
	})
	defer mc.Close()

	if mc.remoteHello.NodeID != "edge" {
		t.Fatalf("remote hello node_id = %q, want edge", mc.remoteHello.NodeID)
	}

	ns, ok := eng.GetNodeState("lan-a")
	if !ok {
		t.Fatalf("node state for lan-a not created")
	}
	if want := int64(9 << 20); ns.IndexBytes() != want {
		t.Fatalf("aligned IndexBytes = %d, want %d (0.90 * CacheBytes)", ns.IndexBytes(), want)
	}

	// Sync routes gen=2, then send stale gen=1 (must be ignored), then verify gen=2 still active.
	rPass := edgeproto.DefaultRoute()
	rPass.Host = "pass.test.local"
	rPass.Upstream = "http://127.0.0.1:18080"
	rPass.Dedup = edgeproto.DedupOff

	rZstd := edgeproto.DefaultRoute()
	rZstd.Host = "zstd.test.local"
	rZstd.Upstream = "http://127.0.0.1:18081"
	rZstd.Dedup = edgeproto.DedupZstd

	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-a",
		Gen:    2,
		Routes: []edgeproto.Route{rPass, rZstd},
	})
	waitForRoute(t, eng, "pass.test.local", 2)
	waitForRoute(t, eng, "zstd.test.local", 2)

	// Stale gen=1 must be ignored.
	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-a",
		Gen:    1,
		Routes: nil,
	})
	time.Sleep(30 * time.Millisecond)
	if b, ok := eng.Registry().Lookup("pass.test.local"); !ok || b.Gen != 2 {
		t.Fatalf("stale ROUTE_SYNC overwrote route: ok=%v gen=%d", ok, b.Gen)
	}

	// Mock LAN accept loop handling Mode C (off) and Mode B (zstd).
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
				var body []byte
				if meta.DedupMode == edgeproto.DedupZstd {
					zr, err := zstd.NewReader(s)
					if err != nil {
						return
					}
					body, _ = io.ReadAll(zr)
					zr.Close()
				} else {
					body, _ = io.ReadAll(s)
				}
				_ = sendResponseHead(s, edgeproto.ResponseHead{
					StatusCode: http.StatusOK,
					Headers: http.Header{
						"X-Echo-Mode": []string{string(meta.DedupMode)},
					},
				})
				_, _ = s.Write([]byte("echo:" + string(body)))
				_ = s.CloseWrite()
			}(st)
		}
	}()

	// Test Mode C passthrough.
	client := &http.Client{Timeout: 5 * time.Second}
	req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/hello", strings.NewReader("plain-body"))
	req.Host = "pass.test.local"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("front passthrough request: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(gotBody) != "echo:plain-body" || resp.Header.Get("X-Echo-Mode") != "off" {
		t.Fatalf("passthrough resp = (%d, %q, mode=%q)", resp.StatusCode, string(gotBody), resp.Header.Get("X-Echo-Mode"))
	}

	// Test Mode B streaming zstd.
	req2, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/z", strings.NewReader("compressed-via-zstd"))
	req2.Host = "zstd.test.local"
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("front zstd request: %v", err)
	}
	gotBody2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(gotBody2) != "echo:compressed-via-zstd" || resp2.Header.Get("X-Echo-Mode") != "zstd" {
		t.Fatalf("zstd resp = (%d, %q, mode=%q)", resp2.StatusCode, string(gotBody2), resp2.Header.Get("X-Echo-Mode"))
	}
}

// 2. Auth failure, illegal path, wrong method -> silent 404 Not Found.
func TestTunnelSilent404OnAuthAndPathErrors(t *testing.T) {
	eng, secret := startTestEngine(t, edge.Config{})
	tr := newH2CTransport()
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}

	cases := []struct {
		name   string
		method string
		path   string
		sign   func(*http.Request)
	}{
		{
			name:   "wrong path",
			method: http.MethodPost,
			path:   "/api/v1/other",
			sign: func(r *http.Request) {
				_ = edgeproto.SignRequest(r, "lan-a", secret, time.Now())
			},
		},
		{
			name:   "wrong method GET",
			method: http.MethodGet,
			path:   edge.DefaultTunnelPath,
			sign: func(r *http.Request) {
				_ = edgeproto.SignRequest(r, "lan-a", secret, time.Now())
			},
		},
		{
			name:   "missing auth headers",
			method: http.MethodPost,
			path:   edge.DefaultTunnelPath,
			sign:   func(r *http.Request) {},
		},
		{
			name:   "wrong secret",
			method: http.MethodPost,
			path:   edge.DefaultTunnelPath,
			sign: func(r *http.Request) {
				_ = edgeproto.SignRequest(r, "lan-a", []byte("wrong-secret"), time.Now())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(tc.method, "http://"+eng.TunnelAddr()+tc.path, nil)
			tc.sign(req)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("do request: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("status = %d, want 404 (body=%q)", resp.StatusCode, string(body))
			}
		})
	}
}

// 3. EDG2_OK early confirmation memory release (<50ms while inference stalls 400ms).
func TestEDG2OKEarlyMemoryRelease(t *testing.T) {
	eng, secret := startTestEngine(t, edge.Config{
		InflightLimitBytes: 16 << 20,
	})

	mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-llm",
		BaseEpoch:   "llm-1",
		InstanceGen: 1,
		CacheBytes:  64 << 20,
	})
	defer mc.Close()

	route := edgeproto.DefaultRoute()
	route.Host = "llm.test.local"
	route.Upstream = "http://127.0.0.1:18082"
	route.Dedup = edgeproto.DedupEDG2
	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-llm",
		Gen:    1,
		Routes: []edgeproto.Route{route},
	})
	waitForRoute(t, eng, "llm.test.local", 1)

	decState := edg2.NewDecoderState(64<<20, edg2.DefaultRecipeBytes)
	edg2OKSentAt := make(chan time.Time, 1)

	go func() {
		st, err := mc.sess.AcceptStream(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		meta, err := edgeproto.DecodeStreamOpenMeta(st.Metadata())
		if err != nil {
			return
		}
		frameBytes, err := readInitialEDG2Frame(st)
		if err != nil {
			return
		}
		decRes, err := decState.DecodeFrame2(frameBytes, meta.OrigLen)
		if err != nil || decRes.HasMissing() {
			return
		}
		// Reply EDG2_OK immediately (<5ms).
		ackPayload, _ := edgeproto.EncodeEDG2Ack(edgeproto.EDG2AckPayload{
			BaseEpoch:    "llm-1",
			InstanceGen:  1,
			DecodedBytes: len(decRes.Body),
		})
		_ = st.SendControl(edgemux.FrameEDG2OK, ackPayload)
		edg2OKSentAt <- time.Now()

		// Deliberately stall 400ms to simulate slow LLM reasoning before TTFB!
		time.Sleep(400 * time.Millisecond)
		_ = sendResponseHead(st, edgeproto.ResponseHead{
			StatusCode: http.StatusOK,
			SSE:        true,
			Headers:    http.Header{"Content-Type": []string{"text/event-stream"}},
		})
		_, _ = st.Write([]byte("data: ok\n\n"))
		_ = st.CloseWrite()
	}()

	payload := makeDeterministicPayload(128<<10, 7) // 128 KiB > MinChunk
	respDone := make(chan error, 1)
	go func() {
		client := &http.Client{Timeout: 5 * time.Second}
		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/chat", bytes.NewReader(payload))
		req.Host = "llm.test.local"
		resp, err := client.Do(req)
		if err != nil {
			respDone <- err
			return
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "data: ok\n\n" {
			respDone <- fmt.Errorf("unexpected response (%d, %q)", resp.StatusCode, string(body))
			return
		}
		respDone <- nil
	}()

	okTime := <-edg2OKSentAt
	released := false
	var releaseDelay time.Duration
	deadline := okTime.Add(50 * time.Millisecond)
	for time.Now().Before(deadline) {
		if eng.InflightBudget().Used() == 0 {
			releaseDelay = time.Since(okTime)
			released = true
			break
		}
		time.Sleep(1 * time.Millisecond)
	}
	if !released {
		t.Fatalf("InflightBudget.Used() = %d > 0 after 50ms post-EDG2_OK (must release before 400ms TTFB)", eng.InflightBudget().Used())
	}
	t.Logf("InflightBudget released in %v after EDG2_OK (while upstream stalled 400ms)", releaseDelay)

	// Verify response hasn't finished yet (still stalling in mock LAN) and then completes cleanly.
	select {
	case err := <-respDone:
		t.Fatalf("response returned too early (err=%v); expected 400ms stall", err)
	default:
	}

	if err := <-respDone; err != nil {
		t.Fatalf("request failed: %v", err)
	}
}

// 4. EDG2_MISSING same-stream reframe test (kind=0x01).
func TestEDG2MissingSameStreamReframe(t *testing.T) {
	eng, secret := startTestEngine(t, edge.Config{})
	mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-reframe",
		BaseEpoch:   "rf-1",
		InstanceGen: 1,
		CacheBytes:  64 << 20,
	})
	defer mc.Close()

	route := edgeproto.DefaultRoute()
	route.Host = "rf.test.local"
	route.Upstream = "http://127.0.0.1:18083"
	route.Dedup = edgeproto.DedupEDG2
	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-reframe",
		Gen:    1,
		Routes: []edgeproto.Route{route},
	})
	waitForRoute(t, eng, "rf.test.local", 1)

	decState := edg2.NewDecoderState(64<<20, edg2.DefaultRecipeBytes)
	var sawReframe atomic.Bool
	var reqNum atomic.Int32

	go func() {
		for {
			st, err := mc.sess.AcceptStream(context.Background())
			if err != nil {
				return
			}
			go func(s *edgemux.Stream) {
				defer s.Close()
				n := reqNum.Add(1)
				meta, err := edgeproto.DecodeStreamOpenMeta(s.Metadata())
				if err != nil {
					return
				}
				frameBytes, err := readInitialEDG2Frame(s)
				if err != nil {
					return
				}

				if n == 2 {
					// Simulate decoder cache eviction before decoding the 2nd request!
					decState.Cache.Reset()
					decState.Recipes.Reset()
				}

				decRes, err := decState.DecodeFrame2(frameBytes, meta.OrigLen)
				if err != nil {
					return
				}
				if decRes.HasMissing() {
					mpBytes, _ := edgeproto.EncodeEDG2Missing(edgeproto.EDG2MissingPayload{
						BaseEpoch:   "rf-1",
						InstanceGen: 1,
						Missing:     decRes.MissingKeys,
					})
					_ = s.SendControl(edgemux.FrameEDG2Missing, mpBytes)

					kind, retryBytes, err := edgeproto.ReadEDG2RetryFrame(s, 64<<20)
					if err != nil || kind != edgeproto.EDG2RetryKindReframe {
						return
					}
					sawReframe.Store(true)
					decRes, err = decState.DecodeFrame2(retryBytes, meta.OrigLen)
					if err != nil || decRes.HasMissing() {
						return
					}
				}

				ackBytes, _ := edgeproto.EncodeEDG2Ack(edgeproto.EDG2AckPayload{
					BaseEpoch:    "rf-1",
					InstanceGen:  1,
					DecodedBytes: len(decRes.Body),
				})
				_ = s.SendControl(edgemux.FrameEDG2OK, ackBytes)
				_ = sendResponseHead(s, edgeproto.ResponseHead{StatusCode: http.StatusOK})
				_, _ = s.Write([]byte(edgeproto.ComputePreEncodeSHA256(decRes.Body)))
				_ = s.CloseWrite()
				// Wait for edge's CloseWrite (FlagFIN) before s.Close() so edgemux
				// doesn't send FrameReset ahead of queued response DATA frames.
				_, _ = io.Copy(io.Discard, s)
			}(st)
		}
	}()

	payload := makeDeterministicPayload(96<<10, 42)
	wantHash := edgeproto.ComputePreEncodeSHA256(payload)
	client := &http.Client{Timeout: 5 * time.Second}

	for attempt := 1; attempt <= 2; attempt++ {
		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/run", bytes.NewReader(payload))
		req.Host = "rf.test.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(got) != wantHash {
			t.Fatalf("attempt %d: status=%d hash=%q want=%q", attempt, resp.StatusCode, string(got), wantHash)
		}
	}

	if !sawReframe.Load() {
		t.Fatalf("expected EDG2_MISSING -> kind=0x01 same-stream reframe on 2nd request")
	}
}

// 5. Multi-node_id encoder state strict isolation & BaseEpoch/InstanceGen rules.
func TestMultiNodeEncoderIsolationAndEpochRules(t *testing.T) {
	eng, secret := startTestEngine(t, edge.Config{IndexBytes: 32 << 20})

	mcA := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "node-a",
		BaseEpoch:   "epoch-a-1",
		InstanceGen: 1,
		CacheBytes:  64 << 20,
	})
	defer mcA.Close()

	mcB := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "node-b",
		BaseEpoch:   "epoch-b-1",
		InstanceGen: 1,
		CacheBytes:  64 << 20,
	})
	defer mcB.Close()

	nsA, _ := eng.GetNodeState("node-a")
	nsB, _ := eng.GetNodeState("node-b")

	// Populate both nodes' Known indexes.
	resA, err := nsA.GetEncoder().EncodeFrame2(makeDeterministicPayload(64<<10, 1), edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatal(err)
	}
	resA.Settle(true)
	entriesA := nsA.GetEncoder().Known.Metrics().Entries

	resB, err := nsB.GetEncoder().EncodeFrame2(makeDeterministicPayload(64<<10, 2), edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatal(err)
	}
	resB.Settle(true)
	if nsB.GetEncoder().Known.Metrics().Entries == 0 || entriesA == 0 {
		t.Fatalf("expected non-zero entries in both nodes")
	}

	// Node B cold-restarts with new BaseEpoch -> B resets, A MUST be unaffected.
	mcB2 := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "node-b",
		BaseEpoch:   "epoch-b-2",
		InstanceGen: 1,
		CacheBytes:  64 << 20,
	})
	defer mcB2.Close()

	if got := nsB.GetEncoder().Known.Metrics().Entries; got != 0 {
		t.Fatalf("node-b Known entries after BaseEpoch change = %d, want 0", got)
	}
	if got := nsA.GetEncoder().Known.Metrics().Entries; got != entriesA {
		t.Fatalf("node-a Known entries changed from %d to %d after node-b reset", entriesA, got)
	}

	// Node A L3b hot handoff: SAME BaseEpoch, incremented InstanceGen -> A MUST NOT reset!
	mcA2 := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "node-a",
		BaseEpoch:   "epoch-a-1",
		InstanceGen: 2,
		CacheBytes:  64 << 20,
	})
	defer mcA2.Close()

	if got := nsA.GetEncoder().Known.Metrics().Entries; got != entriesA {
		t.Fatalf("node-a Known entries reset during same-BaseEpoch handoff: got %d, want %d", got, entriesA)
	}
	if got := nsA.InstanceGen(); got != 2 {
		t.Fatalf("node-a InstanceGen = %d, want 2", got)
	}
}

// 6. Phase 3 Fallback / Canary (O(1) before reading r.Body).
func TestPhase3FallbackAndCanary(t *testing.T) {
	var fallbackHits atomic.Int32
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Served-By", "fallback")
		_, _ = w.Write(body)
	}))
	defer fallbackSrv.Close()

	eng, secret := startTestEngine(t, edge.Config{})

	// Case 1: No healthy carrier -> zero-copy fallback.
	rNoCarrier := edgeproto.DefaultRoute()
	rNoCarrier.Host = "fb.test.local"
	rNoCarrier.Upstream = "http://127.0.0.1:18084"
	rNoCarrier.FallbackUpstream = fallbackSrv.URL
	rNoCarrier.CanaryPct = 100
	if err := eng.Registry().ApplySync(edgeproto.RouteSyncPayload{
		NodeID: "lan-fb",
		Gen:    1,
		Routes: []edgeproto.Route{rNoCarrier},
	}); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	payload := makeDeterministicPayload(32<<10, 9)
	req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1", bytes.NewReader(payload))
	req.Host = "fb.test.local"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("fallback request (no carrier): %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("X-Served-By") != "fallback" || !bytes.Equal(got, payload) {
		t.Fatalf("expected fallback response, got header=%q len=%d", resp.Header.Get("X-Served-By"), len(got))
	}
	if eng.InflightBudget().Used() != 0 {
		t.Fatalf("InflightBudget should not be touched by fallback")
	}

	// Case 2: Healthy carrier exists, but CanaryPct = 0 -> still routes to fallback without touching carrier.
	mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-fb",
		BaseEpoch:   "fb-1",
		InstanceGen: 1,
		CacheBytes:  64 << 20,
	})
	defer mc.Close()

	var carrierHits atomic.Int32
	go func() {
		for {
			st, err := mc.sess.AcceptStream(context.Background())
			if err != nil {
				return
			}
			carrierHits.Add(1)
			go func(s *edgemux.Stream) {
				defer s.Close()
				_, _ = io.Copy(io.Discard, s)
				_ = sendResponseHead(s, edgeproto.ResponseHead{
					StatusCode: http.StatusOK,
					Headers:    http.Header{"X-Served-By": []string{"carrier"}},
				})
				_, _ = s.Write([]byte("from-carrier"))
				_ = s.CloseWrite()
			}(st)
		}
	}()

	rCanary0 := rNoCarrier
	rCanary0.CanaryPct = 0
	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-fb",
		Gen:    2,
		Routes: []edgeproto.Route{rCanary0},
	})
	waitForRoute(t, eng, "fb.test.local", 2)

	req2, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1", strings.NewReader("canary0-body"))
	req2.Host = "fb.test.local"
	req2.Header.Set("Authorization", "Bearer user-1")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("canary=0 request: %v", err)
	}
	got2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.Header.Get("X-Served-By") != "fallback" || string(got2) != "canary0-body" {
		t.Fatalf("canary=0 did not fallback: header=%q body=%q", resp2.Header.Get("X-Served-By"), string(got2))
	}
	if carrierHits.Load() != 0 {
		t.Fatalf("carrier received %d hits when canary_pct=0", carrierHits.Load())
	}
	if fallbackHits.Load() != 2 {
		t.Fatalf("fallbackHits = %d, want 2", fallbackHits.Load())
	}
}

// 7. WebSocket 101 bidirectional full-duplex passthrough test.
func TestWebSocket101BidirectionalPassthrough(t *testing.T) {
	eng, secret := startTestEngine(t, edge.Config{})
	mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-ws",
		BaseEpoch:   "ws-1",
		InstanceGen: 1,
		CacheBytes:  16 << 20,
	})
	defer mc.Close()

	route := edgeproto.DefaultRoute()
	route.Host = "ws.test.local"
	route.Upstream = "http://127.0.0.1:18085"
	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-ws",
		Gen:    1,
		Routes: []edgeproto.Route{route},
	})
	waitForRoute(t, eng, "ws.test.local", 1)

	go func() {
		st, err := mc.sess.AcceptStream(context.Background())
		if err != nil {
			return
		}
		defer st.Close()
		meta, err := edgeproto.DecodeStreamOpenMeta(st.Metadata())
		if err != nil || st.Flags()&edgemux.FlagUpgrade == 0 || meta.Upgrade != "websocket" {
			return
		}
		_ = sendResponseHead(st, edgeproto.ResponseHead{
			StatusCode: http.StatusSwitchingProtocols,
			Upgrade:    true,
			Headers: http.Header{
				"Upgrade":              []string{"websocket"},
				"Connection":           []string{"Upgrade"},
				"Sec-WebSocket-Accept": []string{"test-accept-token"},
			},
		})
		// Bidirectional echo loop.
		buf := make([]byte, 1024)
		for {
			n, rerr := st.Read(buf)
			if n > 0 {
				_, _ = st.Write(append([]byte("pong:"), buf[:n]...))
			}
			if rerr != nil {
				_ = st.CloseWrite()
				return
			}
		}
	}()

	conn, err := net.DialTimeout("tcp", eng.FrontAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial front tcp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	rawReq := "GET /ws HTTP/1.1\r\n" +
		"Host: ws.test.local\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write upgrade req: %v", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read 101 response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != "test-accept-token" {
		t.Fatalf("missing Sec-WebSocket-Accept header: %v", resp.Header)
	}

	// Verify bidirectional full-duplex messages.
	for _, msg := range []string{"hello-1", "hello-2"} {
		if _, err := io.WriteString(conn, msg); err != nil {
			t.Fatalf("write ws frame: %v", err)
		}
		want := "pong:" + msg
		got := make([]byte, len(want))
		if _, err := io.ReadFull(br, got); err != nil {
			t.Fatalf("read ws echo: %v", err)
		}
		if string(got) != want {
			t.Fatalf("ws echo = %q, want %q", string(got), want)
		}
	}
}

// 8. Shadow UDS receiver test: PreEncodeSHA256 propagation + non-blocking drop on queue full.
func TestShadowUDSReceiverAndDropOnFull(t *testing.T) {
	tmpDir := t.TempDir()
	shadowSock := filepath.Join(tmpDir, "shadow.sock")

	eng, secret := startTestEngine(t, edge.Config{
		ShadowSocket:    shadowSock,
		ShadowWorkers:   1,
		ShadowQueueSize: 2,
		ShadowMaxMemory: 256 << 10,
	})

	mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-shd",
		BaseEpoch:   "shd-1",
		InstanceGen: 1,
		CacheBytes:  64 << 20,
	})
	defer mc.Close()

	route := edgeproto.DefaultRoute()
	route.Host = "shd.test.local"
	route.Upstream = "http://127.0.0.1:18086"
	route.Dedup = edgeproto.DedupEDG2
	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-shd",
		Gen:    1,
		Routes: []edgeproto.Route{route},
	})
	waitForRoute(t, eng, "shd.test.local", 1)

	decState := edg2.NewDecoderState(64<<20, edg2.DefaultRecipeBytes)
	verifiedCh := make(chan bool, 4)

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
				frameBytes, err := readInitialEDG2Frame(s)
				if err != nil {
					return
				}
				decRes, err := decState.DecodeFrame2(frameBytes, meta.OrigLen)
				if err != nil || decRes.HasMissing() {
					return
				}
				ackBytes, _ := edgeproto.EncodeEDG2Ack(edgeproto.EDG2AckPayload{
					BaseEpoch:    "shd-1",
					InstanceGen:  1,
					DecodedBytes: len(decRes.Body),
				})
				_ = s.SendControl(edgemux.FrameEDG2OK, ackBytes)

				ok := (s.Flags()&edgemux.FlagShadow != 0) &&
					meta.Shadow &&
					meta.PreEncodeSHA256 == edgeproto.ComputePreEncodeSHA256(decRes.Body)
				verifiedCh <- ok

				// Simulated SSE response (edge must drain and discard).
				_ = sendResponseHead(s, edgeproto.ResponseHead{StatusCode: http.StatusOK, SSE: true})
				_, _ = s.Write([]byte("data: shadow-heartbeat\n\n"))
				_ = s.CloseWrite()
				_, _ = io.Copy(io.Discard, s)
			}(st)
		}
	}()

	uconn, err := net.Dial("unix", shadowSock)
	if err != nil {
		t.Fatalf("dial shadow.sock: %v", err)
	}
	defer uconn.Close()

	body := makeDeterministicPayload(16<<10, 11)
	if err := edgeproto.WriteShadowEnvelope(uconn, &edgeproto.ShadowEnvelope{
		Host:   "shd.test.local",
		Method: http.MethodPost,
		Path:   "/v1/messages",
		Body:   body,
	}); err != nil {
		t.Fatalf("write shadow envelope: %v", err)
	}

	select {
	case ok := <-verifiedCh:
		if !ok {
			t.Fatalf("shadow stream failed FlagShadow / PreEncodeSHA256 verification")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for shadow stream on mock LAN")
	}

	// Wait for shadow_sent to increment.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && eng.Stats().Shadow.Sent < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	if eng.Stats().Shadow.Sent < 1 {
		t.Fatalf("shadow_sent = %d, want >= 1", eng.Stats().Shadow.Sent)
	}

	// Flood oversized envelopes (> ShadowMaxMemory=256 KiB) to verify non-blocking drop.
	bigBody := makeDeterministicPayload(300<<10, 99)
	start := time.Now()
	for range 5 {
		if err := edgeproto.WriteShadowEnvelope(uconn, &edgeproto.ShadowEnvelope{
			Host:   "shd.test.local",
			Method: http.MethodPost,
			Path:   "/v1/messages",
			Body:   bigBody,
		}); err != nil {
			t.Fatalf("write oversized shadow envelope: %v", err)
		}
	}
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("shadow writes blocked unexpectedly (%v)", elapsed)
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && eng.Stats().Shadow.Dropped < 5 {
		time.Sleep(5 * time.Millisecond)
	}
	if got := eng.Stats().Shadow.Dropped; got < 5 {
		t.Fatalf("shadow_dropped = %d, want >= 5", got)
	}
}

// 9. ExportHotState / ImportHotState across os.Pipe() round-trip test.
func TestHotStateExportImportPipeRoundTrip(t *testing.T) {
	var transcodeCalls atomic.Int32
	deterministicTranscode := func(b64 []byte) ([]byte, error) {
		transcodeCalls.Add(1)
		// Return a deterministic smaller base64 payload (< 80% of PNG size so webpstage keeps it).
		return []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("WEBP"), 128))), nil
	}

	webpCfg := webpstage.Config{
		Mode:      webpstage.ModeWebP,
		Quality:   85,
		Workers:   2,
		Wait:      2 * time.Second,
		Transcode: deterministicTranscode,
	}

	eng1, secret := startTestEngine(t, edge.Config{
		IndexBytes: 32 << 20,
		WebPConfig: webpCfg,
	})

	mc := dialMockCarrier(t, eng1.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-hot",
		BaseEpoch:   "hot-epoch-7",
		InstanceGen: 3,
		CacheBytes:  64 << 20,
	})
	defer mc.Close()

	ns1, ok := eng1.GetNodeState("lan-hot")
	if !ok {
		t.Fatalf("missing node state")
	}

	// Populate EDG2 Known + Recipes.
	sampleBody := makeDeterministicPayload(128<<10, 55)
	res1, err := ns1.GetEncoder().EncodeFrame2(sampleBody, edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatal(err)
	}
	res1.Settle(true)

	// Populate WebP stage with a >64KiB PNG base64 data URL so it gets transcoded and pinned.
	bigPNG := bytes.Repeat([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, 10000)
	pngB64 := base64.StdEncoding.EncodeToString(bigPNG)
	jsonWithImg := []byte(`{"image":"data:image/png;base64,` + pngB64 + `"}`)

	rewritten1 := ns1.WebP.Process(context.Background(), jsonWithImg)
	if !bytes.Contains(rewritten1, []byte("data:image/webp;base64,")) {
		t.Fatalf("expected webpstage to rewrite PNG to WebP")
	}
	callsBeforeExport := transcodeCalls.Load()
	if callsBeforeExport != 1 {
		t.Fatalf("transcodeCalls before export = %d, want 1", callsBeforeExport)
	}

	// Stream hot state over a real anonymous os.Pipe().
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()

	eng2 := edge.New(edge.Config{
		IndexBytes: 32 << 20,
		WebPConfig: webpCfg,
	})
	defer eng2.Close()

	exportErrCh := make(chan error, 1)
	go func() {
		err := eng1.ExportHotState(pw)
		_ = pw.Close()
		exportErrCh <- err
	}()

	if err := eng2.ImportHotState(pr); err != nil {
		t.Fatalf("ImportHotState: %v", err)
	}
	if err := <-exportErrCh; err != nil {
		t.Fatalf("ExportHotState: %v", err)
	}

	ns2, ok := eng2.GetNodeState("lan-hot")
	if !ok {
		t.Fatalf("imported engine missing lan-hot state")
	}
	if ns2.BaseEpoch() != "hot-epoch-7" || ns2.InstanceGen() != 3 {
		t.Fatalf("imported epoch/gen = (%q, %d), want (hot-epoch-7, 3)", ns2.BaseEpoch(), ns2.InstanceGen())
	}

	// Verify 100% EDG2 dedup hit rate preserved (0 literal chunks on re-encode).
	res2, err := ns2.GetEncoder().EncodeFrame2(sampleBody, edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Settle(true)
	if res2.Literals != 0 || res2.RefBytes != len(sampleBody) {
		t.Fatalf("post-import dedup degraded: literals=%d refBytes=%d want=%d", res2.Literals, res2.RefBytes, len(sampleBody))
	}

	// Verify 100% WebP format pinning preserved (cache hit without re-invoking TranscodeFunc).
	rewritten2 := ns2.WebP.Process(context.Background(), jsonWithImg)
	if !bytes.Equal(rewritten1, rewritten2) {
		t.Fatalf("post-import WebP output differs from pre-export output")
	}
	if transcodeCalls.Load() != callsBeforeExport {
		t.Fatalf("post-import WebP re-invoked transcoder (%d != %d); pinning lost", transcodeCalls.Load(), callsBeforeExport)
	}
}

// 10. Admin UDS endpoints (/healthz, /stats).
func TestAdminSocketHealthzAndStats(t *testing.T) {
	tmpDir := t.TempDir()
	adminSock := filepath.Join(tmpDir, "admin.sock")

	eng, secret := startTestEngine(t, edge.Config{
		AdminSocket: adminSock,
	})
	mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-adm",
		BaseEpoch:   "adm-1",
		InstanceGen: 1,
		CacheBytes:  32 << 20,
	})
	defer mc.Close()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", adminSock)
			},
		},
		Timeout: 3 * time.Second,
	}

	resp, err := client.Get("http://unix/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
	}

	resp2, err := client.Get("http://unix/stats")
	if err != nil {
		t.Fatalf("GET /stats: %v", err)
	}
	var snap edge.StatsSnapshot
	if err := json.NewDecoder(resp2.Body).Decode(&snap); err != nil {
		resp2.Body.Close()
		t.Fatalf("decode /stats: %v", err)
	}
	resp2.Body.Close()

	ns, ok := snap.Nodes["lan-adm"]
	if !ok || ns.HealthyCarriers != 1 || ns.BaseEpoch != "adm-1" {
		t.Fatalf("unexpected /stats node snapshot: %+v", snap.Nodes)
	}
}

func TestReadyzAdminAndFrontExposure(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	kr, err := edgeproto.NewKeyRing(secret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	dir := t.TempDir()
	adminSock := filepath.Join(dir, "admin.sock")

	// Case 1: ExposeReadyzOnFront=false (default) -> Front /readyz stays silent 404.
	engDefault := edge.New(edge.Config{
		FrontAddr:   "127.0.0.1:0",
		TunnelAddr:  "127.0.0.1:0",
		AdminSocket: adminSock,
		Keys:        kr,
	})
	if err := engDefault.Start(context.Background()); err != nil {
		t.Fatalf("Start default: %v", err)
	}
	defer engDefault.Close()

	frontResp, err := http.Get("http://" + engDefault.FrontAddr() + "/readyz")
	if err != nil {
		t.Fatalf("front GET /readyz (default): %v", err)
	}
	frontResp.Body.Close()
	if frontResp.StatusCode != http.StatusNotFound {
		t.Fatalf("front /readyz when disabled = %d, want 404", frontResp.StatusCode)
	}

	adminClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", adminSock)
			},
		},
		Timeout: 3 * time.Second,
	}

	// Before any carrier/route, Admin /readyz returns 503 no_routes.
	resp, err := adminClient.Get("http://unix/readyz")
	if err != nil {
		t.Fatalf("admin GET /readyz (empty): %v", err)
	}
	var body struct {
		Ready           bool   `json:"ready"`
		Reason          string `json:"reason"`
		HealthyCarriers int    `json:"healthy_carriers"`
		Host            string `json:"host"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || body.Ready || body.Reason != "no_routes" {
		t.Fatalf("admin /readyz empty = %d %+v, want 503 no_routes", resp.StatusCode, body)
	}

	// Case 2: ExposeReadyzOnFront=true -> both Admin and Front /readyz reflect live state.
	eng := edge.New(edge.Config{
		FrontAddr:           "127.0.0.1:0",
		TunnelAddr:          "127.0.0.1:0",
		ExposeReadyzOnFront: true,
		Keys:                kr,
	})
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Start exposed: %v", err)
	}
	defer eng.Close()

	// Connect carrier and sync route for api.example.com.
	mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      "lan-rz",
		BaseEpoch:   "rz-1",
		InstanceGen: 1,
		CacheBytes:  16 << 20,
	})
	defer mc.Close()
	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: "lan-rz",
		Gen:    1,
		Routes: []edgeproto.Route{
			{Host: "api.example.com", Upstream: "http://127.0.0.1:18080", Dedup: edgeproto.DedupEDG2},
		},
	})
	waitForRoute(t, eng, "api.example.com", 1)

	// Host-specific readyz -> 200 OK.
	r2, err := http.Get("http://" + eng.FrontAddr() + "/readyz?host=api.example.com")
	if err != nil {
		t.Fatalf("front GET /readyz?host=api.example.com: %v", err)
	}
	body = struct {
		Ready           bool   `json:"ready"`
		Reason          string `json:"reason"`
		HealthyCarriers int    `json:"healthy_carriers"`
		Host            string `json:"host"`
	}{}
	_ = json.NewDecoder(r2.Body).Decode(&body)
	r2.Body.Close()
	if r2.StatusCode != http.StatusOK || !body.Ready || body.HealthyCarriers != 1 || body.Host != "api.example.com" {
		t.Fatalf("front /readyz?host=api.example.com = %d %+v, want 200 ready=true carriers=1", r2.StatusCode, body)
	}

	// Unknown host -> 503 route_not_found.
	r3, err := http.Get("http://" + eng.FrontAddr() + "/readyz?host=unknown.example.com")
	if err != nil {
		t.Fatalf("front GET /readyz?host=unknown: %v", err)
	}
	body = struct {
		Ready           bool   `json:"ready"`
		Reason          string `json:"reason"`
		HealthyCarriers int    `json:"healthy_carriers"`
		Host            string `json:"host"`
	}{}
	_ = json.NewDecoder(r3.Body).Decode(&body)
	r3.Body.Close()
	if r3.StatusCode != http.StatusServiceUnavailable || body.Ready || body.Reason != "route_not_found" {
		t.Fatalf("front /readyz unknown host = %d %+v, want 503 route_not_found", r3.StatusCode, body)
	}

	// Global readyz -> 200 OK.
	r4, err := http.Get("http://" + eng.FrontAddr() + "/readyz")
	if err != nil {
		t.Fatalf("front GET /readyz global: %v", err)
	}
	r4.Body.Close()
	if r4.StatusCode != http.StatusOK {
		t.Fatalf("front global /readyz = %d, want 200", r4.StatusCode)
	}

	// Closing carrier -> 503 no_healthy_carrier.
	mc.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ready, reason, _ := eng.IsReady("api.example.com")
		if !ready && reason == "no_healthy_carrier" {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	ready, reason, hc := eng.IsReady("api.example.com")
	t.Fatalf("expected IsReady=(false, no_healthy_carrier) after carrier close, got (%v, %q, %d)", ready, reason, hc)
}
