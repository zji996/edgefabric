package edge_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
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
	"github.com/zji996/edgefabric/internal/hotreload"
)

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

// mockSegResult captures the decoded body and wire-level protocol events seen
// by a mock LAN peer handling a DedupEDG2Stream request.
type mockSegResult struct {
	meta          edgeproto.StreamOpenMeta
	decoded       []byte
	dataSegs      int
	retrySegs     int
	sawFinalFlag  bool
	sawEOF        bool
	sawAbort      bool
	abortStatus   uint16
	abortReason   string
	retryFrames   [][]byte
	err           error
}

// serveMockSegmentedStream runs a LAN-side EDG2_STREAM decoder on st.
// If onSeg is non-nil, it is called for each SEG_DATA/SEG_RETRY before sending
// FrameEDG2OK and can inject custom actions (e.g. missing keys or early OpenAck).
func serveMockSegmentedStream(
	st *edgemux.Stream,
	dec *edg2.DecoderState,
	onSeg func(hdr edgeproto.SegRecordHeader, frame []byte, segOrigLen int, res *edg2.DecodeResult) (handled bool),
) mockSegResult {
	var out mockSegResult
	meta, err := edgeproto.DecodeStreamOpenMeta(st.Metadata())
	if err != nil {
		out.err = err
		return out
	}
	out.meta = meta

	var bodyBuf bytes.Buffer
	var decScratch []byte

	for {
		hdr, err := edgeproto.ReadSegRecordHeader(st)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			out.err = err
			return out
		}
		payload := make([]byte, hdr.Length)
		if hdr.Length > 0 {
			if _, err := io.ReadFull(st, payload); err != nil {
				out.err = err
				return out
			}
		}

		switch hdr.Kind {
		case edgeproto.SegRecordData, edgeproto.SegRecordRetry:
			if len(payload) < 4 {
				out.err = errors.New("short segment payload")
				return out
			}
			segOrigLen := int(binary.BigEndian.Uint32(payload[0:4]))
			frame := payload[4:]
			if hdr.Kind == edgeproto.SegRecordData {
				out.dataSegs++
			} else {
				out.retrySegs++
				cp := make([]byte, len(frame))
				copy(cp, frame)
				out.retryFrames = append(out.retryFrames, cp)
			}

			res, derr := dec.DecodeSegment2(frame, segOrigLen, decScratch[:0])
			if derr != nil {
				out.err = derr
				return out
			}
			if onSeg != nil && onSeg(hdr, frame, segOrigLen, res) {
				continue
			}
			if res.HasMissing() {
				mpBytes, _ := edgeproto.EncodeEDG2Missing(edgeproto.EDG2MissingPayload{
					SegIndex: hdr.SegIndex,
					Missing:  res.MissingKeys,
				})
				_ = st.SendControl(edgemux.FrameEDG2Missing, mpBytes)
				continue
			}
			decScratch = res.Body
			bodyBuf.Write(res.Body)

			ackBytes, _ := edgeproto.EncodeEDG2Ack(edgeproto.EDG2AckPayload{
				SegIndex:     hdr.SegIndex,
				DecodedBytes: len(res.Body),
			})
			_ = st.SendControl(edgemux.FrameEDG2OK, ackBytes)

			if hdr.Flags&edgeproto.FlagSegFinal != 0 {
				out.sawFinalFlag = true
				out.decoded = bodyBuf.Bytes()
				return out
			}

		case edgeproto.SegRecordEOF:
			out.sawEOF = true
			out.decoded = bodyBuf.Bytes()
			return out

		case edgeproto.SegRecordAbort:
			out.sawAbort = true
			if len(payload) >= 2 {
				out.abortStatus = binary.BigEndian.Uint16(payload[0:2])
				out.abortReason = string(payload[2:])
			}
			out.decoded = bodyBuf.Bytes()
			return out
		}
	}
	out.decoded = bodyBuf.Bytes()
	return out
}

// TestStrictGuardrailMatrix verifies all 6 silent-plaintext-leak guardrails under
// strict_dedup: true and asserts TotalPlainBypassBytes == 0 and exact /stats accounting.
func TestStrictGuardrailMatrix(t *testing.T) {
	eng, secret := startTestEngine(t, edge.Config{
		StrictDedup:        true,
		InflightLimitBytes: 12 << 20, // enough for 1 concurrent stream, easy to saturate for busy test
		InflightWait:       40 * time.Millisecond,
		RetryAfterSeconds:  3,
	})

	nodeID := "lan-strict-1"
	mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:      nodeID,
		BaseEpoch:   "strict-ep-1",
		InstanceGen: 1,
		CacheBytes:  32 << 20,
		Capabilities: []string{
			edgeproto.CapEDG2,
			edgeproto.CapEDG2Stream,
			edgeproto.CapZstd,
		},
	})
	defer mc.Close()

	routeEDG2 := edgeproto.DefaultRoute()
	routeEDG2.Host = "strict.api.local"
	routeEDG2.Upstream = "http://127.0.0.1:18080"
	routeEDG2.Dedup = edgeproto.DedupEDG2
	routeEDG2.MaxBodyMiB = 3 // 3 MiB max so we can test 2-segment decompression overrun (413 + SEG_ABORT)

	routeOff := edgeproto.DefaultRoute()
	routeOff.Host = "off.api.local"
	routeOff.Upstream = "http://127.0.0.1:18080"
	routeOff.Dedup = edgeproto.DedupOff

	routeWSAllowed := edgeproto.DefaultRoute()
	routeWSAllowed.Host = "wsok.api.local"
	routeWSAllowed.Upstream = "http://127.0.0.1:18080"
	routeWSAllowed.AllowUpgrade = boolPtr(true)

	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: nodeID,
		Gen:    1,
		Routes: []edgeproto.Route{routeEDG2, routeOff, routeWSAllowed},
	})
	waitForRoute(t, eng, "strict.api.local", 1)

	dec := edg2.NewDecoderState(32<<20, 4<<20)
	var abortEventsMu sync.Mutex
	var abortEvents []mockSegResult
	var streamModesMu sync.Mutex
	var streamModes []edgeproto.DedupMode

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
				streamModesMu.Lock()
				streamModes = append(streamModes, meta.DedupMode)
				streamModesMu.Unlock()

				if meta.Upgrade != "" {
					_ = sendResponseHead(s, edgeproto.ResponseHead{
						StatusCode: http.StatusSwitchingProtocols,
						Upgrade:    true,
						Headers: http.Header{
							"Upgrade":    {"websocket"},
							"Connection": {"Upgrade"},
						},
					})
					_ = s.CloseWrite()
					return
				}

				if meta.DedupMode == edgeproto.DedupEDG2Stream {
					res := serveMockSegmentedStream(s, dec, nil)
					if res.sawAbort {
						abortEventsMu.Lock()
						abortEvents = append(abortEvents, res)
						abortEventsMu.Unlock()
						return
					}
					if res.err != nil {
						return
					}
					_ = sendResponseHead(s, edgeproto.ResponseHead{
						StatusCode: http.StatusOK,
						Headers:    http.Header{"X-Body-Coding": {meta.BodyCoding}},
					})
					_, _ = s.Write([]byte("len=" + itoa(len(res.decoded))))
					_ = s.CloseWrite()
					return
				}

				// Passthrough (only empty-body GET should reach here).
				body, _ := io.ReadAll(s)
				_ = sendResponseHead(s, edgeproto.ResponseHead{StatusCode: http.StatusOK})
				_, _ = s.Write([]byte("pass=" + itoa(len(body))))
				_ = s.CloseWrite()
			}(st)
		}
	}()

	client := &http.Client{Timeout: 10 * time.Second}

	// 1. Busy (InflightBudget saturated) -> 503 + Retry-After, zero plaintext bypass.
	{
		held := eng.InflightBudget().Take(eng.InflightBudget().Limit())
		if held == nil {
			t.Fatal("failed to saturate inflight budget")
		}
		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/busy", strings.NewReader("payload-while-busy"))
		req.Host = "strict.api.local"
		resp, err := client.Do(req)
		held.Free()
		if err != nil {
			t.Fatalf("busy req: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("busy status = %d, want 503", resp.StatusCode)
		}
		if got := resp.Header.Get("Retry-After"); got != "3" {
			t.Fatalf("busy Retry-After = %q, want 3", got)
		}
	}

	// 2. Transfer-Encoding: chunked (ContentLength == -1) -> enters EDG2_STREAM cleanly.
	{
		chunkPayload := bytes.Repeat([]byte("chunked-llm-prompt-"), 200)
		pr, pw := io.Pipe()
		go func() {
			_, _ = pw.Write(chunkPayload[:1000])
			_, _ = pw.Write(chunkPayload[1000:])
			_ = pw.Close()
		}()
		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/chunked", pr)
		req.Host = "strict.api.local"
		req.ContentLength = -1
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("chunked req: %v", err)
		}
		gotBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("chunked status = %d, want 200", resp.StatusCode)
		}
		want := "len=" + itoa(len(chunkPayload))
		if string(gotBody) != want {
			t.Fatalf("chunked resp = %q, want %q", gotBody, want)
		}
	}

	// 3. Small body (1B..MinChunk) and non-POST/PUT/PATCH (DELETE) with body -> EDG2_STREAM.
	{
		req, _ := http.NewRequest(http.MethodDelete, "http://"+eng.FrontAddr()+"/v1/small", strings.NewReader("tiny"))
		req.Host = "strict.api.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("small delete req: %v", err)
		}
		gotBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(gotBody) != "len=4" {
			t.Fatalf("small delete status=%d body=%q, want 200 len=4", resp.StatusCode, gotBody)
		}
	}

	// 4. Content-Encoding: gzip -> streaming decompressed into EDG2_STREAM.
	{
		plain := bytes.Repeat([]byte("gzip-prompt-data-"), 300)
		var gzBuf bytes.Buffer
		gw := gzip.NewWriter(&gzBuf)
		_, _ = gw.Write(plain)
		_ = gw.Close()

		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/gzip", bytes.NewReader(gzBuf.Bytes()))
		req.Host = "strict.api.local"
		req.Header.Set("Content-Encoding", "gzip")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("gzip req: %v", err)
		}
		gotBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(gotBody) != "len="+itoa(len(plain)) {
			t.Fatalf("gzip status=%d body=%q", resp.StatusCode, gotBody)
		}
		if got := resp.Header.Get("X-Body-Coding"); got != "gzip" {
			t.Fatalf("gzip X-Body-Coding = %q, want gzip", got)
		}
	}

	// 5. Corrupt zstd -> 400 Bad Request + rejected_400_corrupt_encoding.
	{
		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/corrupt-zstd", strings.NewReader("not-a-valid-zstd-frame-at-all"))
		req.Host = "strict.api.local"
		req.Header.Set("Content-Encoding", "zstd")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("corrupt zstd req: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("corrupt zstd status = %d, want 400", resp.StatusCode)
		}
	}

	// 6. Zstd decompression overrun mid-stream (> 3 MiB max_body_mib, after seg 0 already opened stream)
	//    -> 413 Request Entity Too Large + SEG_ABORT(413) delivered to LAN.
	{
		// 4 MiB highly compressible payload: compressed < 10 KiB, decompressed > 3 MiB max_body_mib.
		// Seg 0 (~2 MiB) opens stream and gets confirmed; Seg 1 exceeds 3 MiB and triggers SEG_ABORT(413).
		bigPlain := bytes.Repeat([]byte("A"), 4<<20)
		zw, _ := zstd.NewWriter(nil)
		compressed := zw.EncodeAll(bigPlain, nil)
		zw.Close()

		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/zstd-bomb", bytes.NewReader(compressed))
		req.Host = "strict.api.local"
		req.Header.Set("Content-Encoding", "zstd")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("zstd bomb req: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("zstd bomb status = %d, want 413", resp.StatusCode)
		}

		// Wait briefly for mock LAN to record the SEG_ABORT frame.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			abortEventsMu.Lock()
			n := len(abortEvents)
			abortEventsMu.Unlock()
			if n > 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		abortEventsMu.Lock()
		if len(abortEvents) != 1 || abortEvents[0].abortStatus != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 1 SEG_ABORT(413), got %+v", abortEvents)
		}
		abortEventsMu.Unlock()
	}

	// 7. Content-Encoding: br -> 503 + Retry-After + rejected_503_by_reason["ce_other"].
	{
		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/br", strings.NewReader("brotli-payload"))
		req.Host = "strict.api.local"
		req.Header.Set("Content-Encoding", "br")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("br req: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("br status = %d, want 503", resp.StatusCode)
		}
		if got := resp.Header.Get("Retry-After"); got != "3" {
			t.Fatalf("br Retry-After = %q, want 3", got)
		}
	}

	// 8. Unauthorized Upgrade: websocket on strict route -> 403 Forbidden + upgrade_disallowed.
	{
		conn, err := net.DialTimeout("tcp", eng.FrontAddr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial front: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		rawReq := "GET /ws HTTP/1.1\r\nHost: strict.api.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
		_, _ = io.WriteString(conn, rawReq)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil {
			t.Fatalf("read disallowed upgrade resp: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("disallowed upgrade status = %d, want 403", resp.StatusCode)
		}
	}

	// 8b. Explicitly authorized allow_upgrade: true route succeeds with 101.
	{
		conn, err := net.DialTimeout("tcp", eng.FrontAddr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial front: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		rawReq := "GET /ws HTTP/1.1\r\nHost: wsok.api.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
		_, _ = io.WriteString(conn, rawReq)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil {
			t.Fatalf("read allowed upgrade resp: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("allowed upgrade status = %d, want 101", resp.StatusCode)
		}
	}

	// 9. dedup: off with non-empty body on strict_dedup egress -> 503 + route_off_strict.
	{
		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/off", strings.NewReader("non-empty-body"))
		req.Host = "off.api.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("dedup off non-empty req: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("dedup off non-empty status = %d, want 503", resp.StatusCode)
		}
		if got := resp.Header.Get("Retry-After"); got != "3" {
			t.Fatalf("dedup off Retry-After = %q, want 3", got)
		}
	}

	// 9b. Empty-body GET on dedup: off route still works with 0 plaintext bypass bytes.
	{
		req, _ := http.NewRequest(http.MethodGet, "http://"+eng.FrontAddr()+"/v1/ping", nil)
		req.Host = "off.api.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("empty get req: %v", err)
		}
		gotBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(gotBody) != "pass=0" {
			t.Fatalf("empty get status=%d body=%q, want 200 pass=0", resp.StatusCode, gotBody)
		}
	}

	// Verify /stats ledger closure and ZERO plaintext bypass bytes across the entire matrix.
	snap := eng.Stats()
	if !snap.StrictDedup {
		t.Fatalf("Stats().StrictDedup = false, want true")
	}
	if snap.TotalPlainBypassBytes != 0 {
		t.Fatalf("Stats().TotalPlainBypassBytes = %d, want 0", snap.TotalPlainBypassBytes)
	}
	ns, ok := snap.Nodes[nodeID]
	if !ok {
		t.Fatalf("node %q missing from stats", nodeID)
	}
	if ns.EDG2StreamRequests != 4 { // chunked + small DELETE + gzip + zstd-bomb (opened stream at seg 0)
		t.Fatalf("EDG2StreamRequests = %d, want 4", ns.EDG2StreamRequests)
	}
	if ns.Rejected400CorruptEncoding != 1 {
		t.Fatalf("Rejected400CorruptEncoding = %d, want 1", ns.Rejected400CorruptEncoding)
	}
	if ns.Rejected413Requests != 1 || ns.Rejected413Bytes == 0 {
		t.Fatalf("Rejected413Requests=%d Rejected413Bytes=%d, want 1 and >0", ns.Rejected413Requests, ns.Rejected413Bytes)
	}
	if ns.Rejected503Busy != 1 || ns.Rejected503ByReason["busy"] != 1 {
		t.Fatalf("Rejected503Busy=%d by_reason[busy]=%d, want 1", ns.Rejected503Busy, ns.Rejected503ByReason["busy"])
	}
	if ns.Rejected503ByReason["ce_other"] != 1 {
		t.Fatalf("by_reason[ce_other] = %d, want 1", ns.Rejected503ByReason["ce_other"])
	}
	if ns.Rejected503ByReason["upgrade_disallowed"] != 1 {
		t.Fatalf("by_reason[upgrade_disallowed] = %d, want 1", ns.Rejected503ByReason["upgrade_disallowed"])
	}
	if ns.Rejected503ByReason["route_off_strict"] != 1 {
		t.Fatalf("by_reason[route_off_strict] = %d, want 1", ns.Rejected503ByReason["route_off_strict"])
	}
	for reason, n := range ns.PlainBypassBytesByReason {
		if n != 0 {
			t.Fatalf("PlainBypassBytesByReason[%q] = %d, want 0", reason, n)
		}
	}
}

// TestStrictGuardrailZstdBypass verifies on_dedup_bypass: zstd allows known bodies
// <= max_zstd_bypass_mib to degrade to streaming zstd and rejects larger bodies with 503.
func TestStrictGuardrailZstdBypass(t *testing.T) {
	eng, secret := startTestEngine(t, edge.Config{
		StrictDedup:        true,
		OnDedupBypass:      edgeproto.BypassZstd,
		MaxZstdBypassMiB:   1, // 1 MiB cap
		InflightLimitBytes: 12 << 20,
		InflightWait:       20 * time.Millisecond,
	})

	nodeID := "lan-zstd-bypass"
	mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:       nodeID,
		BaseEpoch:    "zb-1",
		InstanceGen:  1,
		CacheBytes:   16 << 20,
		Capabilities: []string{edgeproto.CapEDG2, edgeproto.CapEDG2Stream, edgeproto.CapZstd},
	})
	defer mc.Close()

	route := edgeproto.DefaultRoute()
	route.Host = "zb.api.local"
	route.Upstream = "http://127.0.0.1:18080"
	route.Dedup = edgeproto.DedupEDG2
	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: nodeID,
		Gen:    1,
		Routes: []edgeproto.Route{route},
	})
	waitForRoute(t, eng, "zb.api.local", 1)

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
				if meta.DedupMode != edgeproto.DedupZstd {
					_ = sendResponseHead(s, edgeproto.ResponseHead{StatusCode: http.StatusInternalServerError})
					_ = s.CloseWrite()
					return
				}
				zr, err := zstd.NewReader(s)
				if err != nil {
					return
				}
				plain, _ := io.ReadAll(zr)
				zr.Close()
				_ = sendResponseHead(s, edgeproto.ResponseHead{StatusCode: http.StatusOK})
				_, _ = s.Write([]byte("zstd=" + itoa(len(plain))))
				_ = s.CloseWrite()
			}(st)
		}
	}()

	// Saturate budget to force busy bypass.
	held := eng.InflightBudget().Take(eng.InflightBudget().Limit())
	defer held.Free()

	client := &http.Client{Timeout: 5 * time.Second}

	// 1. 64 KiB (<= 1 MiB cap) -> degrades to streaming zstd.
	smallBody := bytes.Repeat([]byte("z"), 64<<10)
	req1, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/z", bytes.NewReader(smallBody))
	req1.Host = "zb.api.local"
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("small busy zstd bypass: %v", err)
	}
	b1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || string(b1) != "zstd="+itoa(len(smallBody)) {
		t.Fatalf("small busy zstd bypass status=%d body=%q", resp1.StatusCode, b1)
	}

	// 2. 2 MiB (> 1 MiB cap) -> rejected with 503 + zstd_bypass_too_large.
	bigBody := bytes.Repeat([]byte("Z"), 2<<20)
	req2, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/zbig", bytes.NewReader(bigBody))
	req2.Host = "zb.api.local"
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("big busy zstd bypass: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("big busy zstd bypass status = %d, want 503", resp2.StatusCode)
	}

	snap := eng.Stats()
	if snap.TotalPlainBypassBytes != 0 {
		t.Fatalf("TotalPlainBypassBytes = %d, want 0", snap.TotalPlainBypassBytes)
	}
	ns := snap.Nodes[nodeID]
	if ns.ZstdBypassRequestsByReason["busy"] != 1 || ns.ZstdBypassBytesByReason["busy"] != uint64(len(smallBody)) {
		t.Fatalf("zstd bypass stats = req:%d bytes:%d, want 1 / %d",
			ns.ZstdBypassRequestsByReason["busy"], ns.ZstdBypassBytesByReason["busy"], len(smallBody))
	}
	if ns.Rejected503ByReason["zstd_bypass_too_large"] != 1 {
		t.Fatalf("zstd_bypass_too_large = %d, want 1", ns.Rejected503ByReason["zstd_bypass_too_large"])
	}
}

// TestEDG2SegmentedProtocol covers multi-segment SEG_DATA + FlagSegFinal,
// 2-round SEG_RETRY with EncodeLiteralSegment2 (zero plaintext), early FrameOpenAck,
// and 1-RTT InflightBudget release before upstream emits response headers.
func TestEDG2SegmentedProtocol(t *testing.T) {
	eng, secret := startTestEngine(t, edge.Config{
		StrictDedup:        true,
		InflightLimitBytes: 32 << 20,
	})

	nodeID := "lan-seg-proto"
	mc := dialMockCarrier(t, eng.TunnelAddr(), "", secret, edgeproto.HelloPayload{
		NodeID:       nodeID,
		BaseEpoch:    "seg-ep-1",
		InstanceGen:  1,
		CacheBytes:   32 << 20,
		Capabilities: []string{edgeproto.CapEDG2, edgeproto.CapEDG2Stream, edgeproto.CapZstd},
	})
	defer mc.Close()

	route := edgeproto.DefaultRoute()
	route.Host = "seg.api.local"
	route.Upstream = "http://127.0.0.1:18080"
	route.Dedup = edgeproto.DedupEDG2
	route.MaxBodyMiB = 16
	sendRouteSync(t, mc.sess, edgeproto.RouteSyncPayload{
		NodeID: nodeID,
		Gen:    1,
		Routes: []edgeproto.Route{route},
	})
	waitForRoute(t, eng, "seg.api.local", 1)

	dec := edg2.NewDecoderState(32<<20, 4<<20)

	// Channels for test coordination.
	releaseRespCh := make(chan struct{})
	ackDoneCh := make(chan struct{})
	var lastResultMu sync.Mutex
	var lastResult mockSegResult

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
				switch meta.Path {
				case "/multi":
					res := serveMockSegmentedStream(s, dec, nil)
					lastResultMu.Lock()
					lastResult = res
					lastResultMu.Unlock()
					if res.err != nil {
						return
					}
					_ = sendResponseHead(s, edgeproto.ResponseHead{StatusCode: http.StatusOK})
					_, _ = s.Write([]byte("ok:" + itoa(len(res.decoded))))
					_ = s.CloseWrite()

				case "/retry-literal":
					// Force 2 rounds of FrameEDG2Missing on seg 0 so Edge exercises:
					//   round 1 -> EncodeSegment2 (SEG_RETRY)
					//   round 2 -> EncodeLiteralSegment2 (SEG_RETRY, all-'L' zstd EDG2 frame)
					var missCount atomic.Int32
					res := serveMockSegmentedStream(s, dec, func(hdr edgeproto.SegRecordHeader, frame []byte, segOrigLen int, dres *edg2.DecodeResult) bool {
						if hdr.SegIndex == 0 && missCount.Add(1) <= 2 {
							mpBytes, _ := edgeproto.EncodeEDG2Missing(edgeproto.EDG2MissingPayload{
								SegIndex: hdr.SegIndex,
								ResetAll: true,
							})
							_ = s.SendControl(edgemux.FrameEDG2Missing, mpBytes)
							return true
						}
						return false
					})
					lastResultMu.Lock()
					lastResult = res
					lastResultMu.Unlock()
					if res.err != nil {
						return
					}
					_ = sendResponseHead(s, edgeproto.ResponseHead{StatusCode: http.StatusOK})
					_, _ = s.Write([]byte("retried:" + itoa(len(res.decoded))))
					_ = s.CloseWrite()

				case "/early-ack":
					// On seg 0, immediately return early FrameOpenAck(429) without sending EDG2OK.
					_ = serveMockSegmentedStream(s, dec, func(hdr edgeproto.SegRecordHeader, frame []byte, segOrigLen int, dres *edg2.DecodeResult) bool {
						_ = sendResponseHead(s, edgeproto.ResponseHead{StatusCode: http.StatusTooManyRequests})
						_, _ = s.Write([]byte("rate-limited"))
						_ = s.CloseWrite()
						return true
					})

				case "/budget-1rtt":
					res := serveMockSegmentedStream(s, dec, nil)
					if res.err != nil {
						return
					}
					// Signal test that all segments were ACKed, then hold response until released.
					close(ackDoneCh)
					<-releaseRespCh
					_ = sendResponseHead(s, edgeproto.ResponseHead{StatusCode: http.StatusOK})
					_, _ = s.Write([]byte("sse-done"))
					_ = s.CloseWrite()
				}
			}(st)
		}
	}()

	client := &http.Client{Timeout: 15 * time.Second}

	// Deterministic 5 MiB body (splits across >= 3 FastCDC-aligned 2 MiB segments).
	body5MiB := make([]byte, 5<<20)
	for i := range body5MiB {
		body5MiB[i] = byte((i*31 + i/257) & 0xff)
	}

	// 1. Multi-segment SEG_DATA + FlagSegFinal (2 rounds to verify dedup on 2nd round).
	var wireAfterFirst uint64
	for round := 1; round <= 2; round++ {
		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/multi", bytes.NewReader(body5MiB))
		req.Host = "seg.api.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("multi round %d: %v", round, err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(got) != "ok:"+itoa(len(body5MiB)) {
			t.Fatalf("multi round %d status=%d body=%q", round, resp.StatusCode, got)
		}
		lastResultMu.Lock()
		res := lastResult
		lastResultMu.Unlock()
		if res.dataSegs < 3 || !res.sawFinalFlag {
			t.Fatalf("multi round %d dataSegs=%d sawFinalFlag=%v, want >=3 and true", round, res.dataSegs, res.sawFinalFlag)
		}
		if !bytes.Equal(res.decoded, body5MiB) {
			t.Fatalf("multi round %d decoded payload mismatch", round)
		}
		ns := eng.Stats().Nodes[nodeID]
		if round == 1 {
			wireAfterFirst = ns.WireBytes
		} else {
			round2Wire := ns.WireBytes - wireAfterFirst
			if round2Wire > 128<<10 {
				t.Fatalf("multi round 2 wire bytes = %d, want < 128 KiB (dedup)", round2Wire)
			}
		}
	}

	// 2. 2-round SEG_RETRY with EncodeLiteralSegment2 (zero plaintext).
	{
		payload := bytes.Repeat([]byte("retry-literal-segment-check-"), 2000)
		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/retry-literal", bytes.NewReader(payload))
		req.Host = "seg.api.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("retry-literal: %v", err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(got) != "retried:"+itoa(len(payload)) {
			t.Fatalf("retry-literal status=%d body=%q", resp.StatusCode, got)
		}
		lastResultMu.Lock()
		res := lastResult
		lastResultMu.Unlock()
		if res.retrySegs != 2 || len(res.retryFrames) != 2 {
			t.Fatalf("retrySegs = %d, want 2", res.retrySegs)
		}
		// 2nd retry frame MUST be a valid compressed EDG2 literal frame (starts with "EDG2", comp=zstd), NOT raw plaintext.
		litFrame := res.retryFrames[1]
		if len(litFrame) < 5 || string(litFrame[:4]) != edg2.FrameMagic2 || litFrame[4] != edg2.EDG2CompZstd {
			t.Fatalf("2nd retry frame header = %x, want EDG2+zstd", litFrame[:min(8, len(litFrame))])
		}
		// Decoding the 2nd retry frame against an EMPTY cache must succeed with zero missing keys!
		freshDec := edg2.NewDecoderState(16<<20, 4<<20)
		dres, derr := freshDec.DecodeSegment2(litFrame, len(payload), nil)
		if derr != nil || dres.HasMissing() || !bytes.Equal(dres.Body, payload) {
			t.Fatalf("literal retry frame did not decode cleanly on empty cache: err=%v missing=%d", derr, len(dres.MissingKeys))
		}
		if eng.Stats().TotalPlainBypassBytes != 0 {
			t.Fatalf("TotalPlainBypassBytes = %d after literal retry, want 0", eng.Stats().TotalPlainBypassBytes)
		}
		if eng.Stats().Nodes[nodeID].EDG2StreamSegmentRetries < 2 {
			t.Fatalf("EDG2StreamSegmentRetries = %d, want >= 2", eng.Stats().Nodes[nodeID].EDG2StreamSegmentRetries)
		}
	}

	// 3. Early FrameOpenAck(429) aborts reading remaining client body and forwards 429.
	{
		pr, pw := io.Pipe()
		writeErrCh := make(chan error, 1)
		go func() {
			// Write 2.5 MiB so seg 0 is filled and sent, while seg 1 blocks waiting for more data.
			chunk := bytes.Repeat([]byte("E"), 64<<10)
			for i := 0; i < 40; i++ {
				if _, err := pw.Write(chunk); err != nil {
					writeErrCh <- err
					return
				}
			}
			// Keep pipe open until early response arrives.
			time.Sleep(5 * time.Second)
			_ = pw.Close()
			writeErrCh <- nil
		}()

		req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/early-ack", pr)
		req.Host = "seg.api.local"
		req.ContentLength = -1
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("early-ack: %v", err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		_ = pw.Close()
		if resp.StatusCode != http.StatusTooManyRequests || string(got) != "rate-limited" {
			t.Fatalf("early-ack status=%d body=%q, want 429 rate-limited", resp.StatusCode, got)
		}
	}

	// 4. 1-RTT InflightBudget release: budget drops to 0 immediately after FrameEDG2OK
	//    even while upstream has not yet sent response headers (long SSE).
	{
		respDone := make(chan error, 1)
		go func() {
			req, _ := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/budget-1rtt", bytes.NewReader(bytes.Repeat([]byte("S"), 64<<10)))
			req.Host = "seg.api.local"
			resp, err := client.Do(req)
			if err != nil {
				respDone <- err
				return
			}
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				respDone <- errors.New("unexpected status")
				return
			}
			respDone <- nil
		}()

		select {
		case <-ackDoneCh:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for EDG2OK")
		}

		// Poll briefly for Edge goroutine to run share.Free() right after receiving EDG2OK.
		deadline := time.Now().Add(2 * time.Second)
		for eng.InflightBudget().Used() != 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if used := eng.InflightBudget().Used(); used != 0 {
			close(releaseRespCh)
			t.Fatalf("InflightBudget().Used() = %d while awaiting slow response, want 0 (1-RTT release)", used)
		}
		close(releaseRespCh)
		if err := <-respDone; err != nil {
			t.Fatalf("budget-1rtt request failed: %v", err)
		}
	}
}

// TestEdgeSDNotifyIntegration verifies Engine.Start sends READY=1 on cold start,
// Engine.TriggerUpgrade sends RELOADING=1 -> READY=1 on failed upgrade, and
// Engine.Drain sends STOPPING=1 on non-upgrade shutdown.
func TestEdgeSDNotifyIntegration(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "notify.sock")
	laddr := &net.UnixAddr{Name: sockPath, Net: "unixgram"}
	conn, err := net.ListenUnixgram("unixgram", laddr)
	if err != nil {
		t.Fatalf("listen unixgram: %v", err)
	}
	defer conn.Close()

	msgsCh := make(chan string, 16)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			msgsCh <- string(buf[:n])
		}
	}()

	t.Setenv(hotreload.EnvNotifySocket, sockPath)

	secret := []byte("0123456789abcdef0123456789abcdef")
	kr, err := edgeproto.NewKeyRing(secret, nil)
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	eng := edge.New(edge.Config{
		FrontNetwork:  "tcp",
		FrontAddr:     "127.0.0.1:0",
		TunnelNetwork: "tcp",
		TunnelAddr:    "127.0.0.1:0",
		Keys:          kr,
	})
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("engine start: %v", err)
	}

	readMsg := func(wantSubstr string) string {
		t.Helper()
		select {
		case msg := <-msgsCh:
			if !strings.Contains(msg, wantSubstr) {
				t.Fatalf("sd_notify msg = %q, want substring %q", msg, wantSubstr)
			}
			return msg
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for sd_notify containing %q", wantSubstr)
			return ""
		}
	}

	// 1. Cold start -> READY=1.
	readMsg("READY=1")

	// 2. Failed upgrade -> RELOADING=1 followed by recovery READY=1.
	nonExistentBin := filepath.Join(t.TempDir(), "no-such-edgefabric-binary")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, upErr := eng.TriggerUpgrade(ctx, hotreload.WithBinaryPath(nonExistentBin))
	cancel()
	if upErr == nil {
		t.Fatal("expected TriggerUpgrade with non-existent binary to fail")
	}
	readMsg("RELOADING=1")
	readMsg("READY=1")

	// 3. Normal non-upgrade Drain -> STOPPING=1.
	dCtx, dCancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = eng.Drain(dCtx)
	dCancel()
	readMsg("STOPPING=1")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// Keep os imported if needed.
var _ = os.ErrNotExist
