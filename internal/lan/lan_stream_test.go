package lan

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/klauspost/compress/zstd"
)

func writeSegRecord(ctx context.Context, st *edgemux.Stream, kind, flags byte, segIdx uint32, segOrigLen uint32, frame []byte) error {
	hdr := edgeproto.SegRecordHeader{
		Kind:     kind,
		Flags:    flags,
		SegIndex: segIdx,
		Length:   uint32(4 + len(frame)),
	}
	if err := edgeproto.WriteSegRecordHeader(ctx, st, hdr); err != nil {
		return err
	}
	var origBuf [4]byte
	binary.BigEndian.PutUint32(origBuf[:], segOrigLen)
	if _, err := st.WriteContext(ctx, origBuf[:]); err != nil {
		return err
	}
	for len(frame) > 0 {
		n, err := st.WriteContext(ctx, frame)
		if err != nil {
			return err
		}
		frame = frame[n:]
	}
	return nil
}

func writeSegEOF(ctx context.Context, st *edgemux.Stream, totalOrig uint64, shadowSHA256 *[32]byte) error {
	length := uint32(8)
	if shadowSHA256 != nil {
		length = 40
	}
	if err := edgeproto.WriteSegRecordHeader(ctx, st, edgeproto.SegRecordHeader{
		Kind:   edgeproto.SegRecordEOF,
		Length: length,
	}); err != nil {
		return err
	}
	var payload [40]byte
	binary.BigEndian.PutUint64(payload[0:8], totalOrig)
	if shadowSHA256 != nil {
		copy(payload[8:40], shadowSHA256[:])
	}
	_, err := st.WriteContext(ctx, payload[:length])
	return err
}

func writeSegAbort(ctx context.Context, st *edgemux.Stream, status uint16, reason string) error {
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload[0:2], status)
	copy(payload[2:], reason)
	if err := edgeproto.WriteSegRecordHeader(ctx, st, edgeproto.SegRecordHeader{
		Kind:   edgeproto.SegRecordAbort,
		Length: uint32(len(payload)),
	}); err != nil {
		return err
	}
	_, err := st.WriteContext(ctx, payload)
	return err
}

func newTestKeyRing(t *testing.T) *edgeproto.KeyRing {
	t.Helper()
	kr, err := edgeproto.NewKeyRing([]byte("stream-test-secret-0123456789abc"), nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	return kr
}

func openMetaStream(ctx context.Context, sess *edgemux.Session, meta []byte) (*edgemux.Stream, error) {
	return sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta})
}

func makeDeterministicPayload(size int, seed byte) []byte {
	out := make([]byte, size)
	// Mix patterned blocks and pseudo-random bytes so FastCDC produces many chunks.
	var x uint64 = 0x9e3779b97f4a7c15 ^ uint64(seed)*0x100000001b3
	for i := 0; i < size; i += 8 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		rem := size - i
		if rem >= 8 {
			binary.LittleEndian.PutUint64(out[i:i+8], x)
		} else {
			var tmp [8]byte
			binary.LittleEndian.PutUint64(tmp[:], x)
			copy(out[i:], tmp[:rem])
		}
	}
	return out
}

func TestEDG2StreamFastPathExactContentLength(t *testing.T) {
	kr := newTestKeyRing(t)
	edgeSrv := newMockEdgeServer(t, kr)
	defer edgeSrv.Close()

	var gotCL atomic.Int64
	var gotCLHeader atomic.Value
	var gotHash atomic.Value

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCL.Store(r.ContentLength)
		gotCLHeader.Store(r.Header.Get("Content-Length"))
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotHash.Store(edgeproto.ComputePreEncodeSHA256(body))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:       "lan-stream-fast",
		TunnelURL:    edgeSrv.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   time.Millisecond,
		StaggerMax:   2 * time.Millisecond,
		CacheBytes:   32 << 20,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "fast.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, MaxBodyMiB: 16},
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ms := edgeSrv.waitSessions(1, 3*time.Second)[0]

	// 1. Verify CapEDG2Stream is advertised in HelloPayload.Capabilities.
	if !slices.Contains(ms.hello.Capabilities, edgeproto.CapEDG2Stream) {
		t.Fatalf("Hello capabilities %v missing %q", ms.hello.Capabilities, edgeproto.CapEDG2Stream)
	}

	// 2. Send a <= 2 MiB single-segment body with FlagSegFinal.
	payload := makeDeterministicPayload(512<<10, 1)
	enc := edg2.NewEncoderState(32<<20, 4<<20)
	chunker := edg2.NewStreamChunker(bytes.NewReader(payload), edg2.DefaultStreamSegmentBytes)
	seg, isFinal, err := chunker.NextSegment()
	if err != nil || !isFinal {
		t.Fatalf("NextSegment: isFinal=%v err=%v", isFinal, err)
	}
	encRes, err := enc.EncodeSegment2(seg, nil, edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatalf("EncodeSegment2: %v", err)
	}
	defer encRes.Settle(true)

	metaBytes, err := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodPost,
		Host:      "fast.example.com",
		Path:      "/v1/fast",
		DedupMode: edgeproto.DedupEDG2Stream,
		BaseEpoch: ms.hello.BaseEpoch,
		Headers:   http.Header{"Content-Type": {"application/json"}},
	})
	if err != nil {
		t.Fatalf("EncodeStreamOpenMeta: %v", err)
	}
	st, err := openMetaStream(ctx, ms.sess, metaBytes)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	if err := writeSegRecord(ctx, st, edgeproto.SegRecordData, edgeproto.FlagSegFinal, 0, uint32(len(seg.Plain)), encRes.Frame); err != nil {
		t.Fatalf("writeSegRecord: %v", err)
	}
	_ = st.CloseWrite()

	// Expect FrameEDG2OK with SegIndex == 0.
	fAck, err := st.RecvControl(ctx)
	if err != nil {
		t.Fatalf("RecvControl EDG2OK: %v", err)
	}
	if fAck.Header.Type != edgemux.FrameEDG2OK {
		t.Fatalf("expected FrameEDG2OK, got 0x%02x", fAck.Header.Type)
	}
	ack, err := edgeproto.DecodeEDG2Ack(fAck.Payload)
	if err != nil {
		t.Fatalf("DecodeEDG2Ack: %v", err)
	}
	if ack.SegIndex != 0 || ack.DecodedBytes != len(payload) {
		t.Fatalf("unexpected ack: %+v (want seg=0, bytes=%d)", ack, len(payload))
	}

	// Expect FrameOpenAck (200 OK).
	fResp, err := st.RecvControl(ctx)
	if err != nil {
		t.Fatalf("RecvControl OpenAck: %v", err)
	}
	if fResp.Header.Type != edgemux.FrameOpenAck {
		t.Fatalf("expected FrameOpenAck, got 0x%02x", fResp.Header.Type)
	}
	rh, err := edgeproto.DecodeResponseHead(fResp.Payload)
	if err != nil || rh.StatusCode != http.StatusOK {
		t.Fatalf("unexpected response head: %+v err=%v", rh, err)
	}
	respBody, _ := io.ReadAll(st)
	if string(respBody) != "ok" {
		t.Fatalf("unexpected respBody %q", string(respBody))
	}

	// Verify exact Content-Length preserved on fast path.
	if gotCL.Load() != int64(len(payload)) {
		t.Fatalf("upstream ContentLength = %d, want %d", gotCL.Load(), len(payload))
	}
	if gotCLHeader.Load().(string) != fmt.Sprintf("%d", len(payload)) {
		t.Fatalf("upstream Content-Length header = %q, want %d", gotCLHeader.Load(), len(payload))
	}
	wantHash := edgeproto.ComputePreEncodeSHA256(payload)
	if gotHash.Load().(string) != wantHash {
		t.Fatalf("upstream body hash mismatch: got %q want %q", gotHash.Load(), wantHash)
	}
	if used := eng.budget.Used(); used != 0 {
		t.Fatalf("expected LAN inflight budget Used() == 0, got %d", used)
	}
}

func TestEDG2StreamLargeMultiSegmentAndMidstreamRetryZeroForceRaw(t *testing.T) {
	kr := newTestKeyRing(t)
	edgeSrv := newMockEdgeServer(t, kr)
	defer edgeSrv.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(edgeproto.ComputePreEncodeSHA256(body)))
	}))
	defer upstream.Close()

	// Intentionally set MaxFrameBytes = 4 MiB (< 10 MiB total body) to prove
	// EDG2_STREAM removes the MaxFrameBytes total-body cap and only enforces MaxBodyMiB.
	eng, err := New(Config{
		NodeID:        "lan-stream-large",
		TunnelURL:     edgeSrv.url,
		KeyRing:       kr,
		CarrierCount:  1,
		StaggerMin:    time.Millisecond,
		StaggerMax:    2 * time.Millisecond,
		CacheBytes:    64 << 20,
		RecipeBytes:   8 << 20,
		MaxFrameBytes: 4 << 20,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "large.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, MaxBodyMiB: 32},
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ms := edgeSrv.waitSessions(1, 3*time.Second)[0]

	// Build a 10 MiB payload (~5 segments of 2 MiB each).
	body10MiB := makeDeterministicPayload(10<<20, 7)
	wantHash := edgeproto.ComputePreEncodeSHA256(body10MiB)

	enc := edg2.NewEncoderState(64<<20, 8<<20)

	sendSegmented := func(body []byte, triggerMidstreamClear bool) (string, int) {
		metaBytes, err := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
			Method:    http.MethodPost,
			Host:      "large.example.com",
			Path:      "/v1/large",
			DedupMode: edgeproto.DedupEDG2Stream,
			BaseEpoch: ms.hello.BaseEpoch,
		})
		if err != nil {
			t.Fatalf("EncodeStreamOpenMeta: %v", err)
		}
		st, err := openMetaStream(ctx, ms.sess, metaBytes)
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		defer st.Close()

		chunker := edg2.NewStreamChunker(bytes.NewReader(body), edg2.DefaultStreamSegmentBytes)
		var frameScratch []byte
		missingRounds := 0

		for {
			seg, isFinal, err := chunker.NextSegment()
			if err != nil {
				t.Fatalf("NextSegment: %v", err)
			}

			// Mid-stream cache wipe right before segment 2 and segment 3!
			if triggerMidstreamClear && (seg.Index == 2 || seg.Index == 3) {
				eng.DecoderState().ReleaseAll()
			}

			encRes, err := enc.EncodeSegment2(seg, frameScratch[:0], edg2.CompressAuto, edg2.Options{})
			if err != nil {
				t.Fatalf("EncodeSegment2 seg %d: %v", seg.Index, err)
			}
			frameScratch = encRes.Frame

			flags := byte(0)
			if isFinal {
				flags = edgeproto.FlagSegFinal
			}
			if err := writeSegRecord(ctx, st, edgeproto.SegRecordData, flags, seg.Index, uint32(len(seg.Plain)), encRes.Frame); err != nil {
				t.Fatalf("writeSegRecord seg %d: %v", seg.Index, err)
			}

			retryCount := 0
			for {
				f, err := st.RecvControl(ctx)
				if err != nil {
					t.Fatalf("RecvControl seg %d: %v", seg.Index, err)
				}
				if f.Header.Type == edgemux.FrameEDG2OK {
					ack, err := edgeproto.DecodeEDG2Ack(f.Payload)
					if err != nil {
						t.Fatalf("DecodeEDG2Ack: %v", err)
					}
					if ack.SegIndex != seg.Index {
						t.Fatalf("ack SegIndex=%d, want %d", ack.SegIndex, seg.Index)
					}
					encRes.Settle(true)
					break
				}
				if f.Header.Type == edgemux.FrameEDG2Missing {
					mp, err := edgeproto.DecodeEDG2Missing(f.Payload)
					if err != nil {
						t.Fatalf("DecodeEDG2Missing: %v", err)
					}
					if mp.ForceRaw {
						t.Fatalf("FORBIDDEN: LAN set ForceRaw=true on seg %d!", seg.Index)
					}
					if mp.SegIndex != seg.Index {
						t.Fatalf("missing SegIndex=%d, want %d", mp.SegIndex, seg.Index)
					}
					missingRounds++
					retryCount++
					encRes.Settle(false)

					if retryCount == 1 && seg.Index == 2 {
						// Round 1 on seg 2: ApplyMissing + EncodeSegment2 normal re-encode.
						edg2.ApplyMissing(enc.Known, enc.Recipes, mp.Missing)
						encRes, err = enc.EncodeSegment2(seg, frameScratch[:0], edg2.CompressAuto, edg2.Options{})
						if err != nil {
							t.Fatalf("re-encode seg %d: %v", seg.Index, err)
						}
						frameScratch = encRes.Frame
						if err := writeSegRecord(ctx, st, edgeproto.SegRecordRetry, flags, seg.Index, uint32(len(seg.Plain)), encRes.Frame); err != nil {
							t.Fatalf("writeSegRecord retry seg %d: %v", seg.Index, err)
						}
					} else {
						// On seg 3 (or round 2): use EncodeLiteralSegment2 guaranteed-convergent zstd literal frame!
						litFrame, err := edg2.EncodeLiteralSegment2(seg, frameScratch[:0], edg2.CompressAuto, edg2.Options{})
						if err != nil {
							t.Fatalf("EncodeLiteralSegment2 seg %d: %v", seg.Index, err)
						}
						frameScratch = litFrame
						encRes = nil
						if err := writeSegRecord(ctx, st, edgeproto.SegRecordRetry, flags, seg.Index, uint32(len(seg.Plain)), litFrame); err != nil {
							t.Fatalf("writeSegRecord literal retry seg %d: %v", seg.Index, err)
						}
					}
					continue
				}
				t.Fatalf("unexpected control frame 0x%02x on seg %d", f.Header.Type, seg.Index)
			}

			if isFinal {
				break
			}
		}
		_ = st.CloseWrite()

		fResp, err := st.RecvControl(ctx)
		if err != nil {
			t.Fatalf("RecvControl response head: %v", err)
		}
		if fResp.Header.Type != edgemux.FrameOpenAck {
			t.Fatalf("expected FrameOpenAck, got 0x%02x", fResp.Header.Type)
		}
		rh, err := edgeproto.DecodeResponseHead(fResp.Payload)
		if err != nil || rh.StatusCode != http.StatusOK {
			t.Fatalf("unexpected response head: %+v err=%v", rh, err)
		}
		respBytes, err := io.ReadAll(st)
		if err != nil {
			t.Fatalf("read response body: %v", err)
		}
		return string(respBytes), missingRounds
	}

	// Turn 1: warm LAN cache with 10 MiB segmented stream.
	gotHash1, miss1 := sendSegmented(body10MiB, false)
	if gotHash1 != wantHash || miss1 != 0 {
		t.Fatalf("turn1 failed: hashMatch=%v miss=%d", gotHash1 == wantHash, miss1)
	}

	// Turn 2: stream 10 MiB again while wiping LAN DecoderState mid-stream at seg 2 & seg 3.
	gotHash2, miss2 := sendSegmented(body10MiB, true)
	if gotHash2 != wantHash {
		t.Fatalf("turn2 hash mismatch: got %q want %q", gotHash2, wantHash)
	}
	if miss2 < 2 {
		t.Fatalf("expected at least 2 midstream missing retry rounds, got %d", miss2)
	}
	if used := eng.budget.Used(); used != 0 {
		t.Fatalf("expected LAN inflight budget Used() == 0, got %d", used)
	}
}

func TestEDG2StreamRestoreZstdAndGzip(t *testing.T) {
	kr := newTestKeyRing(t)
	edgeSrv := newMockEdgeServer(t, kr)
	defer edgeSrv.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ce := strings.ToLower(r.Header.Get("Content-Encoding"))
		var reader io.Reader = r.Body
		switch ce {
		case "zstd":
			zr, err := zstd.NewReader(r.Body)
			if err != nil {
				http.Error(w, "bad zstd: "+err.Error(), http.StatusBadRequest)
				return
			}
			defer zr.Close()
			reader = zr
		case "gzip":
			gr, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, "bad gzip: "+err.Error(), http.StatusBadRequest)
				return
			}
			defer gr.Close()
			reader = gr
		default:
			http.Error(w, "unexpected ce: "+ce, http.StatusBadRequest)
			return
		}
		plain, err := io.ReadAll(reader)
		if err != nil {
			http.Error(w, "read err: "+err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(ce + ":" + edgeproto.ComputePreEncodeSHA256(plain)))
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:       "lan-stream-coding",
		TunnelURL:    edgeSrv.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   time.Millisecond,
		StaggerMax:   2 * time.Millisecond,
		CacheBytes:   32 << 20,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "coding.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, MaxBodyMiB: 16},
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ms := edgeSrv.waitSessions(1, 3*time.Second)[0]
	enc := edg2.NewEncoderState(32<<20, 4<<20)

	for _, coding := range []string{"zstd", "gzip"} {
		body := makeDeterministicPayload(3<<20, byte(len(coding)))
		wantHash := edgeproto.ComputePreEncodeSHA256(body)

		metaBytes, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
			Method:     http.MethodPost,
			Host:       "coding.example.com",
			Path:       "/v1/" + coding,
			DedupMode:  edgeproto.DedupEDG2Stream,
			BodyCoding: coding,
			BaseEpoch:  ms.hello.BaseEpoch,
		})
		st, err := openMetaStream(ctx, ms.sess, metaBytes)
		if err != nil {
			t.Fatalf("OpenStream(%s): %v", coding, err)
		}

		chunker := edg2.NewStreamChunker(bytes.NewReader(body), edg2.DefaultStreamSegmentBytes)
		for {
			seg, isFinal, err := chunker.NextSegment()
			if err != nil {
				t.Fatalf("NextSegment(%s): %v", coding, err)
			}
			res, err := enc.EncodeSegment2(seg, nil, edg2.CompressAuto, edg2.Options{})
			if err != nil {
				t.Fatalf("EncodeSegment2(%s): %v", coding, err)
			}
			flags := byte(0)
			if isFinal {
				flags = edgeproto.FlagSegFinal
			}
			if err := writeSegRecord(ctx, st, edgeproto.SegRecordData, flags, seg.Index, uint32(len(seg.Plain)), res.Frame); err != nil {
				t.Fatalf("writeSegRecord(%s): %v", coding, err)
			}
			fAck, err := st.RecvControl(ctx)
			if err != nil || fAck.Header.Type != edgemux.FrameEDG2OK {
				t.Fatalf("expected FrameEDG2OK(%s), got %+v err=%v", coding, fAck, err)
			}
			res.Settle(true)
			if isFinal {
				break
			}
		}
		_ = st.CloseWrite()

		fResp, err := st.RecvControl(ctx)
		if err != nil || fResp.Header.Type != edgemux.FrameOpenAck {
			t.Fatalf("expected FrameOpenAck(%s), got %+v err=%v", coding, fResp, err)
		}
		rh, _ := edgeproto.DecodeResponseHead(fResp.Payload)
		if rh.StatusCode != http.StatusOK {
			t.Fatalf("coding %s status=%d err=%q", coding, rh.StatusCode, rh.Error)
		}
		respBytes, _ := io.ReadAll(st)
		_ = st.Close()
		if string(respBytes) != coding+":"+wantHash {
			t.Fatalf("coding %s got %q, want %q", coding, string(respBytes), coding+":"+wantHash)
		}
	}
}

func TestEDG2StreamBudgetSaturated503ZeroForceRaw(t *testing.T) {
	kr := newTestKeyRing(t)
	edgeSrv := newMockEdgeServer(t, kr)
	defer edgeSrv.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:              "lan-stream-budget",
		TunnelURL:           edgeSrv.url,
		KeyRing:             kr,
		CarrierCount:        1,
		StaggerMin:          time.Millisecond,
		StaggerMax:          2 * time.Millisecond,
		InflightBudgetBytes: 5 << 20, // enough for 1 stream (4.5 MiB), not 2
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "busy.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, MaxBodyMiB: 16},
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ms := edgeSrv.waitSessions(1, 3*time.Second)[0]

	// Occupy 4 MiB of the 5 MiB budget so a 4.5 MiB EDG2_STREAM cannot fit.
	held := eng.budget.TakeWithin(ctx, 4<<20, time.Second)
	if held == nil {
		t.Fatal("failed to acquire test budget share")
	}
	defer held.Free()

	metaBytes, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodPost,
		Host:      "busy.example.com",
		Path:      "/v1/busy",
		DedupMode: edgeproto.DedupEDG2Stream,
		BaseEpoch: ms.hello.BaseEpoch,
	})
	st, err := openMetaStream(ctx, ms.sess, metaBytes)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Must immediately receive FrameOpenAck with 503 + Retry-After: 1 (NEVER FrameEDG2Missing / ForceRaw).
	f, err := st.RecvControl(ctx)
	if err != nil {
		t.Fatalf("RecvControl: %v", err)
	}
	if f.Header.Type != edgemux.FrameOpenAck {
		t.Fatalf("expected FrameOpenAck(503), got frame type 0x%02x", f.Header.Type)
	}
	rh, err := edgeproto.DecodeResponseHead(f.Payload)
	if err != nil {
		t.Fatalf("DecodeResponseHead: %v", err)
	}
	if rh.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want 503", rh.StatusCode)
	}
	if rh.Headers.Get("Retry-After") != "1" {
		t.Fatalf("Retry-After=%q, want \"1\"", rh.Headers.Get("Retry-After"))
	}
}

func TestEDG2StreamSegAbortCancelsUpstreamPipe(t *testing.T) {
	kr := newTestKeyRing(t)
	edgeSrv := newMockEdgeServer(t, kr)
	defer edgeSrv.Close()

	upstreamStarted := make(chan struct{}, 1)
	upstreamReadErrCh := make(chan error, 1)
	var upstreamReturned200 atomic.Bool

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case upstreamStarted <- struct{}{}:
		default:
		}
		_, err := io.ReadAll(r.Body)
		upstreamReadErrCh <- err
		if err != nil {
			http.Error(w, "aborted", http.StatusBadRequest)
			return
		}
		upstreamReturned200.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:       "lan-stream-abort",
		TunnelURL:    edgeSrv.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   time.Millisecond,
		StaggerMax:   2 * time.Millisecond,
		CacheBytes:   32 << 20,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "abort.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, MaxBodyMiB: 32},
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ms := edgeSrv.waitSessions(1, 3*time.Second)[0]

	metaBytes, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodPost,
		Host:      "abort.example.com",
		Path:      "/v1/abort",
		DedupMode: edgeproto.DedupEDG2Stream,
		BaseEpoch: ms.hello.BaseEpoch,
	})
	st, err := openMetaStream(ctx, ms.sess, metaBytes)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Send segment 0 WITHOUT FlagSegFinal so LAN opens the streaming io.Pipe to upstream.
	seg0Data := makeDeterministicPayload(2<<20, 9)
	enc := edg2.NewEncoderState(32<<20, 4<<20)
	chunker := edg2.NewStreamChunker(bytes.NewReader(seg0Data), edg2.DefaultStreamSegmentBytes)
	seg0, _, err := chunker.NextSegment()
	if err != nil {
		t.Fatalf("NextSegment: %v", err)
	}
	res, err := enc.EncodeSegment2(seg0, nil, edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatalf("EncodeSegment2: %v", err)
	}
	if err := writeSegRecord(ctx, st, edgeproto.SegRecordData, 0, 0, uint32(len(seg0.Plain)), res.Frame); err != nil {
		t.Fatalf("writeSegRecord: %v", err)
	}
	fAck, err := st.RecvControl(ctx)
	if err != nil || fAck.Header.Type != edgemux.FrameEDG2OK {
		t.Fatalf("expected FrameEDG2OK, got %+v err=%v", fAck, err)
	}
	res.Settle(true)

	// Wait until upstream has started reading the streaming request body.
	select {
	case <-upstreamStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for upstream to start reading streaming body")
	}

	// Abort the upload mid-stream (e.g. client exceeded max_body_mib -> 413).
	if err := writeSegAbort(ctx, st, http.StatusRequestEntityTooLarge, "chunked body exceeded max_body_mib"); err != nil {
		t.Fatalf("writeSegAbort: %v", err)
	}
	_ = st.CloseWrite()

	// Upstream MUST receive a read error and MUST NOT return 200 OK on truncated body.
	select {
	case upErr := <-upstreamReadErrCh:
		if upErr == nil {
			t.Fatal("upstream saw clean EOF instead of abort error on SEG_ABORT!")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for upstream to observe pipe abort")
	}
	if upstreamReturned200.Load() {
		t.Fatal("upstream returned 200 OK on an aborted stream!")
	}

	// Stream receives abort error head (413).
	fResp, err := st.RecvControl(ctx)
	if err != nil {
		t.Fatalf("RecvControl after abort: %v", err)
	}
	if fResp.Header.Type != edgemux.FrameOpenAck {
		t.Fatalf("expected FrameOpenAck, got 0x%02x", fResp.Header.Type)
	}
	rh, _ := edgeproto.DecodeResponseHead(fResp.Payload)
	if rh.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("abort response status=%d, want 413", rh.StatusCode)
	}
	if used := eng.budget.Used(); used != 0 {
		t.Fatalf("expected LAN inflight budget Used() == 0 after abort, got %d", used)
	}
}

func TestEDG2StreamShadowSHA256MatchAndTamper(t *testing.T) {
	kr := newTestKeyRing(t)
	edgeSrv := newMockEdgeServer(t, kr)
	defer edgeSrv.Close()

	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:       "lan-stream-shadow",
		TunnelURL:    edgeSrv.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   time.Millisecond,
		StaggerMax:   2 * time.Millisecond,
		CacheBytes:   32 << 20,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "shadow.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, MaxBodyMiB: 16},
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ms := edgeSrv.waitSessions(1, 3*time.Second)[0]
	enc := edg2.NewEncoderState(32<<20, 4<<20)

	sendShadow := func(body []byte, totalOverride *uint64, tamperHash bool) {
		metaBytes, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
			Method:    http.MethodPost,
			Host:      "shadow.example.com",
			Path:      "/v1/shadow",
			DedupMode: edgeproto.DedupEDG2Stream,
			Shadow:    true,
			BaseEpoch: ms.hello.BaseEpoch,
		})
		st, err := openMetaStream(ctx, ms.sess, metaBytes)
		if err != nil {
			t.Fatalf("OpenStream shadow: %v", err)
		}
		defer st.Close()

		chunker := edg2.NewStreamChunker(bytes.NewReader(body), edg2.DefaultStreamSegmentBytes)
		for {
			seg, isFinal, err := chunker.NextSegment()
			if err != nil {
				t.Fatalf("NextSegment: %v", err)
			}
			res, err := enc.EncodeSegment2(seg, nil, edg2.CompressAuto, edg2.Options{})
			if err != nil {
				t.Fatalf("EncodeSegment2: %v", err)
			}
			if err := writeSegRecord(ctx, st, edgeproto.SegRecordData, 0, seg.Index, uint32(len(seg.Plain)), res.Frame); err != nil {
				t.Fatalf("writeSegRecord: %v", err)
			}
			fAck, err := st.RecvControl(ctx)
			if err != nil || fAck.Header.Type != edgemux.FrameEDG2OK {
				t.Fatalf("expected FrameEDG2OK, got %+v err=%v", fAck, err)
			}
			res.Settle(true)
			if isFinal {
				break
			}
		}

		sum := sha256.Sum256(body)
		if tamperHash {
			sum[0] ^= 0xff
		}
		total := uint64(len(body))
		if totalOverride != nil {
			total = *totalOverride
		}
		if err := writeSegEOF(ctx, st, total, &sum); err != nil {
			t.Fatalf("writeSegEOF: %v", err)
		}
		_ = st.CloseWrite()

		fResp, err := st.RecvControl(ctx)
		if err != nil || fResp.Header.Type != edgemux.FrameOpenAck {
			t.Fatalf("expected FrameOpenAck, got %+v err=%v", fResp, err)
		}
		rh, _ := edgeproto.DecodeResponseHead(fResp.Payload)
		if rh.StatusCode != http.StatusOK {
			t.Fatalf("shadow status=%d err=%q", rh.StatusCode, rh.Error)
		}
	}

	body := makeDeterministicPayload(4500<<10, 3)

	// 1. Valid SHA-256 + matching total_orig_bytes -> ShadowOK == 1.
	sendShadow(body, nil, false)
	if st := eng.Stats(); st.ShadowOK != 1 || st.ShadowMismatch != 0 {
		t.Fatalf("after valid shadow: ok=%d mismatch=%d, want 1, 0", st.ShadowOK, st.ShadowMismatch)
	}

	// 2. Tampered SHA-256 -> ShadowMismatch == 1.
	sendShadow(body, nil, true)
	if st := eng.Stats(); st.ShadowOK != 1 || st.ShadowMismatch != 1 {
		t.Fatalf("after tampered shadow: ok=%d mismatch=%d, want 1, 1", st.ShadowOK, st.ShadowMismatch)
	}

	// 3. Mismatched total_orig_bytes -> ShadowMismatch == 2.
	wrongTotal := uint64(len(body) - 1)
	sendShadow(body, &wrongTotal, false)
	if st := eng.Stats(); st.ShadowOK != 1 || st.ShadowMismatch != 2 {
		t.Fatalf("after wrong-total shadow: ok=%d mismatch=%d, want 1, 2", st.ShadowOK, st.ShadowMismatch)
	}

	if upstreamHits.Load() != 0 {
		t.Fatalf("shadow mode leaked %d requests to real upstream!", upstreamHits.Load())
	}
}

func TestMultiEgressTagsDualSideIsolation(t *testing.T) {
	kr := newTestKeyRing(t)
	edgeRainyun := newMockEdgeServer(t, kr)
	defer edgeRainyun.Close()
	edgeHK := newMockEdgeServer(t, kr)
	defer edgeHK.Close()

	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok:" + r.Host))
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:     "lan-tag-iso",
		KeyRing:    kr,
		StaggerMin: time.Millisecond,
		StaggerMax: 2 * time.Millisecond,
		Egresses: []EgressConfig{
			{
				Name:         "egress-rainyun",
				TunnelURL:    edgeRainyun.url,
				CarrierCount: 1,
				Tags:         []string{" RainYun ", "STRICT-DEDUP"},
			},
			{
				Name:         "egress-hk",
				TunnelURL:    edgeHK.url,
				CarrierCount: 1,
				Tags:         []string{"hk", "bulk-ok"},
			},
		},
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "api.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, EgressTags: []string{"rainyun"}},
				{Host: "bulk.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupZstd, EgressTags: []string{"hk"}},
				{Host: "named.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupOff, Egresses: []string{"egress-hk"}},
				{Host: "shared.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupOff},
			},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	msRainyun := edgeRainyun.waitSessions(1, 3*time.Second)[0]
	msHK := edgeHK.waitSessions(1, 3*time.Second)[0]

	// Control-plane verification: check ROUTE_SYNC received by each egress.
	syncRainyun := <-edgeRainyun.routeSyncCh
	syncHK := <-edgeHK.routeSyncCh

	rainyunHosts := make([]string, 0, len(syncRainyun.Routes))
	for _, r := range syncRainyun.Routes {
		rainyunHosts = append(rainyunHosts, r.Host)
	}
	hkHosts := make([]string, 0, len(syncHK.Routes))
	for _, r := range syncHK.Routes {
		hkHosts = append(hkHosts, r.Host)
	}
	slices.Sort(rainyunHosts)
	slices.Sort(hkHosts)

	wantRainyun := []string{"api.example.com", "shared.example.com"}
	wantHK := []string{"bulk.example.com", "named.example.com", "shared.example.com"}
	if !slices.Equal(rainyunHosts, wantRainyun) {
		t.Fatalf("egress-rainyun ROUTE_SYNC hosts = %v, want %v", rainyunHosts, wantRainyun)
	}
	if !slices.Equal(hkHosts, wantHK) {
		t.Fatalf("egress-hk ROUTE_SYNC hosts = %v, want %v", hkHosts, wantHK)
	}

	// Data-plane secondary enforcement: forcibly send unauthorized Host streams directly
	// to LAN over the wrong egress and verify LAN rejects them with 404 (zero upstream hits).
	sendForced := func(ms *mockEdgeSession, host string) int {
		metaBytes, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
			Method:    http.MethodGet,
			Host:      host,
			Path:      "/probe",
			DedupMode: edgeproto.DedupOff,
		})
		st, err := openMetaStream(ctx, ms.sess, metaBytes)
		if err != nil {
			t.Fatalf("OpenStream(%s): %v", host, err)
		}
		defer st.Close()
		_ = st.CloseWrite()
		f, err := st.RecvControl(ctx)
		if err != nil {
			t.Fatalf("RecvControl(%s): %v", host, err)
		}
		rh, err := edgeproto.DecodeResponseHead(f.Payload)
		if err != nil {
			t.Fatalf("DecodeResponseHead(%s): %v", host, err)
		}
		_, _ = io.ReadAll(st)
		return rh.StatusCode
	}

	// Unauthorized on egress-rainyun -> 404.
	if code := sendForced(msRainyun, "bulk.example.com"); code != http.StatusNotFound {
		t.Fatalf("egress-rainyun forced bulk.example.com status=%d, want 404", code)
	}
	if code := sendForced(msRainyun, "named.example.com"); code != http.StatusNotFound {
		t.Fatalf("egress-rainyun forced named.example.com status=%d, want 404", code)
	}
	// Unauthorized on egress-hk -> 404.
	if code := sendForced(msHK, "api.example.com"); code != http.StatusNotFound {
		t.Fatalf("egress-hk forced api.example.com status=%d, want 404", code)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("unauthorized egress streams leaked %d requests to upstream!", upstreamHits.Load())
	}

	// Authorized streams succeed with 200.
	if code := sendForced(msRainyun, "api.example.com"); code != http.StatusOK {
		t.Fatalf("egress-rainyun authorized api.example.com status=%d, want 200", code)
	}
	if code := sendForced(msHK, "bulk.example.com"); code != http.StatusOK {
		t.Fatalf("egress-hk authorized bulk.example.com status=%d, want 200", code)
	}
	if code := sendForced(msHK, "named.example.com"); code != http.StatusOK {
		t.Fatalf("egress-hk authorized named.example.com status=%d, want 200", code)
	}
	if code := sendForced(msRainyun, "shared.example.com"); code != http.StatusOK {
		t.Fatalf("egress-rainyun shared.example.com status=%d, want 200", code)
	}

	// Dynamic UpdateRoutes (simulating SIGHUP): move bulk.example.com to rainyun tag and verify ROUTE_SYNC updates.
	if _, err := eng.UpdateRoutes(&edgeproto.RoutesConfig{
		Routes: []edgeproto.Route{
			{Host: "bulk.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupOff, EgressTags: []string{"rainyun"}},
		},
	}); err != nil {
		t.Fatalf("UpdateRoutes: %v", err)
	}
	syncRainyun2 := <-edgeRainyun.routeSyncCh
	syncHK2 := <-edgeHK.routeSyncCh
	if len(syncRainyun2.Routes) != 1 || syncRainyun2.Routes[0].Host != "bulk.example.com" {
		t.Fatalf("after reload, egress-rainyun routes = %+v, want [bulk.example.com]", syncRainyun2.Routes)
	}
	if len(syncHK2.Routes) != 0 {
		t.Fatalf("after reload, egress-hk routes = %+v, want []", syncHK2.Routes)
	}
	if code := sendForced(msRainyun, "bulk.example.com"); code != http.StatusOK {
		t.Fatalf("after reload, egress-rainyun bulk.example.com status=%d, want 200", code)
	}
	if code := sendForced(msHK, "bulk.example.com"); code != http.StatusNotFound {
		t.Fatalf("after reload, egress-hk bulk.example.com status=%d, want 404", code)
	}
}
