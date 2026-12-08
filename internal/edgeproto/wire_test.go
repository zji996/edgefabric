package edgeproto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/zji996/edgefabric/pkg/edg2"
)

func TestHelloPayloadRoundTrip(t *testing.T) {
	in := HelloPayload{
		NodeID:       "lan-8-12",
		BaseEpoch:    "epoch-2026-01",
		InstanceGen:  42,
		CacheBytes:   4 << 30,
		RecipeBytes:  64 << 20,
		IndexBytes:   32 << 20,
		Capabilities: []string{CapEDG2, CapZstd, CapWebP, CapShadow},
	}
	b, err := EncodeHello(in)
	if err != nil {
		t.Fatalf("EncodeHello: %v", err)
	}
	out, err := DecodeHello(b)
	if err != nil {
		t.Fatalf("DecodeHello: %v", err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("hello roundtrip mismatch:\ngot:  %+v\nwant: %+v", out, in)
	}

	if _, err := EncodeHello(HelloPayload{NodeID: ""}); !errors.Is(err, ErrAuthInvalidNode) {
		t.Fatalf("empty node_id got err=%v", err)
	}
}

func TestStreamOpenMetaRoundTripAndLimit(t *testing.T) {
	sum := sha256.Sum256([]byte("hello world"))
	in := StreamOpenMeta{
		Method:        http.MethodPost,
		Host:          "api2.example.com",
		Path:          "/v1/messages",
		RawQuery:      "beta=true",
		Proto:         "HTTP/2.0",
		Headers:       http.Header{"Content-Type": {"application/json"}, "Accept": {"text/event-stream"}},
		ContentLength: 12345,
		RouteGen:      7,
		DedupMode:     DedupEDG2,
		BodyCoding:    "zstd",
		OrigLen:       65536,
		BaseEpoch:     "epoch-1",
		Upgrade:       "",
		Shadow:        true,
		PreEncodeSHA256: hex.EncodeToString(sum[:]),
	}
	b, err := EncodeStreamOpenMeta(in)
	if err != nil {
		t.Fatalf("EncodeStreamOpenMeta: %v", err)
	}
	out, err := DecodeStreamOpenMeta(b)
	if err != nil {
		t.Fatalf("DecodeStreamOpenMeta: %v", err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("open meta roundtrip mismatch:\ngot:  %+v\nwant: %+v", out, in)
	}

	// Reject bad SHA256.
	bad := in
	bad.PreEncodeSHA256 = "not-a-sha256"
	if _, err := EncodeStreamOpenMeta(bad); !errors.Is(err, ErrInvalidWirePayload) {
		t.Fatalf("bad sha256 got err=%v, want ErrInvalidWirePayload", err)
	}

	// Reject oversized metadata (> MaxOpenMetaBytes / 32 KiB).
	huge := in
	huge.Headers = http.Header{"X-Huge": {strings.Repeat("a", MaxOpenMetaBytes+100)}}
	if _, err := EncodeStreamOpenMeta(huge); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversized meta got err=%v, want ErrPayloadTooLarge", err)
	}
}

func TestStreamOpenMetaRejectsControlCharsAndCRLF(t *testing.T) {
	base := StreamOpenMeta{
		Method:   http.MethodGet,
		Host:     "api.example.com",
		Path:     "/ws/%20valid",
		RawQuery: "token=abc&mode=1",
		Upgrade:  "websocket",
	}
	if _, err := EncodeStreamOpenMeta(base); err != nil {
		t.Fatalf("valid meta rejected: %v", err)
	}

	badPayloads := []struct {
		name   string
		mutate func(*StreamOpenMeta)
	}{
		{"path_missing_leading_slash", func(m *StreamOpenMeta) { m.Path = "v1/messages" }},
		{"path_with_space", func(m *StreamOpenMeta) { m.Path = "/ws/ HTTP/1.1" }},
		{"path_with_cr", func(m *StreamOpenMeta) { m.Path = "/ws/\rHost: evil" }},
		{"path_with_lf", func(m *StreamOpenMeta) { m.Path = "/ws/\nHost: evil" }},
		{"path_with_crlf", func(m *StreamOpenMeta) { m.Path = "/ws/\r\nPOST /admin HTTP/1.1" }},
		{"path_with_nul", func(m *StreamOpenMeta) { m.Path = "/ws/\x00evil" }},
		{"path_with_del", func(m *StreamOpenMeta) { m.Path = "/ws/\x7fevil" }},
		{"query_with_space", func(m *StreamOpenMeta) { m.RawQuery = "a=1 HTTP/1.1" }},
		{"query_with_cr", func(m *StreamOpenMeta) { m.RawQuery = "a=1\rX: 1" }},
		{"query_with_lf", func(m *StreamOpenMeta) { m.RawQuery = "a=1\nX: 1" }},
		{"query_with_nul", func(m *StreamOpenMeta) { m.RawQuery = "a=\x00" }},
		{"host_with_space", func(m *StreamOpenMeta) { m.Host = "a.example.com evil" }},
		{"host_with_crlf", func(m *StreamOpenMeta) { m.Host = "a.example.com\r\nX-Injected: 1" }},
		{"host_with_nul", func(m *StreamOpenMeta) { m.Host = "a.example.com\x00" }},
		{"upgrade_with_space", func(m *StreamOpenMeta) { m.Upgrade = "websocket evil" }},
		{"upgrade_with_crlf", func(m *StreamOpenMeta) { m.Upgrade = "websocket\r\nX-Evil: 1" }},
		{"upgrade_with_nul", func(m *StreamOpenMeta) { m.Upgrade = "websocket\x00" }},
		{"method_with_space", func(m *StreamOpenMeta) { m.Method = "GET /" }},
		{"method_with_crlf", func(m *StreamOpenMeta) { m.Method = "GET\r\n" }},
	}

	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			m := base
			tc.mutate(&m)
			if _, err := EncodeStreamOpenMeta(m); !errors.Is(err, ErrInvalidWirePayload) {
				t.Fatalf("EncodeStreamOpenMeta(%s): got err=%v, want ErrInvalidWirePayload", tc.name, err)
			}
		})
	}

	// Also verify DecodeStreamOpenMeta rejects crafted raw JSON with CRLF in path.
	rawCrafted := []byte(`{"method":"GET","host":"api.example.com","path":"/ws/\r\nX-Inject: 1"}`)
	if _, err := DecodeStreamOpenMeta(rawCrafted); !errors.Is(err, ErrInvalidWirePayload) {
		t.Fatalf("DecodeStreamOpenMeta crafted CRLF: got err=%v, want ErrInvalidWirePayload", err)
	}
}

func TestEDG2MissingTruncationForceRawAndResetAll(t *testing.T) {
	const totalMissing = 3000
	keys := make([]edg2.MissingKey, totalMissing)
	for i := 0; i < totalMissing; i++ {
		var k edg2.Key16
		binary.BigEndian.PutUint32(k[0:4], uint32(i+1))
		keys[i] = edg2.MissingKey{Kind: edg2.MissingChunk, Key: k}
	}

	// 1. > MaxEDG2MissingKeys auto-truncates to 1800, sets ForceRaw=true, fits <= 32 KiB.
	encoded, err := EncodeEDG2Missing(EDG2MissingPayload{
		BaseEpoch:   "epoch-big",
		InstanceGen: 7,
		Missing:     keys,
	})
	if err != nil {
		t.Fatalf("EncodeEDG2Missing(3000): %v", err)
	}
	if len(encoded) > MaxControlPayloadBytes {
		t.Fatalf("encoded length %d exceeds MaxControlPayloadBytes %d", len(encoded), MaxControlPayloadBytes)
	}
	decoded, err := DecodeEDG2Missing(encoded)
	if err != nil {
		t.Fatalf("DecodeEDG2Missing(3000): %v", err)
	}
	if !decoded.ForceRaw {
		t.Fatalf("expected ForceRaw=true after truncation")
	}
	if len(decoded.Missing) != MaxEDG2MissingKeys {
		t.Fatalf("decoded missing len = %d, want %d", len(decoded.Missing), MaxEDG2MissingKeys)
	}
	if decoded.Missing[0] != keys[0] || decoded.Missing[MaxEDG2MissingKeys-1] != keys[MaxEDG2MissingKeys-1] {
		t.Fatalf("truncated keys did not preserve prefix order")
	}

	// 2. ResetAll=true with 3000 missing keys clears Missing and succeeds.
	resetEncoded, err := EncodeEDG2Missing(EDG2MissingPayload{
		BaseEpoch:   "epoch-reset",
		InstanceGen: 8,
		ResetAll:    true,
		Missing:     keys,
	})
	if err != nil {
		t.Fatalf("EncodeEDG2Missing(ResetAll+3000): %v", err)
	}
	if len(resetEncoded) > MaxControlPayloadBytes {
		t.Fatalf("reset encoded length %d exceeds MaxControlPayloadBytes", len(resetEncoded))
	}
	resetDecoded, err := DecodeEDG2Missing(resetEncoded)
	if err != nil {
		t.Fatalf("DecodeEDG2Missing(ResetAll+3000): %v", err)
	}
	if !resetDecoded.ResetAll || len(resetDecoded.Missing) != 0 {
		t.Fatalf("unexpected reset decoded: %+v", resetDecoded)
	}

	// 3. Explicit ForceRaw=true with empty Missing round-trips.
	rawOnlyEncoded, err := EncodeEDG2Missing(EDG2MissingPayload{
		BaseEpoch:   "epoch-raw",
		InstanceGen: 9,
		ForceRaw:    true,
	})
	if err != nil {
		t.Fatalf("EncodeEDG2Missing(ForceRaw): %v", err)
	}
	rawOnlyDecoded, err := DecodeEDG2Missing(rawOnlyEncoded)
	if err != nil {
		t.Fatalf("DecodeEDG2Missing(ForceRaw): %v", err)
	}
	if !rawOnlyDecoded.ForceRaw || len(rawOnlyDecoded.Missing) != 0 {
		t.Fatalf("unexpected ForceRaw decoded: %+v", rawOnlyDecoded)
	}
}

func TestResponseHeadRoundTrip(t *testing.T) {
	in := ResponseHead{
		StatusCode:  http.StatusOK,
		Headers:     http.Header{"Content-Type": {"text/event-stream"}, "Cache-Control": {"no-cache"}},
		BaseEpoch:   "epoch-1",
		InstanceGen: 3,
		SSE:         true,
	}
	b, err := EncodeResponseHead(in)
	if err != nil {
		t.Fatalf("EncodeResponseHead: %v", err)
	}
	out, err := DecodeResponseHead(b)
	if err != nil {
		t.Fatalf("DecodeResponseHead: %v", err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("response head mismatch:\ngot:  %+v\nwant: %+v", out, in)
	}

	// Error-only response head is valid; empty one is invalid.
	errHead := ResponseHead{Error: "upstream dial refused"}
	eb, err := EncodeResponseHead(errHead)
	if err != nil {
		t.Fatalf("EncodeResponseHead error-only: %v", err)
	}
	eout, err := DecodeResponseHead(eb)
	if err != nil || eout.Error != errHead.Error {
		t.Fatalf("DecodeResponseHead error-only: %+v, err=%v", eout, err)
	}
	if _, err := EncodeResponseHead(ResponseHead{}); !errors.Is(err, ErrInvalidWirePayload) {
		t.Fatalf("empty response head got err=%v", err)
	}
}

func TestEDG2AckAndMissingRoundTrip(t *testing.T) {
	ack := EDG2AckPayload{
		BaseEpoch:    "epoch-9",
		InstanceGen:  11,
		DecodedBytes: 1048576,
	}
	ab, err := EncodeEDG2Ack(ack)
	if err != nil {
		t.Fatalf("EncodeEDG2Ack: %v", err)
	}
	ackOut, err := DecodeEDG2Ack(ab)
	if err != nil {
		t.Fatalf("DecodeEDG2Ack: %v", err)
	}
	if ackOut != ack {
		t.Fatalf("ack mismatch: got %+v, want %+v", ackOut, ack)
	}

	var k1, k2 edg2.Key16
	for i := range k1 {
		k1[i] = byte(i + 1)
		k2[i] = byte(0xff - i)
	}
	miss := EDG2MissingPayload{
		BaseEpoch:   "epoch-9",
		InstanceGen: 11,
		ResetAll:    false,
		Missing: []edg2.MissingKey{
			{Kind: edg2.MissingChunk, Key: k1},
			{Kind: edg2.MissingRecipe, Key: k2},
		},
	}
	mb, err := EncodeEDG2Missing(miss)
	if err != nil {
		t.Fatalf("EncodeEDG2Missing: %v", err)
	}
	missOut, err := DecodeEDG2Missing(mb)
	if err != nil {
		t.Fatalf("DecodeEDG2Missing: %v", err)
	}
	if !reflect.DeepEqual(miss, missOut) {
		t.Fatalf("missing roundtrip mismatch:\ngot:  %+v\nwant: %+v", missOut, miss)
	}

	// ResetAll with empty missing keys.
	resetPayload := EDG2MissingPayload{BaseEpoch: "epoch-10", InstanceGen: 1, ResetAll: true}
	rb, err := EncodeEDG2Missing(resetPayload)
	if err != nil {
		t.Fatalf("EncodeEDG2Missing reset: %v", err)
	}
	rOut, err := DecodeEDG2Missing(rb)
	if err != nil {
		t.Fatalf("DecodeEDG2Missing reset: %v", err)
	}
	if !rOut.ResetAll || rOut.BaseEpoch != "epoch-10" || len(rOut.Missing) != 0 {
		t.Fatalf("unexpected reset decoded: %+v", rOut)
	}

	// Corrupted trailing key bytes must fail.
	corrupt := append(mb, 0x01)
	if _, err := DecodeEDG2Missing(corrupt); !errors.Is(err, ErrInvalidWirePayload) {
		t.Fatalf("corrupt missing got err=%v, want ErrInvalidWirePayload", err)
	}
}

type bufCtxWriter struct {
	bytes.Buffer
}

func (w *bufCtxWriter) WriteContext(_ context.Context, p []byte) (int, error) {
	return w.Write(p)
}

func TestEDG2RetryFrameRoundTrip(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name string
		kind byte
		data []byte
	}{
		{"reframe", EDG2RetryKindReframe, []byte("reframed-edg2-payload")},
		{"raw", EDG2RetryKindRaw, []byte("plain-body-bytes")},
		{"empty_raw", EDG2RetryKindRaw, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var bw bufCtxWriter
			if err := WriteEDG2RetryFrame(ctx, &bw, tc.kind, tc.data); err != nil {
				t.Fatalf("WriteEDG2RetryFrame: %v", err)
			}
			// Verify exact wire format: [4B BE len(data)][1B kind][data].
			raw := bw.Bytes()
			if len(raw) != 5+len(tc.data) {
				t.Fatalf("wire length = %d, want %d", len(raw), 5+len(tc.data))
			}
			if gotLen := int(binary.BigEndian.Uint32(raw[0:4])); gotLen != len(tc.data) {
				t.Fatalf("wire length header = %d, want %d", gotLen, len(tc.data))
			}
			if raw[4] != tc.kind {
				t.Fatalf("wire kind byte = 0x%02x, want 0x%02x", raw[4], tc.kind)
			}

			kind, gotData, err := ReadEDG2RetryFrame(bytes.NewReader(raw), 1024)
			if err != nil {
				t.Fatalf("ReadEDG2RetryFrame: %v", err)
			}
			if kind != tc.kind {
				t.Fatalf("decoded kind = 0x%02x, want 0x%02x", kind, tc.kind)
			}
			if !bytes.Equal(gotData, tc.data) {
				t.Fatalf("decoded data = %q, want %q", gotData, tc.data)
			}
		})
	}

	// Reject invalid kind on write.
	var bw bufCtxWriter
	if err := WriteEDG2RetryFrame(ctx, &bw, 0x99, []byte("x")); !errors.Is(err, ErrInvalidWirePayload) {
		t.Fatalf("invalid kind write err = %v, want ErrInvalidWirePayload", err)
	}

	// Reject invalid kind on read.
	badKind := []byte{0, 0, 0, 1, 0x99, 'x'}
	if _, _, err := ReadEDG2RetryFrame(bytes.NewReader(badKind), 1024); !errors.Is(err, ErrInvalidWirePayload) {
		t.Fatalf("invalid kind read err = %v, want ErrInvalidWirePayload", err)
	}

	// Reject oversized payload on read.
	var bigBuf bufCtxWriter
	if err := WriteEDG2RetryFrame(ctx, &bigBuf, EDG2RetryKindRaw, make([]byte, 32)); err != nil {
		t.Fatalf("WriteEDG2RetryFrame big: %v", err)
	}
	if _, _, err := ReadEDG2RetryFrame(bytes.NewReader(bigBuf.Bytes()), 16); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversized read err = %v, want ErrPayloadTooLarge", err)
	}
}

func TestStreamOpenMetaAllowsDedupEDG2Stream(t *testing.T) {
	in := StreamOpenMeta{
		Method:        http.MethodPost,
		Host:          "api.example.com",
		Path:          "/v1/messages",
		ContentLength: -1,
		DedupMode:     DedupEDG2Stream,
		BodyCoding:    "zstd",
		OrigLen:       0,
		BaseEpoch:     "epoch-stream",
	}
	b, err := EncodeStreamOpenMeta(in)
	if err != nil {
		t.Fatalf("EncodeStreamOpenMeta(DedupEDG2Stream): %v", err)
	}
	out, err := DecodeStreamOpenMeta(b)
	if err != nil {
		t.Fatalf("DecodeStreamOpenMeta(DedupEDG2Stream): %v", err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("open meta stream roundtrip mismatch:\ngot:  %+v\nwant: %+v", out, in)
	}
}

func TestSegRecordHeaderRoundTripAndValidation(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name string
		hdr  SegRecordHeader
	}{
		{
			name: "data_segment",
			hdr:  SegRecordHeader{Kind: SegRecordData, Flags: 0, SegIndex: 0, Length: 2 << 20},
		},
		{
			name: "data_final_segment",
			hdr:  SegRecordHeader{Kind: SegRecordData, Flags: FlagSegFinal, SegIndex: 42, Length: 123456},
		},
		{
			name: "retry_segment",
			hdr:  SegRecordHeader{Kind: SegRecordRetry, Flags: FlagSegFinal, SegIndex: 7, Length: 65536},
		},
		{
			name: "eof_record",
			hdr:  SegRecordHeader{Kind: SegRecordEOF, Flags: 0, SegIndex: 100, Length: 8},
		},
		{
			name: "abort_record",
			hdr:  SegRecordHeader{Kind: SegRecordAbort, Flags: 0, SegIndex: 0x01020304, Length: 0x05060708},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc := EncodeSegRecordHeader(tc.hdr)
			if len(enc) != SegRecordHeaderSize {
				t.Fatalf("encoded len = %d, want %d", len(enc), SegRecordHeaderSize)
			}
			// Verify exact Big-Endian wire layout: [kind(1B)][flags(1B)][seg_idx(4B BE)][length(4B BE)].
			if enc[0] != tc.hdr.Kind || enc[1] != tc.hdr.Flags {
				t.Fatalf("kind/flags mismatch: got [0x%02x, 0x%02x], want [0x%02x, 0x%02x]",
					enc[0], enc[1], tc.hdr.Kind, tc.hdr.Flags)
			}
			if gotIdx := binary.BigEndian.Uint32(enc[2:6]); gotIdx != tc.hdr.SegIndex {
				t.Fatalf("seg_idx = %d, want %d", gotIdx, tc.hdr.SegIndex)
			}
			if gotLen := binary.BigEndian.Uint32(enc[6:10]); gotLen != tc.hdr.Length {
				t.Fatalf("length = %d, want %d", gotLen, tc.hdr.Length)
			}

			dec, err := DecodeSegRecordHeader(enc[:])
			if err != nil {
				t.Fatalf("DecodeSegRecordHeader: %v", err)
			}
			if dec != tc.hdr {
				t.Fatalf("DecodeSegRecordHeader mismatch: got %+v, want %+v", dec, tc.hdr)
			}

			var bw bufCtxWriter
			if err := WriteSegRecordHeader(ctx, &bw, tc.hdr); err != nil {
				t.Fatalf("WriteSegRecordHeader: %v", err)
			}
			if !bytes.Equal(bw.Bytes(), enc[:]) {
				t.Fatalf("WriteSegRecordHeader bytes mismatch")
			}

			readHdr, err := ReadSegRecordHeader(bytes.NewReader(bw.Bytes()))
			if err != nil {
				t.Fatalf("ReadSegRecordHeader: %v", err)
			}
			if readHdr != tc.hdr {
				t.Fatalf("ReadSegRecordHeader mismatch: got %+v, want %+v", readHdr, tc.hdr)
			}
		})
	}

	// Reject invalid kinds on Decode, Write, and Read.
	for _, badKind := range []byte{0x00, 0x01, 0xE0, 0xE3, 0xED, 0xF0, 0xFF} {
		raw := EncodeSegRecordHeader(SegRecordHeader{Kind: badKind, Flags: 0, SegIndex: 1, Length: 16})
		if _, err := DecodeSegRecordHeader(raw[:]); !errors.Is(err, ErrInvalidWirePayload) {
			t.Fatalf("DecodeSegRecordHeader(kind=0x%02x) got err=%v, want ErrInvalidWirePayload", badKind, err)
		}
		if _, err := ReadSegRecordHeader(bytes.NewReader(raw[:])); !errors.Is(err, ErrInvalidWirePayload) {
			t.Fatalf("ReadSegRecordHeader(kind=0x%02x) got err=%v, want ErrInvalidWirePayload", badKind, err)
		}
		var bw bufCtxWriter
		if err := WriteSegRecordHeader(ctx, &bw, SegRecordHeader{Kind: badKind}); !errors.Is(err, ErrInvalidWirePayload) {
			t.Fatalf("WriteSegRecordHeader(kind=0x%02x) got err=%v, want ErrInvalidWirePayload", badKind, err)
		}
	}

	// Reject short buffer on Decode and truncated stream on Read.
	if _, err := DecodeSegRecordHeader(make([]byte, SegRecordHeaderSize-1)); !errors.Is(err, ErrInvalidWirePayload) {
		t.Fatalf("DecodeSegRecordHeader short buffer got err=%v, want ErrInvalidWirePayload", err)
	}
	if _, err := ReadSegRecordHeader(bytes.NewReader(make([]byte, SegRecordHeaderSize-1))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadSegRecordHeader truncated got err=%v, want io.ErrUnexpectedEOF", err)
	}
}

func TestEDG2AckAndMissingSegIndexBackwardCompat(t *testing.T) {
	// 1. Legacy EDG2AckPayload JSON without seg_index decodes with SegIndex == 0.
	legacyAckJSON := []byte(`{"base_epoch":"epoch-legacy","instance_gen":5,"decoded_bytes":4096}`)
	ackOut, err := DecodeEDG2Ack(legacyAckJSON)
	if err != nil {
		t.Fatalf("DecodeEDG2Ack legacy: %v", err)
	}
	if ackOut.BaseEpoch != "epoch-legacy" || ackOut.InstanceGen != 5 || ackOut.DecodedBytes != 4096 || ackOut.SegIndex != 0 {
		t.Fatalf("unexpected legacy ack decoded: %+v", ackOut)
	}

	// Zero SegIndex omits seg_index on wire for backward compatibility with older peers.
	zeroAckBytes, err := EncodeEDG2Ack(ackOut)
	if err != nil {
		t.Fatalf("EncodeEDG2Ack zero seg_index: %v", err)
	}
	if strings.Contains(string(zeroAckBytes), "seg_index") {
		t.Fatalf("expected seg_index omitted when 0, got %s", string(zeroAckBytes))
	}

	// Non-zero SegIndex round-trips cleanly.
	segAck := EDG2AckPayload{
		BaseEpoch:    "epoch-stream",
		InstanceGen:  12,
		DecodedBytes: 2 << 20,
		SegIndex:     17,
	}
	segAckBytes, err := EncodeEDG2Ack(segAck)
	if err != nil {
		t.Fatalf("EncodeEDG2Ack with seg_index: %v", err)
	}
	segAckOut, err := DecodeEDG2Ack(segAckBytes)
	if err != nil {
		t.Fatalf("DecodeEDG2Ack with seg_index: %v", err)
	}
	if segAckOut != segAck {
		t.Fatalf("seg ack roundtrip mismatch: got %+v, want %+v", segAckOut, segAck)
	}

	// 2. Legacy EDG2MissingPayload without seg_index decodes with SegIndex == 0.
	var k1 edg2.Key16
	k1[0] = 0xAB
	k1[15] = 0xCD
	legacyHdr := []byte(`{"base_epoch":"epoch-legacy","instance_gen":5,"force_raw":true}`)
	keyBytes := edg2.EncodeMissingKeys([]edg2.MissingKey{{Kind: edg2.MissingChunk, Key: k1}})
	legacyWire := make([]byte, 2+len(legacyHdr)+len(keyBytes))
	binary.BigEndian.PutUint16(legacyWire[0:2], uint16(len(legacyHdr)))
	copy(legacyWire[2:2+len(legacyHdr)], legacyHdr)
	copy(legacyWire[2+len(legacyHdr):], keyBytes)

	legacyMissOut, err := DecodeEDG2Missing(legacyWire)
	if err != nil {
		t.Fatalf("DecodeEDG2Missing legacy: %v", err)
	}
	if legacyMissOut.BaseEpoch != "epoch-legacy" || legacyMissOut.InstanceGen != 5 || !legacyMissOut.ForceRaw || legacyMissOut.SegIndex != 0 || len(legacyMissOut.Missing) != 1 || legacyMissOut.Missing[0].Key != k1 {
		t.Fatalf("unexpected legacy missing decoded: %+v", legacyMissOut)
	}

	// Zero SegIndex omits seg_index in header JSON.
	zeroMissBytes, err := EncodeEDG2Missing(legacyMissOut)
	if err != nil {
		t.Fatalf("EncodeEDG2Missing zero seg_index: %v", err)
	}
	hdrLen := int(binary.BigEndian.Uint16(zeroMissBytes[0:2]))
	var rawHdrMap map[string]any
	if err := json.Unmarshal(zeroMissBytes[2:2+hdrLen], &rawHdrMap); err != nil {
		t.Fatalf("unmarshal header map: %v", err)
	}
	if _, exists := rawHdrMap["seg_index"]; exists {
		t.Fatalf("expected seg_index omitted in missing header when 0, got %s", string(zeroMissBytes[2:2+hdrLen]))
	}

	// Non-zero SegIndex round-trips cleanly with Missing keys.
	segMiss := EDG2MissingPayload{
		BaseEpoch:   "epoch-stream",
		InstanceGen: 12,
		SegIndex:    29,
		Missing: []edg2.MissingKey{
			{Kind: edg2.MissingChunk, Key: k1},
		},
	}
	segMissBytes, err := EncodeEDG2Missing(segMiss)
	if err != nil {
		t.Fatalf("EncodeEDG2Missing with seg_index: %v", err)
	}
	segMissOut, err := DecodeEDG2Missing(segMissBytes)
	if err != nil {
		t.Fatalf("DecodeEDG2Missing with seg_index: %v", err)
	}
	if !reflect.DeepEqual(segMissOut, segMiss) {
		t.Fatalf("seg missing roundtrip mismatch:\ngot:  %+v\nwant: %+v", segMissOut, segMiss)
	}
}

func TestCarrierHasCapability(t *testing.T) {
	var nilCarrier *Carrier
	if nilCarrier.HasCapability(CapEDG2Stream) {
		t.Fatalf("nil carrier should not report capabilities")
	}

	c := &Carrier{
		NodeID:    "lan-8-12",
		CarrierID: "c-1",
	}
	if c.HasCapability(CapEDG2Stream) || c.HasCapability("") {
		t.Fatalf("empty carrier should not report capabilities")
	}

	// Direct map initialization (e.g. from HelloPayload.Capabilities).
	c2 := &Carrier{
		NodeID:    "lan-8-12",
		CarrierID: "c-2",
		Capabilities: map[string]struct{}{
			CapEDG2:       {},
			CapEDG2Stream: {},
		},
	}
	if !c2.HasCapability(CapEDG2Stream) || !c2.HasCapability(CapEDG2) {
		t.Fatalf("expected c2 to have CapEDG2 and CapEDG2Stream")
	}
	if c2.HasCapability(CapShadow) {
		t.Fatalf("did not expect c2 to have CapShadow")
	}

	// SetCapabilities + concurrent HasCapability reads under -race.
	c.SetCapabilities([]string{CapEDG2, CapEDG2Stream, CapWebP})
	if !c.HasCapability(CapEDG2Stream) || !c.HasCapability(CapWebP) || c.HasCapability(CapZstd) {
		t.Fatalf("SetCapabilities mismatch")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = c.HasCapability(CapEDG2Stream)
				_ = c.HasCapability(CapZstd)
			}
		}()
	}
	c.SetCapabilities([]string{CapEDG2Stream, CapZstd})
	wg.Wait()
	if !c.HasCapability(CapEDG2Stream) || !c.HasCapability(CapZstd) || c.HasCapability(CapWebP) {
		t.Fatalf("post-update capabilities mismatch")
	}
}
