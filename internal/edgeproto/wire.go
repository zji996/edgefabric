package edgeproto

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgemux"
)

// Wire payload size bounds aligned with edgemux's 32 KiB frame limit.
const (
	// MaxHelloBytes accounts for edgemux's 6-byte HELLO prefix.
	MaxHelloBytes = edgemux.MaxPayloadLen - 6
	// MaxOpenMetaBytes accounts for edgemux's 4-byte OPEN window prefix (<= 32 KiB).
	MaxOpenMetaBytes = edgemux.MaxPayloadLen - 4
	// MaxControlPayloadBytes matches edgemux.MaxPayloadLen (32 KiB).
	MaxControlPayloadBytes = edgemux.MaxPayloadLen
	// MaxEDG2MissingKeys caps the number of missing keys packed into a single
	// FrameEDG2Missing control frame (1800 * 17B = 30,600B), leaving ample room
	// for the JSON header within MaxControlPayloadBytes (32 KiB).
	MaxEDG2MissingKeys = 1800
)

// Standard capability identifiers advertised in HelloPayload.Capabilities.
const (
	CapEDG2       = "edg2"
	CapEDG2Stream = "edg2_stream"
	CapZstd       = "zstd"
	CapWebP       = "webp"
	CapShadow     = "shadow"
)

// Streaming segmented EDG2 wire protocol constants.
// DedupEDG2Stream is only valid in StreamOpenMeta on the wire; routes.yaml
// validation continues to accept only "edg2", "zstd", or "off".
const (
	DedupEDG2Stream DedupMode = "edg2_stream"

	SegRecordData       byte = 0xE1
	SegRecordRetry      byte = 0xE2
	SegRecordEOF        byte = 0xEE
	SegRecordAbort      byte = 0xEF
	FlagSegFinal        byte = 0x01
	SegRecordHeaderSize      = 10
)

// EDG2_MISSING same-stream retry frame kinds.
// Unified wire format: [4B uint32 BE len(data)][1B kind][data].
const (
	EDG2RetryKindReframe byte = 0x01
	EDG2RetryKindRaw     byte = 0x02
)

var (
	ErrInvalidWirePayload = errors.New("edgeproto: invalid wire payload")
)

// HelloPayload is exchanged during edgemux.Session.Handshake (§4.2, §5.3).
type HelloPayload struct {
	NodeID       string   `json:"node_id"`
	BaseEpoch    string   `json:"base_epoch,omitempty"`
	InstanceGen  uint64   `json:"instance_gen,omitempty"`
	CacheBytes   int64    `json:"cache_bytes,omitempty"`
	RecipeBytes  int64    `json:"recipe_bytes,omitempty"`
	IndexBytes   int64    `json:"index_bytes,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// EncodeHello serializes HelloPayload as compact JSON within MaxHelloBytes.
func EncodeHello(p HelloPayload) ([]byte, error) {
	if err := ValidateNodeID(p.NodeID); err != nil {
		return nil, err
	}
	if p.CacheBytes < 0 || p.RecipeBytes < 0 || p.IndexBytes < 0 {
		return nil, fmt.Errorf("%w: negative byte capacity", ErrInvalidWirePayload)
	}
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("edgeproto: encode hello: %w", err)
	}
	if len(data) > MaxHelloBytes {
		return nil, fmt.Errorf("%w: hello payload %d > %d", ErrPayloadTooLarge, len(data), MaxHelloBytes)
	}
	return data, nil
}

// DecodeHello parses a HelloPayload from JSON bytes.
func DecodeHello(data []byte) (HelloPayload, error) {
	if len(data) == 0 || len(data) > MaxHelloBytes {
		return HelloPayload{}, fmt.Errorf("%w: hello payload size %d", ErrInvalidWirePayload, len(data))
	}
	var p HelloPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return HelloPayload{}, fmt.Errorf("%w: decode hello: %v", ErrInvalidWirePayload, err)
	}
	if err := ValidateNodeID(p.NodeID); err != nil {
		return HelloPayload{}, err
	}
	if p.CacheBytes < 0 || p.RecipeBytes < 0 || p.IndexBytes < 0 {
		return HelloPayload{}, fmt.Errorf("%w: negative byte capacity", ErrInvalidWirePayload)
	}
	return p, nil
}

// StreamModeTCP selects raw L4 TCP reverse-tunnel mode in StreamOpenMeta.Mode.
const StreamModeTCP = "tcp"

// StreamOpenMeta is carried in FrameOpen metadata (JSON, <= MaxOpenMetaBytes).
type StreamOpenMeta struct {
	Mode            string      `json:"mode,omitempty"`
	Method          string      `json:"method,omitempty"`
	Host            string      `json:"host"`
	Path            string      `json:"path,omitempty"`
	RawQuery        string      `json:"raw_query,omitempty"`
	Proto           string      `json:"proto,omitempty"`
	Headers         http.Header `json:"headers,omitempty"`
	ContentLength   int64       `json:"content_length,omitempty"`
	RouteGen        uint64      `json:"route_gen,omitempty"`
	DedupMode       DedupMode   `json:"dedup_mode,omitempty"`
	BodyCoding      string      `json:"body_coding,omitempty"`
	OrigLen         int         `json:"orig_len,omitempty"`
	BaseEpoch       string      `json:"base_epoch,omitempty"`
	Upgrade         string      `json:"upgrade,omitempty"`
	Shadow          bool        `json:"shadow,omitempty"`
	PreEncodeSHA256 string      `json:"pre_encode_sha256,omitempty"`
}

func validateSHA256Hex(s string) error {
	if len(s) != 64 {
		return fmt.Errorf("%w: sha256 hex length %d, want 64", ErrInvalidWirePayload, len(s))
	}
	if _, err := hex.DecodeString(s); err != nil {
		return fmt.Errorf("%w: invalid sha256 hex", ErrInvalidWirePayload)
	}
	return nil
}

func hasControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateStreamOpenMeta(m *StreamOpenMeta) error {
	if m.Mode == StreamModeTCP {
		if err := ValidateTCPRouteName(m.Host); err != nil {
			return fmt.Errorf("%w: invalid tcp route name %q", ErrInvalidWirePayload, m.Host)
		}
		if m.Method != "" && hasControlOrSpace(m.Method) {
			return fmt.Errorf("%w: invalid control or space character in method", ErrInvalidWirePayload)
		}
		if m.OrigLen < 0 {
			return fmt.Errorf("%w: negative orig_len", ErrInvalidWirePayload)
		}
		return nil
	}
	if m.Mode != "" {
		return fmt.Errorf("%w: unknown stream mode %q", ErrInvalidWirePayload, m.Mode)
	}
	if m.Method == "" {
		return fmt.Errorf("%w: empty method", ErrInvalidWirePayload)
	}
	if hasControlOrSpace(m.Method) {
		return fmt.Errorf("%w: invalid control or space character in method", ErrInvalidWirePayload)
	}
	if m.Host == "" {
		return fmt.Errorf("%w: empty host", ErrInvalidWirePayload)
	}
	if hasControlOrSpace(m.Host) {
		return fmt.Errorf("%w: invalid control or space character in host", ErrInvalidWirePayload)
	}
	if m.Path == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidWirePayload)
	}
	if m.Path[0] != '/' {
		return fmt.Errorf("%w: path must start with '/'", ErrInvalidWirePayload)
	}
	if hasControlOrSpace(m.Path) {
		return fmt.Errorf("%w: invalid control or space character in path", ErrInvalidWirePayload)
	}
	if hasControlOrSpace(m.RawQuery) {
		return fmt.Errorf("%w: invalid control or space character in raw_query", ErrInvalidWirePayload)
	}
	if hasControlOrSpace(m.Upgrade) {
		return fmt.Errorf("%w: invalid control or space character in upgrade", ErrInvalidWirePayload)
	}
	if m.OrigLen < 0 {
		return fmt.Errorf("%w: negative orig_len", ErrInvalidWirePayload)
	}
	if m.DedupMode != "" {
		switch m.DedupMode {
		case DedupEDG2, DedupEDG2Stream, DedupZstd, DedupOff:
		default:
			return fmt.Errorf("%w: unknown dedup_mode %q", ErrInvalidWirePayload, m.DedupMode)
		}
	}
	if m.PreEncodeSHA256 != "" {
		if err := validateSHA256Hex(m.PreEncodeSHA256); err != nil {
			return err
		}
	}
	return nil
}

// EncodeStreamOpenMeta validates and encodes StreamOpenMeta as compact JSON
// bounded by MaxOpenMetaBytes (<= 32 KiB).
func EncodeStreamOpenMeta(m StreamOpenMeta) ([]byte, error) {
	if err := validateStreamOpenMeta(&m); err != nil {
		return nil, err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("edgeproto: encode stream open meta: %w", err)
	}
	if len(data) > MaxOpenMetaBytes {
		return nil, fmt.Errorf("%w: stream open meta %d > %d", ErrPayloadTooLarge, len(data), MaxOpenMetaBytes)
	}
	return data, nil
}

// DecodeStreamOpenMeta decodes and validates StreamOpenMeta from JSON bytes.
func DecodeStreamOpenMeta(data []byte) (StreamOpenMeta, error) {
	if len(data) == 0 || len(data) > MaxOpenMetaBytes {
		return StreamOpenMeta{}, fmt.Errorf("%w: stream open meta size %d", ErrInvalidWirePayload, len(data))
	}
	var m StreamOpenMeta
	if err := json.Unmarshal(data, &m); err != nil {
		return StreamOpenMeta{}, fmt.Errorf("%w: decode stream open meta: %v", ErrInvalidWirePayload, err)
	}
	if err := validateStreamOpenMeta(&m); err != nil {
		return StreamOpenMeta{}, err
	}
	return m, nil
}

// ResponseHead is sent by the LAN peer as the stream's initial FrameOpenAck
// metadata so HTTP response headers stay cleanly separated from the body byte stream.
type ResponseHead struct {
	StatusCode  int         `json:"status_code"`
	Headers     http.Header `json:"headers,omitempty"`
	BaseEpoch   string      `json:"base_epoch,omitempty"`
	InstanceGen uint64      `json:"instance_gen,omitempty"`
	Upgrade     bool        `json:"upgrade,omitempty"`
	SSE         bool        `json:"sse,omitempty"`
	Error       string      `json:"error,omitempty"`
}

// EncodeResponseHead serializes ResponseHead as compact JSON bounded by MaxControlPayloadBytes.
func EncodeResponseHead(h ResponseHead) ([]byte, error) {
	if h.StatusCode == 0 && h.Error == "" {
		return nil, fmt.Errorf("%w: response head requires status_code or error", ErrInvalidWirePayload)
	}
	if h.StatusCode != 0 && (h.StatusCode < 100 || h.StatusCode > 599) {
		return nil, fmt.Errorf("%w: invalid status_code %d", ErrInvalidWirePayload, h.StatusCode)
	}
	data, err := json.Marshal(h)
	if err != nil {
		return nil, fmt.Errorf("edgeproto: encode response head: %w", err)
	}
	if len(data) > MaxControlPayloadBytes {
		return nil, fmt.Errorf("%w: response head %d > %d", ErrPayloadTooLarge, len(data), MaxControlPayloadBytes)
	}
	return data, nil
}

// DecodeResponseHead parses a ResponseHead from JSON bytes.
func DecodeResponseHead(data []byte) (ResponseHead, error) {
	if len(data) == 0 || len(data) > MaxControlPayloadBytes {
		return ResponseHead{}, fmt.Errorf("%w: response head size %d", ErrInvalidWirePayload, len(data))
	}
	var h ResponseHead
	if err := json.Unmarshal(data, &h); err != nil {
		return ResponseHead{}, fmt.Errorf("%w: decode response head: %v", ErrInvalidWirePayload, err)
	}
	if h.StatusCode == 0 && h.Error == "" {
		return ResponseHead{}, fmt.Errorf("%w: response head requires status_code or error", ErrInvalidWirePayload)
	}
	if h.StatusCode != 0 && (h.StatusCode < 100 || h.StatusCode > 599) {
		return ResponseHead{}, fmt.Errorf("%w: invalid status_code %d", ErrInvalidWirePayload, h.StatusCode)
	}
	return h, nil
}

// EDG2AckPayload is carried in FrameEDG2OK for 1-RTT early confirmation (§5.3).
type EDG2AckPayload struct {
	BaseEpoch    string `json:"base_epoch,omitempty"`
	InstanceGen  uint64 `json:"instance_gen,omitempty"`
	DecodedBytes int    `json:"decoded_bytes,omitempty"`
	SegIndex     uint32 `json:"seg_index,omitempty"`
}

// EncodeEDG2Ack serializes EDG2AckPayload as compact JSON.
func EncodeEDG2Ack(p EDG2AckPayload) ([]byte, error) {
	if p.DecodedBytes < 0 {
		return nil, fmt.Errorf("%w: negative decoded_bytes", ErrInvalidWirePayload)
	}
	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("edgeproto: encode edg2 ack: %w", err)
	}
	if len(data) > MaxControlPayloadBytes {
		return nil, fmt.Errorf("%w: edg2 ack %d > %d", ErrPayloadTooLarge, len(data), MaxControlPayloadBytes)
	}
	return data, nil
}

// DecodeEDG2Ack parses EDG2AckPayload from JSON bytes.
func DecodeEDG2Ack(data []byte) (EDG2AckPayload, error) {
	if len(data) == 0 || len(data) > MaxControlPayloadBytes {
		return EDG2AckPayload{}, fmt.Errorf("%w: edg2 ack size %d", ErrInvalidWirePayload, len(data))
	}
	var p EDG2AckPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return EDG2AckPayload{}, fmt.Errorf("%w: decode edg2 ack: %v", ErrInvalidWirePayload, err)
	}
	if p.DecodedBytes < 0 {
		return EDG2AckPayload{}, fmt.Errorf("%w: negative decoded_bytes", ErrInvalidWirePayload)
	}
	return p, nil
}

// EDG2MissingPayload is carried in FrameEDG2Missing.
// Wire format: uint16(headerJSONLen) || headerJSON || edg2.EncodeMissingKeys(Missing).
type EDG2MissingPayload struct {
	BaseEpoch   string            `json:"base_epoch,omitempty"`
	InstanceGen uint64            `json:"instance_gen,omitempty"`
	ResetAll    bool              `json:"reset_all,omitempty"`
	ForceRaw    bool              `json:"force_raw,omitempty"`
	SegIndex    uint32            `json:"seg_index,omitempty"`
	Missing     []edg2.MissingKey `json:"-"`
}

type edg2MissingHeader struct {
	BaseEpoch   string `json:"base_epoch,omitempty"`
	InstanceGen uint64 `json:"instance_gen,omitempty"`
	ResetAll    bool   `json:"reset_all,omitempty"`
	ForceRaw    bool   `json:"force_raw,omitempty"`
	SegIndex    uint32 `json:"seg_index,omitempty"`
}

// EncodeEDG2Missing packs metadata header JSON plus compact edg2.EncodeMissingKeys binary payload.
// When ResetAll is true, Missing is cleared to avoid wasting frame space.
// When len(Missing) exceeds MaxEDG2MissingKeys, it truncates to the first MaxEDG2MissingKeys
// entries and sets ForceRaw = true so the payload never overflows MaxControlPayloadBytes.
func EncodeEDG2Missing(p EDG2MissingPayload) ([]byte, error) {
	missing := p.Missing
	forceRaw := p.ForceRaw
	if p.ResetAll {
		missing = nil
	} else if len(missing) > MaxEDG2MissingKeys {
		missing = missing[:MaxEDG2MissingKeys]
		forceRaw = true
	}

	hdrBytes, err := json.Marshal(edg2MissingHeader{
		BaseEpoch:   p.BaseEpoch,
		InstanceGen: p.InstanceGen,
		ResetAll:    p.ResetAll,
		ForceRaw:    forceRaw,
		SegIndex:    p.SegIndex,
	})
	if err != nil {
		return nil, fmt.Errorf("edgeproto: encode edg2 missing header: %w", err)
	}
	for _, m := range missing {
		if m.Kind != edg2.MissingChunk && m.Kind != edg2.MissingRecipe {
			return nil, fmt.Errorf("%w: invalid missing key kind %q", ErrInvalidWirePayload, m.Kind)
		}
	}
	keyBytes := edg2.EncodeMissingKeys(missing)
	total := 2 + len(hdrBytes) + len(keyBytes)
	if total > MaxControlPayloadBytes {
		return nil, fmt.Errorf("%w: edg2 missing %d > %d", ErrPayloadTooLarge, total, MaxControlPayloadBytes)
	}

	out := make([]byte, total)
	binary.BigEndian.PutUint16(out[0:2], uint16(len(hdrBytes)))
	copy(out[2:2+len(hdrBytes)], hdrBytes)
	copy(out[2+len(hdrBytes):], keyBytes)
	return out, nil
}

// DecodeEDG2Missing unpacks an EDG2MissingPayload using edg2.DecodeMissingKeys.
func DecodeEDG2Missing(data []byte) (EDG2MissingPayload, error) {
	if len(data) < 2 || len(data) > MaxControlPayloadBytes {
		return EDG2MissingPayload{}, fmt.Errorf("%w: edg2 missing size %d", ErrInvalidWirePayload, len(data))
	}
	hdrLen := int(binary.BigEndian.Uint16(data[0:2]))
	if hdrLen == 0 || 2+hdrLen > len(data) {
		return EDG2MissingPayload{}, fmt.Errorf("%w: invalid edg2 missing header length %d", ErrInvalidWirePayload, hdrLen)
	}

	var hdr edg2MissingHeader
	if err := json.Unmarshal(data[2:2+hdrLen], &hdr); err != nil {
		return EDG2MissingPayload{}, fmt.Errorf("%w: decode edg2 missing header: %v", ErrInvalidWirePayload, err)
	}
	missing, err := edg2.DecodeMissingKeys(data[2+hdrLen:])
	if err != nil {
		return EDG2MissingPayload{}, fmt.Errorf("%w: %v", ErrInvalidWirePayload, err)
	}
	return EDG2MissingPayload{
		BaseEpoch:   hdr.BaseEpoch,
		InstanceGen: hdr.InstanceGen,
		ResetAll:    hdr.ResetAll,
		ForceRaw:    hdr.ForceRaw,
		SegIndex:    hdr.SegIndex,
		Missing:     missing,
	}, nil
}

// ContextWriter is implemented by stream writers that support context-bounded writes
// (such as *edgemux.Stream).
type ContextWriter interface {
	WriteContext(ctx context.Context, p []byte) (int, error)
}

// SegRecordHeader is the fixed 10-byte Big-Endian header for each record on an
// EDG2_STREAM data stream: [kind(1B)][flags(1B)][seg_idx(4B BE)][length(4B BE)].
type SegRecordHeader struct {
	Kind     byte
	Flags    byte
	SegIndex uint32
	Length   uint32
}

func isValidSegRecordKind(kind byte) bool {
	switch kind {
	case SegRecordData, SegRecordRetry, SegRecordEOF, SegRecordAbort:
		return true
	default:
		return false
	}
}

// EncodeSegRecordHeader encodes h into a 10-byte Big-Endian wire header.
func EncodeSegRecordHeader(h SegRecordHeader) [SegRecordHeaderSize]byte {
	var out [SegRecordHeaderSize]byte
	out[0] = h.Kind
	out[1] = h.Flags
	binary.BigEndian.PutUint32(out[2:6], h.SegIndex)
	binary.BigEndian.PutUint32(out[6:10], h.Length)
	return out
}

// DecodeSegRecordHeader decodes a 10-byte Big-Endian segment record header and
// validates that Kind is one of SegRecordData, SegRecordRetry, SegRecordEOF, or SegRecordAbort.
func DecodeSegRecordHeader(b []byte) (SegRecordHeader, error) {
	if len(b) < SegRecordHeaderSize {
		return SegRecordHeader{}, fmt.Errorf("%w: seg record header size %d < %d", ErrInvalidWirePayload, len(b), SegRecordHeaderSize)
	}
	kind := b[0]
	if !isValidSegRecordKind(kind) {
		return SegRecordHeader{}, fmt.Errorf("%w: invalid seg record kind 0x%02x", ErrInvalidWirePayload, kind)
	}
	return SegRecordHeader{
		Kind:     kind,
		Flags:    b[1],
		SegIndex: binary.BigEndian.Uint32(b[2:6]),
		Length:   binary.BigEndian.Uint32(b[6:10]),
	}, nil
}

// WriteSegRecordHeader validates and writes a 10-byte segment record header to w.
func WriteSegRecordHeader(ctx context.Context, w ContextWriter, h SegRecordHeader) error {
	if !isValidSegRecordKind(h.Kind) {
		return fmt.Errorf("%w: invalid seg record kind 0x%02x", ErrInvalidWirePayload, h.Kind)
	}
	if w == nil {
		return fmt.Errorf("%w: nil seg record writer", ErrInvalidWirePayload)
	}
	hdr := EncodeSegRecordHeader(h)
	return writeAllContext(ctx, w, hdr[:])
}

// ReadSegRecordHeader reads and validates a 10-byte segment record header from r.
func ReadSegRecordHeader(r io.Reader) (SegRecordHeader, error) {
	var buf [SegRecordHeaderSize]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return SegRecordHeader{}, err
	}
	return DecodeSegRecordHeader(buf[:])
}

// WriteEDG2RetryFrame writes a same-stream EDG2_MISSING retry frame using the
// unified wire format: [4B uint32 BE len(data)][1B kind][data].
func WriteEDG2RetryFrame(ctx context.Context, w ContextWriter, kind byte, data []byte) error {
	if kind != EDG2RetryKindReframe && kind != EDG2RetryKindRaw {
		return fmt.Errorf("%w: invalid edg2 retry kind 0x%02x", ErrInvalidWirePayload, kind)
	}
	if uint64(len(data)) > math.MaxUint32 {
		return fmt.Errorf("%w: edg2 retry frame length %d exceeds uint32", ErrPayloadTooLarge, len(data))
	}
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(len(data)))
	hdr[4] = kind
	if err := writeAllContext(ctx, w, hdr[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		if err := writeAllContext(ctx, w, data); err != nil {
			return err
		}
	}
	return nil
}

func writeAllContext(ctx context.Context, w ContextWriter, p []byte) error {
	for len(p) > 0 {
		n, err := w.WriteContext(ctx, p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

// ReadEDG2RetryFrame reads a same-stream EDG2_MISSING retry frame in the
// unified wire format: [4B uint32 BE len(data)][1B kind][data].
func ReadEDG2RetryFrame(r io.Reader, maxBytes int) (kind byte, data []byte, err error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[0:4])
	kind = hdr[4]
	if kind != EDG2RetryKindReframe && kind != EDG2RetryKindRaw {
		return 0, nil, fmt.Errorf("%w: unknown edg2 retry kind 0x%02x", ErrInvalidWirePayload, kind)
	}
	if maxBytes > 0 && uint64(n) > uint64(maxBytes) {
		return 0, nil, fmt.Errorf("%w: edg2 retry frame %d > %d", ErrPayloadTooLarge, n, maxBytes)
	}
	if n == 0 {
		return kind, nil, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return kind, buf, nil
}
