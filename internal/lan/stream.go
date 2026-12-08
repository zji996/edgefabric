package lan

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/klauspost/compress/zstd"
)

const (
	edg2BudgetWait        = 100 * time.Millisecond
	maxEDG2RetryRounds    = 2
	upgradeHandshakeLimit = 15 * time.Second
	upgradeHalfCloseGrace = 5 * time.Second

	// Fixed O(1) per-stream decode budget for EDG2_STREAM:
	// frameBuf (~2.1 MiB) + decBuf (2.0 MiB) + overhead (~0.4 MiB) = 4.5 MiB.
	edg2StreamBudgetBytes   = (4 << 20) + (512 << 10)
	edg2StreamFrameInitCap  = (2 << 20) + (128 << 10)
	edg2StreamMaxFrameBytes = edg2.MaxStreamSegmentBytes + (256 << 10)
	edg2StreamMaxAbortBytes = 4096
	codingGzip              = "gzip"
)

func (e *Engine) handleStream(ctx context.Context, egress EgressConfig, st *edgemux.Stream) {
	e.activeStreams.Add(1)
	defer e.activeStreams.Add(-1)
	defer func() {
		_ = st.Close()
	}()

	// Propagate peer stream Reset into a per-stream context so upstream HTTP/LLM
	// requests abort immediately when the public client disconnects (P0-2).
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-st.ResetNotify():
			cancel()
		case <-streamCtx.Done():
		}
	}()

	meta, err := edgeproto.DecodeStreamOpenMeta(st.Metadata())
	if err != nil {
		e.sendErrorHead(st, http.StatusBadRequest, fmt.Sprintf("invalid stream open meta: %v", err))
		return
	}

	if meta.Mode == edgeproto.StreamModeTCP {
		e.handleTCPStream(streamCtx, egress, st, meta)
		return
	}

	// Stream-level route snapshot binding (§5.2): value copy of Route taken at
	// AcceptStream time; subsequent ReloadRoutes / host deletion never affects this stream.
	route, _, ok := e.routes.Lookup(meta.Host)
	if !ok {
		e.sendErrorHead(st, http.StatusNotFound, "route not found")
		return
	}

	// Data-plane secondary enforcement: verify route is authorized for this egress
	// by name, tags, and host allowlist (Defense-in-Depth).
	if !edgeproto.RouteMatchesEgress(route, egress.Name, egress.Tags, egress.Hosts) {
		e.sendErrorHead(st, http.StatusNotFound, "route not allowed on egress")
		return
	}

	// Shadow Sink hard redline (§6.1): NEVER forward meta.Shadow==true to real upstream.
	if meta.Shadow {
		e.handleShadowStream(streamCtx, st, meta, route)
		return
	}

	// Secondary defense-in-depth (P1-7): never forward non-shadow traffic to a shadow-only route.
	if route.ShadowOnly {
		e.sendErrorHead(st, http.StatusNotFound, "route is shadow-only")
		return
	}

	// Mode D: WebSocket / HTTP Upgrade bidirectional full-duplex tunnel.
	if meta.Upgrade != "" {
		e.handleUpgradeStream(streamCtx, st, meta, route)
		return
	}

	switch meta.DedupMode {
	case edgeproto.DedupEDG2Stream:
		e.handleEDG2SegmentedStream(streamCtx, st, meta, route)
	case edgeproto.DedupEDG2:
		e.handleEDG2Stream(streamCtx, st, meta, route)
	case edgeproto.DedupZstd:
		e.handleZstdStream(streamCtx, st, meta, route)
	case edgeproto.DedupOff, "":
		e.handleOffStream(streamCtx, st, meta, route)
	default:
		e.sendErrorHead(st, http.StatusBadRequest, fmt.Sprintf("unsupported dedup mode %q", meta.DedupMode))
	}
}

func (e *Engine) sendResponseHead(st *edgemux.Stream, h edgeproto.ResponseHead) error {
	ep, gen := e.identity()
	if h.BaseEpoch == "" {
		h.BaseEpoch = ep
	}
	if h.InstanceGen == 0 {
		h.InstanceGen = gen
	}
	payload, err := edgeproto.EncodeResponseHead(h)
	if err != nil {
		return err
	}
	return st.SendControl(edgemux.FrameOpenAck, payload)
}

func (e *Engine) sendErrorHead(st *edgemux.Stream, status int, msg string) {
	_ = e.sendResponseHead(st, edgeproto.ResponseHead{
		StatusCode: status,
		Error:      msg,
	})
	_ = st.CloseWrite()
}

// edg2DecodedBody holds either a budgeted decoded buffer or a zero-allocation
// raw streaming reader when InflightBudget is saturated (P0-5).
type edg2DecodedBody struct {
	data      []byte
	share     *edg2.BudgetShare
	stream    io.Reader
	streamLen int64
}

func (e *Engine) maxAllowedEDG2Bytes(route edgeproto.Route) int64 {
	maxAllowed := int64(e.cfg.MaxFrameBytes)
	if route.MaxBodyMiB > 0 {
		if rb := int64(route.MaxBodyMiB) << 20; rb < maxAllowed {
			maxAllowed = rb
		}
	}
	return maxAllowed
}

// edg2StreamAckReader wraps a streaming Raw retry body so FrameEDG2OK is emitted
// once all raw bytes have been read from st without buffering the entire body.
type edg2StreamAckReader struct {
	r        io.Reader
	engine   *Engine
	st       *edgemux.Stream
	totalLen int
	ackOnce  sync.Once
}

func (r *edg2StreamAckReader) sendAck() {
	r.ackOnce.Do(func() {
		ep, gen := r.engine.identity()
		ackPayload, err := edgeproto.EncodeEDG2Ack(edgeproto.EDG2AckPayload{
			BaseEpoch:    ep,
			InstanceGen:  gen,
			DecodedBytes: r.totalLen,
		})
		if err == nil {
			_ = r.st.SendControl(edgemux.FrameEDG2OK, ackPayload)
		}
	})
}

func (r *edg2StreamAckReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if errors.Is(err, io.EOF) {
		r.sendAck()
	}
	return n, err
}

func readEDG2RetryHeader(r io.Reader, maxBytes int64) (length int64, kind byte, err error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, err
	}
	n := int64(binary.BigEndian.Uint32(hdr[0:4]))
	kind = hdr[4]
	if kind != edgeproto.EDG2RetryKindReframe && kind != edgeproto.EDG2RetryKindRaw {
		return 0, 0, fmt.Errorf("unknown edg2 retry kind 0x%02x", kind)
	}
	if maxBytes > 0 && n > maxBytes {
		return 0, 0, fmt.Errorf("edg2 retry frame %d exceeds limit %d", n, maxBytes)
	}
	return n, kind, nil
}

// decodeEDG2FromStream executes the EDG2 decode + early EDG2_OK / bounded-retransmit
// EDG2_MISSING protocol on st with strict OOM protection (P0-5):
//   - Hard-validates meta.OrigLen against min(route.MaxBodyMiB, MaxFrameBytes).
//   - Acquires InflightBudget BEFORE allocating the frame buffer.
//   - When InflightBudget is exhausted, discards the initial frame and streams
//     EDG2RetryKindRaw directly to upstream with zero full-body allocation.
//   - Supports up to 2 retry rounds with ForceRaw fallback on ResetAll, >1800
//     missing keys, or repeated missing keys.
func (e *Engine) decodeEDG2FromStream(ctx context.Context, st *edgemux.Stream, meta edgeproto.StreamOpenMeta, route edgeproto.Route) (edg2DecodedBody, int, error) {
	maxAllowed := e.maxAllowedEDG2Bytes(route)
	if meta.OrigLen <= 0 {
		return edg2DecodedBody{}, http.StatusBadRequest, fmt.Errorf("invalid edg2 orig_len %d", meta.OrigLen)
	}
	if int64(meta.OrigLen) > maxAllowed {
		return edg2DecodedBody{}, http.StatusRequestEntityTooLarge, fmt.Errorf("edg2 orig_len %d exceeds limit %d", meta.OrigLen, maxAllowed)
	}

	// Read 4-byte length prefix BEFORE allocating frame buffer.
	var lenBuf [4]byte
	if _, err := io.ReadFull(st, lenBuf[:]); err != nil {
		return edg2DecodedBody{}, http.StatusBadGateway, fmt.Errorf("read edg2 frame length: %w", err)
	}
	frameLen := binary.BigEndian.Uint32(lenBuf[:])
	if frameLen == 0 {
		return edg2DecodedBody{}, http.StatusBadRequest, fmt.Errorf("empty edg2 frame")
	}
	if uint64(frameLen) > uint64(e.cfg.MaxFrameBytes) {
		return edg2DecodedBody{}, http.StatusRequestEntityTooLarge, fmt.Errorf("frame length %d exceeds max %d", frameLen, e.cfg.MaxFrameBytes)
	}

	need := int64(frameLen) + int64(meta.OrigLen) + edg2.RequestOverhead
	share := e.budget.TakeWithin(ctx, need, edg2BudgetWait)
	if share == nil {
		// Inflight budget exhausted: discard initial frame bytes without buffering,
		// request ForceRaw from peer, and stream raw body straight to upstream.
		if _, err := io.CopyN(io.Discard, st, int64(frameLen)); err != nil {
			return edg2DecodedBody{}, http.StatusBadGateway, fmt.Errorf("discard edg2 frame: %w", err)
		}
		ep, gen := e.identity()
		missPayload, encErr := edgeproto.EncodeEDG2Missing(edgeproto.EDG2MissingPayload{
			BaseEpoch:   ep,
			InstanceGen: gen,
			ResetAll:    false,
			ForceRaw:    true,
		})
		if encErr != nil {
			return edg2DecodedBody{}, http.StatusBadGateway, encErr
		}
		if err := st.SendControl(edgemux.FrameEDG2Missing, missPayload); err != nil {
			return edg2DecodedBody{}, http.StatusBadGateway, err
		}
		rawLen, kind, err := readEDG2RetryHeader(st, maxAllowed)
		if err != nil {
			return edg2DecodedBody{}, http.StatusBadGateway, fmt.Errorf("read edg2 raw retry header: %w", err)
		}
		if kind != edgeproto.EDG2RetryKindRaw {
			return edg2DecodedBody{}, http.StatusBadGateway, fmt.Errorf("budget exhausted: expected raw retry (0x02), got 0x%02x", kind)
		}
		ackReader := &edg2StreamAckReader{
			r:        io.LimitReader(st, rawLen),
			engine:   e,
			st:       st,
			totalLen: int(rawLen),
		}
		if rawLen == 0 {
			ackReader.sendAck()
		}
		return edg2DecodedBody{
			stream:    ackReader,
			streamLen: rawLen,
		}, 0, nil
	}

	frame := make([]byte, frameLen)
	if _, err := io.ReadFull(st, frame); err != nil {
		share.Free()
		return edg2DecodedBody{}, http.StatusBadGateway, fmt.Errorf("read edg2 frame: %w", err)
	}

	res, err := e.decoder.DecodeFrame2(frame, meta.OrigLen)
	frame = nil // drop compressed frame immediately after decode
	if err != nil {
		share.Free()
		return edg2DecodedBody{}, http.StatusBadGateway, fmt.Errorf("decode edg2 frame: %w", err)
	}

	ep, gen := e.identity()
	if !res.HasMissing() {
		e.edg2Hits.Add(1)
		if err := e.sendEDG2OK(st, ep, gen, len(res.Body)); err != nil {
			share.Free()
			return edg2DecodedBody{}, http.StatusBadGateway, err
		}
		share.Shrink(int64(len(res.Body)) + edg2.RequestOverhead)
		return edg2DecodedBody{data: res.Body, share: share}, 0, nil
	}

	// Missing chunks/recipes: bounded retransmit loop (up to 2 rounds) with ForceRaw fallback.
	for round := 1; round <= maxEDG2RetryRounds; round++ {
		e.edg2Missing.Add(1)
		ep, gen = e.identity()
		resetAll := round == 1 && meta.BaseEpoch != "" && meta.BaseEpoch != ep

		var missing []edg2.MissingKey
		forceRaw := false
		if resetAll {
			missing = nil
			forceRaw = true
		} else {
			missing = res.MissingKeys
			if len(missing) > edgeproto.MaxEDG2MissingKeys {
				missing = missing[:edgeproto.MaxEDG2MissingKeys]
				forceRaw = true
			}
			if round >= maxEDG2RetryRounds {
				forceRaw = true
			}
		}

		missPayload, err := edgeproto.EncodeEDG2Missing(edgeproto.EDG2MissingPayload{
			BaseEpoch:   ep,
			InstanceGen: gen,
			ResetAll:    resetAll,
			ForceRaw:    forceRaw,
			Missing:     missing,
		})
		if err != nil {
			share.Free()
			return edg2DecodedBody{}, http.StatusBadGateway, err
		}
		if err := st.SendControl(edgemux.FrameEDG2Missing, missPayload); err != nil {
			share.Free()
			return edg2DecodedBody{}, http.StatusBadGateway, err
		}

		kind, payload, err := edgeproto.ReadEDG2RetryFrame(st, e.cfg.MaxFrameBytes)
		if err != nil {
			share.Free()
			return edg2DecodedBody{}, http.StatusBadGateway, fmt.Errorf("read edg2 retransmit: %w", err)
		}

		ep, gen = e.identity()
		switch kind {
		case edgeproto.EDG2RetryKindRaw:
			if int64(len(payload)) > maxAllowed {
				share.Free()
				return edg2DecodedBody{}, http.StatusRequestEntityTooLarge, fmt.Errorf("edg2 raw retry %d exceeds limit %d", len(payload), maxAllowed)
			}
			if err := e.sendEDG2OK(st, ep, gen, len(payload)); err != nil {
				share.Free()
				return edg2DecodedBody{}, http.StatusBadGateway, err
			}
			share.Shrink(int64(len(payload)) + edg2.RequestOverhead)
			return edg2DecodedBody{data: payload, share: share}, 0, nil

		case edgeproto.EDG2RetryKindReframe:
			res, err = e.decoder.DecodeFrame2(payload, meta.OrigLen)
			payload = nil
			if err != nil {
				share.Free()
				return edg2DecodedBody{}, http.StatusBadGateway, fmt.Errorf("decode edg2 retransmit: %w", err)
			}
			if !res.HasMissing() {
				if err := e.sendEDG2OK(st, ep, gen, len(res.Body)); err != nil {
					share.Free()
					return edg2DecodedBody{}, http.StatusBadGateway, err
				}
				share.Shrink(int64(len(res.Body)) + edg2.RequestOverhead)
				return edg2DecodedBody{data: res.Body, share: share}, 0, nil
			}
			if round == maxEDG2RetryRounds {
				share.Free()
				return edg2DecodedBody{}, http.StatusBadGateway, fmt.Errorf("edg2 retransmit still missing %d keys", len(res.MissingKeys))
			}

		default:
			share.Free()
			return edg2DecodedBody{}, http.StatusBadGateway, fmt.Errorf("unknown edg2 retransmit kind 0x%02x", kind)
		}
	}

	share.Free()
	return edg2DecodedBody{}, http.StatusBadGateway, fmt.Errorf("edg2 retransmit exhausted")
}

func (e *Engine) sendEDG2OK(st *edgemux.Stream, ep string, gen uint64, decodedBytes int) error {
	ackPayload, err := edgeproto.EncodeEDG2Ack(edgeproto.EDG2AckPayload{
		BaseEpoch:    ep,
		InstanceGen:  gen,
		DecodedBytes: decodedBytes,
	})
	if err != nil {
		return err
	}
	return st.SendControl(edgemux.FrameEDG2OK, ackPayload)
}

func (e *Engine) sendEDG2SegOK(st *edgemux.Stream, ep string, gen uint64, segIndex uint32, decodedBytes int) error {
	ackPayload, err := edgeproto.EncodeEDG2Ack(edgeproto.EDG2AckPayload{
		BaseEpoch:    ep,
		InstanceGen:  gen,
		DecodedBytes: decodedBytes,
		SegIndex:     segIndex,
	})
	if err != nil {
		return err
	}
	return st.SendControl(edgemux.FrameEDG2OK, ackPayload)
}

func (e *Engine) sendBudgetSaturated503(st *edgemux.Stream) {
	_ = e.sendResponseHead(st, edgeproto.ResponseHead{
		StatusCode: http.StatusServiceUnavailable,
		Headers: http.Header{
			"Retry-After": {"1"},
		},
		Error: "lan inflight budget saturated",
	})
	_ = st.CloseWrite()
}

type segAbortInfo struct {
	status int
	reason string
}

func readSegAbortPayload(r io.Reader, length uint32) (segAbortInfo, error) {
	readLen := int(length)
	extra := int64(0)
	if readLen > edg2StreamMaxAbortBytes {
		extra = int64(readLen - edg2StreamMaxAbortBytes)
		readLen = edg2StreamMaxAbortBytes
	}
	buf := make([]byte, readLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return segAbortInfo{}, err
	}
	if extra > 0 {
		if _, err := io.CopyN(io.Discard, r, extra); err != nil {
			return segAbortInfo{}, err
		}
	}
	status := http.StatusBadRequest
	reason := "peer aborted stream"
	if len(buf) >= 2 {
		s := int(binary.BigEndian.Uint16(buf[0:2]))
		if s >= 400 && s <= 599 {
			status = s
		}
		if len(buf) > 2 {
			reason = string(buf[2:])
		}
	}
	return segAbortInfo{status: status, reason: reason}, nil
}

func readSegEOFPayload(r io.Reader, length uint32, allowShadowHash bool) (totalOrig uint64, shaHex string, hasSHA bool, err error) {
	if length != 8 && !(allowShadowHash && length == 40) {
		return 0, "", false, fmt.Errorf("invalid seg EOF payload length %d", length)
	}
	var buf [40]byte
	if _, err := io.ReadFull(r, buf[:length]); err != nil {
		return 0, "", false, err
	}
	totalOrig = binary.BigEndian.Uint64(buf[0:8])
	if length == 40 {
		shaHex = hex.EncodeToString(buf[8:40])
		hasSHA = true
	}
	return totalOrig, shaHex, hasSHA, nil
}

// edg2SegDecoder decodes EDG2_STREAM segments using fixed reusable O(1) buffers
// and a bounded same-segment retry loop that NEVER requests ForceRaw plaintext.
type edg2SegDecoder struct {
	e            *Engine
	st           *edgemux.Stream
	meta         edgeproto.StreamOpenMeta
	maxBodyBytes int64
	frameBuf     []byte
	decBuf       []byte
	totalDecoded int64
	epochSynced  bool
}

func newEDG2SegDecoder(e *Engine, st *edgemux.Stream, meta edgeproto.StreamOpenMeta, route edgeproto.Route) *edg2SegDecoder {
	var maxBody int64
	if route.MaxBodyMiB > 0 {
		maxBody = int64(route.MaxBodyMiB) << 20
	}
	return &edg2SegDecoder{
		e:            e,
		st:           st,
		meta:         meta,
		maxBodyBytes: maxBody,
		frameBuf:     make([]byte, 0, edg2StreamFrameInitCap),
		decBuf:       make([]byte, 0, edg2.DefaultStreamSegmentBytes),
	}
}

func (d *edg2SegDecoder) readSegFrame(length uint32) (segOrigLen uint32, frame []byte, errStatus int, err error) {
	if length < 4 {
		return 0, nil, http.StatusBadRequest, fmt.Errorf("edg2 segment record too short: %d", length)
	}
	if length > edg2StreamMaxFrameBytes {
		return 0, nil, http.StatusRequestEntityTooLarge, fmt.Errorf("edg2 segment frame %d exceeds max %d", length, edg2StreamMaxFrameBytes)
	}
	var origBuf [4]byte
	if _, err := io.ReadFull(d.st, origBuf[:]); err != nil {
		return 0, nil, http.StatusBadGateway, fmt.Errorf("read segment orig_len: %w", err)
	}
	segOrigLen = binary.BigEndian.Uint32(origBuf[:])
	if int(segOrigLen) > edg2.MaxStreamSegmentBytes {
		return 0, nil, http.StatusRequestEntityTooLarge, fmt.Errorf("segment orig_len %d exceeds max %d", segOrigLen, edg2.MaxStreamSegmentBytes)
	}
	frameLen := int(length) - 4
	if cap(d.frameBuf) < frameLen {
		d.frameBuf = make([]byte, frameLen)
	} else {
		d.frameBuf = d.frameBuf[:frameLen]
	}
	if _, err := io.ReadFull(d.st, d.frameBuf); err != nil {
		return 0, nil, http.StatusBadGateway, fmt.Errorf("read segment frame: %w", err)
	}
	return segOrigLen, d.frameBuf, 0, nil
}

// decodeSegment decodes one SegRecordData record (and up to maxEDG2RetryRounds
// same-segment SegRecordRetry rounds on missing chunks/recipes). The returned
// slice aliases d.decBuf and remains valid until the next call to decodeSegment.
func (d *edg2SegDecoder) decodeSegment(hdr edgeproto.SegRecordHeader, expectedSegIdx uint32) (decoded []byte, isFinal bool, aborted *segAbortInfo, errStatus int, err error) {
	if hdr.Kind != edgeproto.SegRecordData {
		return nil, false, nil, http.StatusBadRequest, fmt.Errorf("expected SegRecordData, got 0x%02x", hdr.Kind)
	}
	if hdr.SegIndex != expectedSegIdx {
		return nil, false, nil, http.StatusBadRequest, fmt.Errorf("unexpected seg_index %d, want %d", hdr.SegIndex, expectedSegIdx)
	}

	segOrigLen, frame, status, err := d.readSegFrame(hdr.Length)
	if err != nil {
		return nil, false, nil, status, err
	}
	if d.maxBodyBytes > 0 && d.totalDecoded+int64(segOrigLen) > d.maxBodyBytes {
		return nil, false, nil, http.StatusRequestEntityTooLarge, fmt.Errorf("decoded stream size %d exceeds max_body_mib limit %d", d.totalDecoded+int64(segOrigLen), d.maxBodyBytes)
	}

	isFinal = (hdr.Flags & edgeproto.FlagSegFinal) != 0

	res, err := d.e.decoder.DecodeSegment2(frame, int(segOrigLen), d.decBuf[:0])
	if err != nil {
		return nil, false, nil, http.StatusBadGateway, fmt.Errorf("decode edg2 segment %d: %w", hdr.SegIndex, err)
	}

	if !res.HasMissing() {
		d.e.edg2Hits.Add(1)
		ep, gen := d.e.identity()
		if err := d.e.sendEDG2SegOK(d.st, ep, gen, hdr.SegIndex, len(res.Body)); err != nil {
			return nil, false, nil, http.StatusBadGateway, err
		}
		d.totalDecoded += int64(len(res.Body))
		if cap(res.Body) > cap(d.decBuf) {
			d.decBuf = res.Body[:0]
		}
		return res.Body, isFinal, nil, 0, nil
	}

	// Same-segment missing-key recovery loop (zero ForceRaw plaintext fallback).
	for round := 1; round <= maxEDG2RetryRounds; round++ {
		d.e.edg2Missing.Add(1)
		ep, gen := d.e.identity()
		resetAll := round == 1 && !d.epochSynced && d.meta.BaseEpoch != "" && d.meta.BaseEpoch != ep

		var missing []edg2.MissingKey
		if resetAll {
			d.epochSynced = true
		} else if len(res.MissingKeys) > edgeproto.MaxEDG2MissingKeys {
			// Guardrail: never allow EncodeEDG2Missing to implicitly set ForceRaw.
			resetAll = true
		} else {
			missing = res.MissingKeys
		}

		missPayload, err := edgeproto.EncodeEDG2Missing(edgeproto.EDG2MissingPayload{
			BaseEpoch:   ep,
			InstanceGen: gen,
			ResetAll:    resetAll,
			ForceRaw:    false, // NEVER request raw plaintext in EDG2_STREAM.
			SegIndex:    hdr.SegIndex,
			Missing:     missing,
		})
		if err != nil {
			return nil, false, nil, http.StatusBadGateway, err
		}
		if err := d.st.SendControl(edgemux.FrameEDG2Missing, missPayload); err != nil {
			return nil, false, nil, http.StatusBadGateway, err
		}

		retryHdr, err := edgeproto.ReadSegRecordHeader(d.st)
		if err != nil {
			return nil, false, nil, http.StatusBadGateway, fmt.Errorf("read edg2 segment %d retry header: %w", hdr.SegIndex, err)
		}
		if retryHdr.Kind == edgeproto.SegRecordAbort {
			ab, abErr := readSegAbortPayload(d.st, retryHdr.Length)
			if abErr != nil {
				return nil, false, nil, http.StatusBadGateway, fmt.Errorf("read segment abort payload: %w", abErr)
			}
			return nil, false, &ab, 0, nil
		}
		if retryHdr.Kind != edgeproto.SegRecordRetry {
			return nil, false, nil, http.StatusBadRequest, fmt.Errorf("expected SegRecordRetry for seg %d, got 0x%02x", hdr.SegIndex, retryHdr.Kind)
		}
		if retryHdr.SegIndex != hdr.SegIndex {
			return nil, false, nil, http.StatusBadRequest, fmt.Errorf("retry seg_index %d != %d", retryHdr.SegIndex, hdr.SegIndex)
		}

		retryOrigLen, retryFrame, status, err := d.readSegFrame(retryHdr.Length)
		if err != nil {
			return nil, false, nil, status, err
		}
		if retryOrigLen != segOrigLen {
			return nil, false, nil, http.StatusBadRequest, fmt.Errorf("retry seg %d orig_len %d != %d", hdr.SegIndex, retryOrigLen, segOrigLen)
		}
		if (retryHdr.Flags & edgeproto.FlagSegFinal) != 0 {
			isFinal = true
		}

		res, err = d.e.decoder.DecodeSegment2(retryFrame, int(segOrigLen), d.decBuf[:0])
		if err != nil {
			return nil, false, nil, http.StatusBadGateway, fmt.Errorf("decode edg2 segment %d retry: %w", hdr.SegIndex, err)
		}
		if !res.HasMissing() {
			ep, gen = d.e.identity()
			if err := d.e.sendEDG2SegOK(d.st, ep, gen, hdr.SegIndex, len(res.Body)); err != nil {
				return nil, false, nil, http.StatusBadGateway, err
			}
			d.totalDecoded += int64(len(res.Body))
			if cap(res.Body) > cap(d.decBuf) {
				d.decBuf = res.Body[:0]
			}
			return res.Body, isFinal, nil, 0, nil
		}
		if round == maxEDG2RetryRounds {
			return nil, false, nil, http.StatusBadGateway, fmt.Errorf("edg2 segment %d still missing %d keys after %d retries", hdr.SegIndex, len(res.MissingKeys), maxEDG2RetryRounds)
		}
	}

	return nil, false, nil, http.StatusBadGateway, fmt.Errorf("edg2 segment %d retry exhausted", hdr.SegIndex)
}

// handleEDG2SegmentedStream executes the O(1)-memory streaming EDG2_STREAM
// decode protocol with zero ForceRaw plaintext fallback:
//   - Reserves a fixed 4.5 MiB budget share (503 + Retry-After: 1 if saturated).
//   - Fast path: single-segment FlagSegFinal without zstd/gzip restoration
//     forwards directly with exact Content-Length and zero io.Pipe overhead.
//   - Streaming path (>2 MiB or restoring zstd/gzip): streams decoded segments
//     concurrently to upstream via io.Pipe with SEG_ABORT cancellation safety.
func (e *Engine) handleEDG2SegmentedStream(ctx context.Context, st *edgemux.Stream, meta edgeproto.StreamOpenMeta, route edgeproto.Route) {
	share := e.budget.TakeWithin(ctx, edg2StreamBudgetBytes, edg2BudgetWait)
	if share == nil {
		e.sendBudgetSaturated503(st)
		return
	}
	freeShare := func() {
		if share != nil {
			share.Free()
			share = nil
		}
	}
	defer freeShare()

	sd := newEDG2SegDecoder(e, st, meta, route)

	hdr0, err := edgeproto.ReadSegRecordHeader(st)
	if err != nil {
		e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("read edg2 seg 0 header: %v", err))
		return
	}
	switch hdr0.Kind {
	case edgeproto.SegRecordEOF:
		totalOrig, _, _, eofErr := readSegEOFPayload(st, hdr0.Length, false)
		if eofErr != nil {
			e.sendErrorHead(st, http.StatusBadRequest, fmt.Sprintf("read edg2 seg EOF: %v", eofErr))
			return
		}
		if totalOrig != 0 {
			e.sendErrorHead(st, http.StatusBadRequest, fmt.Sprintf("edg2 empty stream expected 0 bytes, got %d", totalOrig))
			return
		}
		freeShare()
		req, err := buildUpstreamRequest(ctx, route.Upstream, meta, http.NoBody, 0)
		if err != nil {
			e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("build upstream request: %v", err))
			return
		}
		e.forwardAndWriteResponse(st, req, route)
		return

	case edgeproto.SegRecordAbort:
		ab, abErr := readSegAbortPayload(st, hdr0.Length)
		if abErr != nil {
			e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("read edg2 seg abort: %v", abErr))
			return
		}
		freeShare()
		e.sendErrorHead(st, ab.status, ab.reason)
		return

	case edgeproto.SegRecordData:
	default:
		e.sendErrorHead(st, http.StatusBadRequest, fmt.Sprintf("unexpected initial seg record kind 0x%02x", hdr0.Kind))
		return
	}

	decoded0, isFinal, ab, errStatus, err := sd.decodeSegment(hdr0, 0)
	if ab != nil {
		freeShare()
		e.sendErrorHead(st, ab.status, ab.reason)
		return
	}
	if err != nil {
		if errStatus == 0 {
			errStatus = http.StatusBadGateway
		}
		freeShare()
		e.sendErrorHead(st, errStatus, err.Error())
		return
	}

	restoreZstd := strings.EqualFold(meta.BodyCoding, edg2.CodingZstd)
	restoreGzip := strings.EqualFold(meta.BodyCoding, codingGzip)

	// Fast path: single-segment FlagSegFinal without re-compression preserves
	// exact Content-Length with zero io.Pipe overhead.
	if isFinal && !restoreZstd && !restoreGzip {
		rr := newReleasingReader(decoded0, share)
		share = nil // ownership transferred to releasingReader
		defer rr.Close()

		req, err := buildUpstreamRequest(ctx, route.Upstream, meta, rr, int64(len(decoded0)))
		if err != nil {
			e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("build upstream request: %v", err))
			return
		}
		e.forwardAndWriteResponse(st, req, route)
		return
	}

	// Streaming path (>2 MiB or restoring zstd/gzip): pipe decoded segments
	// concurrently into upstream request body (ContentLength = -1).
	upCtx, upCancel := context.WithCancel(ctx)
	defer upCancel()

	pr, pw := io.Pipe()
	var bodyWriter io.Writer = pw
	var bodyCompressor io.Closer
	if restoreZstd {
		zw, zerr := zstd.NewWriter(pw,
			zstd.WithEncoderLevel(zstd.SpeedFastest),
			zstd.WithLowerEncoderMem(true),
		)
		if zerr != nil {
			_ = pr.Close()
			_ = pw.Close()
			e.sendErrorHead(st, http.StatusInternalServerError, fmt.Sprintf("init zstd encoder: %v", zerr))
			return
		}
		bodyWriter = zw
		bodyCompressor = zw
	} else if restoreGzip {
		gw, gerr := gzip.NewWriterLevel(pw, gzip.BestSpeed)
		if gerr != nil {
			_ = pr.Close()
			_ = pw.Close()
			e.sendErrorHead(st, http.StatusInternalServerError, fmt.Sprintf("init gzip encoder: %v", gerr))
			return
		}
		bodyWriter = gw
		bodyCompressor = gw
	}

	req, err := buildUpstreamRequest(upCtx, route.Upstream, meta, pr, -1)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		if bodyCompressor != nil {
			_ = bodyCompressor.Close()
		}
		e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("build upstream request: %v", err))
		return
	}
	if restoreZstd {
		req.Header.Set("Content-Encoding", edg2.CodingZstd)
	} else if restoreGzip {
		req.Header.Set("Content-Encoding", codingGzip)
	}

	var aborted atomic.Bool
	var respSent atomic.Bool
	forwardDone := make(chan struct{})
	go func() {
		defer close(forwardDone)
		defer pr.Close()
		e.forwardAndWriteResponseGuarded(st, req, route, &aborted, &respSent)
	}()

	abortUpstream := func(cause error, status int, msg string) {
		aborted.Store(true)
		_ = pw.CloseWithError(cause)
		if bodyCompressor != nil {
			_ = bodyCompressor.Close()
		}
		upCancel()
		freeShare()
		<-forwardDone
		if respSent.CompareAndSwap(false, true) {
			if status < 400 || status > 599 {
				status = http.StatusBadGateway
			}
			e.sendErrorHead(st, status, msg)
		}
	}

	finishUpstream := func() {
		var closeErr error
		if bodyCompressor != nil {
			closeErr = bodyCompressor.Close()
		}
		if closeErr != nil {
			_ = pw.CloseWithError(closeErr)
		} else {
			_ = pw.Close()
		}
		freeShare()
		<-forwardDone
	}

	if len(decoded0) > 0 {
		if _, werr := bodyWriter.Write(decoded0); werr != nil {
			// Upstream closed the request body early (e.g. 401/429).
			_ = pw.CloseWithError(werr)
			if bodyCompressor != nil {
				_ = bodyCompressor.Close()
			}
			freeShare()
			<-forwardDone
			return
		}
	}
	if isFinal {
		finishUpstream()
		return
	}

	for segIdx := uint32(1); ; segIdx++ {
		hdr, err := edgeproto.ReadSegRecordHeader(st)
		if err != nil {
			abortUpstream(err, http.StatusBadGateway, fmt.Sprintf("read edg2 seg %d header: %v", segIdx, err))
			return
		}
		switch hdr.Kind {
		case edgeproto.SegRecordEOF:
			totalOrig, _, _, eofErr := readSegEOFPayload(st, hdr.Length, false)
			if eofErr != nil {
				abortUpstream(eofErr, http.StatusBadRequest, fmt.Sprintf("read edg2 seg EOF: %v", eofErr))
				return
			}
			if totalOrig != uint64(sd.totalDecoded) {
				mismatchErr := fmt.Errorf("edg2 stream total bytes mismatch: header=%d decoded=%d", totalOrig, sd.totalDecoded)
				abortUpstream(mismatchErr, http.StatusBadGateway, mismatchErr.Error())
				return
			}
			finishUpstream()
			return

		case edgeproto.SegRecordAbort:
			ab, abErr := readSegAbortPayload(st, hdr.Length)
			if abErr != nil {
				abortUpstream(abErr, http.StatusBadGateway, fmt.Sprintf("read edg2 seg abort: %v", abErr))
				return
			}
			abortUpstream(fmt.Errorf("peer aborted stream (%d): %s", ab.status, ab.reason), ab.status, ab.reason)
			return

		case edgeproto.SegRecordData:
			decoded, segFinal, ab, errStatus, err := sd.decodeSegment(hdr, segIdx)
			if ab != nil {
				abortUpstream(fmt.Errorf("peer aborted stream (%d): %s", ab.status, ab.reason), ab.status, ab.reason)
				return
			}
			if err != nil {
				abortUpstream(err, errStatus, err.Error())
				return
			}
			if len(decoded) > 0 {
				if _, werr := bodyWriter.Write(decoded); werr != nil {
					_ = pw.CloseWithError(werr)
					if bodyCompressor != nil {
						_ = bodyCompressor.Close()
					}
					freeShare()
					<-forwardDone
					return
				}
			}
			if segFinal {
				finishUpstream()
				return
			}

		default:
			protoErr := fmt.Errorf("unexpected seg record kind 0x%02x at seg %d", hdr.Kind, segIdx)
			abortUpstream(protoErr, http.StatusBadRequest, protoErr.Error())
			return
		}
	}
}

func (e *Engine) decodeEDG2SegmentedShadow(ctx context.Context, st *edgemux.Stream, meta edgeproto.StreamOpenMeta, route edgeproto.Route) (gotSHA string, verified bool, errStatus int, err error) {
	share := e.budget.TakeWithin(ctx, edg2StreamBudgetBytes, edg2BudgetWait)
	if share == nil {
		return "", false, http.StatusServiceUnavailable, fmt.Errorf("lan inflight budget saturated")
	}
	freeShare := func() {
		if share != nil {
			share.Free()
			share = nil
		}
	}
	defer freeShare()

	sd := newEDG2SegDecoder(e, st, meta, route)
	h := sha256.New()
	sawFinal := false

	for segIdx := uint32(0); ; {
		hdr, rerr := edgeproto.ReadSegRecordHeader(st)
		if rerr != nil {
			if sawFinal && errors.Is(rerr, io.EOF) {
				freeShare()
				return hex.EncodeToString(h.Sum(nil)), false, 0, nil
			}
			return "", false, http.StatusBadGateway, fmt.Errorf("read shadow seg header: %w", rerr)
		}
		switch hdr.Kind {
		case edgeproto.SegRecordData:
			decoded, isFinal, ab, status, derr := sd.decodeSegment(hdr, segIdx)
			if ab != nil {
				return "", false, ab.status, fmt.Errorf("shadow peer aborted (%d): %s", ab.status, ab.reason)
			}
			if derr != nil {
				return "", false, status, derr
			}
			if len(decoded) > 0 {
				_, _ = h.Write(decoded)
			}
			segIdx++
			if isFinal {
				sawFinal = true
			}

		case edgeproto.SegRecordEOF:
			totalOrig, eofSHA, hasEOFSHA, eofErr := readSegEOFPayload(st, hdr.Length, true)
			if eofErr != nil {
				return "", false, http.StatusBadRequest, fmt.Errorf("read shadow seg EOF: %w", eofErr)
			}
			freeShare()
			gotSHA = hex.EncodeToString(h.Sum(nil))
			if hasEOFSHA {
				if totalOrig == uint64(sd.totalDecoded) && strings.EqualFold(gotSHA, eofSHA) {
					e.shadowOK.Add(1)
				} else {
					e.shadowMismatch.Add(1)
				}
				return gotSHA, true, 0, nil
			}
			if totalOrig != uint64(sd.totalDecoded) {
				e.shadowMismatch.Add(1)
				return gotSHA, true, 0, nil
			}
			return gotSHA, false, 0, nil

		case edgeproto.SegRecordAbort:
			ab, abErr := readSegAbortPayload(st, hdr.Length)
			if abErr != nil {
				return "", false, http.StatusBadGateway, fmt.Errorf("read shadow seg abort: %w", abErr)
			}
			return "", false, ab.status, fmt.Errorf("shadow peer aborted (%d): %s", ab.status, ab.reason)

		default:
			return "", false, http.StatusBadRequest, fmt.Errorf("unexpected shadow seg record kind 0x%02x", hdr.Kind)
		}
	}
}

func wrapZstdStreamReader(src io.Reader) (io.ReadCloser, error) {
	pr, pw := io.Pipe()
	zw, err := zstd.NewWriter(pw,
		zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithLowerEncoderMem(true),
	)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, err
	}
	go func() {
		_, copyErr := io.Copy(zw, src)
		closeErr := zw.Close()
		if copyErr != nil {
			_ = pw.CloseWithError(copyErr)
			return
		}
		if closeErr != nil {
			_ = pw.CloseWithError(closeErr)
			return
		}
		_ = pw.Close()
	}()
	return pr, nil
}

func (e *Engine) handleEDG2Stream(ctx context.Context, st *edgemux.Stream, meta edgeproto.StreamOpenMeta, route edgeproto.Route) {
	decoded, errStatus, err := e.decodeEDG2FromStream(ctx, st, meta, route)
	if err != nil {
		if errStatus == 0 {
			errStatus = http.StatusBadGateway
		}
		e.sendErrorHead(st, errStatus, err.Error())
		return
	}

	restoreZstd := strings.EqualFold(meta.BodyCoding, edg2.CodingZstd)

	var body io.Reader
	var bodyLen int64
	var cleanup func()

	if decoded.stream != nil {
		// Streaming Raw fallback (InflightBudget full): zero full-body allocation.
		if restoreZstd {
			zrc, zerr := wrapZstdStreamReader(decoded.stream)
			if zerr != nil {
				e.sendErrorHead(st, http.StatusInternalServerError, fmt.Sprintf("init zstd encoder: %v", zerr))
				return
			}
			body = zrc
			bodyLen = -1
			cleanup = func() { _ = zrc.Close() }
		} else {
			body = io.NopCloser(decoded.stream)
			bodyLen = decoded.streamLen
		}
	} else {
		upstreamBody := decoded.data
		decoded.data = nil
		if restoreZstd {
			upstreamBody = edg2.EncodeZstd(upstreamBody)
		}
		bodyLen = int64(len(upstreamBody))
		rr := newReleasingReader(upstreamBody, decoded.share)
		upstreamBody = nil
		body = rr
		cleanup = func() { _ = rr.Close() }
	}
	if cleanup != nil {
		defer cleanup()
	}

	req, err := buildUpstreamRequest(ctx, route.Upstream, meta, body, bodyLen)
	if err != nil {
		e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("build upstream request: %v", err))
		return
	}
	if restoreZstd {
		req.Header.Set("Content-Encoding", edg2.CodingZstd)
	}

	e.forwardAndWriteResponse(st, req, route)
}

func (e *Engine) handleZstdStream(ctx context.Context, st *edgemux.Stream, meta edgeproto.StreamOpenMeta, route edgeproto.Route) {
	maxBodyBytes := int64(route.MaxBodyMiB) << 20
	if maxBodyBytes <= 0 {
		maxBodyBytes = int64(edgeproto.DefaultMaxBodyMiB) << 20
	}
	zr, err := edg2.NewZstdStreamReader(st, maxBodyBytes)
	if err != nil {
		e.sendErrorHead(st, http.StatusInternalServerError, fmt.Sprintf("init zstd decoder: %v", err))
		return
	}

	// Isolate zr to a single goroutine via io.Pipe so net/http.Transport's
	// writeLoop can never race with zr.Close() when upstream returns early (e.g. 401).
	var aborted atomic.Bool
	var respSent atomic.Bool
	pr, pw := io.Pipe()
	go func() {
		defer zr.Close()
		_, copyErr := io.Copy(pw, zr)
		if errors.Is(copyErr, edg2.ErrBodyTooLarge) {
			aborted.Store(true)
			if respSent.CompareAndSwap(false, true) {
				e.sendErrorHead(st, http.StatusRequestEntityTooLarge, "decompressed zstd body exceeds max_body_mib")
			}
			_ = pw.CloseWithError(copyErr)
			return
		}
		_ = pw.CloseWithError(copyErr)
	}()
	defer pr.Close()

	req, err := buildUpstreamRequest(ctx, route.Upstream, meta, pr, -1)
	if err != nil {
		e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("build upstream request: %v", err))
		return
	}
	// Remove stale Content-Length because the decompressed stream length may differ.
	req.Header.Del("Content-Length")

	e.forwardAndWriteResponseGuarded(st, req, route, &aborted, &respSent)
}

func (e *Engine) handleOffStream(ctx context.Context, st *edgemux.Stream, meta edgeproto.StreamOpenMeta, route edgeproto.Route) {
	var body io.Reader
	cl := meta.ContentLength
	if cl != 0 || hasBodyMethod(meta.Method) {
		body = io.NopCloser(st)
	}
	req, err := buildUpstreamRequest(ctx, route.Upstream, meta, body, cl)
	if err != nil {
		e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("build upstream request: %v", err))
		return
	}
	e.forwardAndWriteResponse(st, req, route)
}

func (e *Engine) forwardAndWriteResponse(st *edgemux.Stream, req *http.Request, route edgeproto.Route) {
	e.forwardAndWriteResponseGuarded(st, req, route, nil, nil)
}

func (e *Engine) forwardAndWriteResponseGuarded(st *edgemux.Stream, req *http.Request, route edgeproto.Route, aborted, respSent *atomic.Bool) {
	resp, err := e.upstreamClient.Do(req)
	if err != nil {
		if aborted != nil && aborted.Load() {
			return
		}
		if respSent == nil || respSent.CompareAndSwap(false, true) {
			e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("upstream request failed: %v", err))
		}
		return
	}
	defer resp.Body.Close()

	if respSent != nil {
		if !respSent.CompareAndSwap(false, true) {
			return
		}
	}

	isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	if err := e.sendResponseHead(st, edgeproto.ResponseHead{
		StatusCode: resp.StatusCode,
		Headers:    resp.Header.Clone(),
		SSE:        isSSE,
	}); err != nil {
		return
	}

	if isSSE && route.SSECoalesceMS > 0 {
		coalescer := edgeproto.NewSSECoalescer(
			st,
			time.Duration(route.SSECoalesceMS)*time.Millisecond,
			edgeproto.DefaultSSEMaxBytes,
		)
		buf := make([]byte, 4096)
		_, _ = io.CopyBuffer(coalescer, resp.Body, buf)
		_ = coalescer.Close()
	} else {
		_, _ = io.Copy(st, resp.Body)
	}
	_ = st.CloseWrite()
}

// handleShadowStream executes the Shadow Sink redline (§6.1):
//   - NEVER contacts route.Upstream.
//   - Decodes body (edg2 / zstd / off) and verifies PreEncodeSHA256.
//   - If Accept includes text/event-stream, emits synthetic SSE heartbeats
//     through SSECoalescer for ShadowSSEDuration.
func (e *Engine) handleShadowStream(ctx context.Context, st *edgemux.Stream, meta edgeproto.StreamOpenMeta, route edgeproto.Route) {
	var (
		gotSHA256      string
		shadowVerified bool
		errStatus      int
		err            error
	)

	switch meta.DedupMode {
	case edgeproto.DedupEDG2Stream:
		gotSHA256, shadowVerified, errStatus, err = e.decodeEDG2SegmentedShadow(ctx, st, meta, route)
	case edgeproto.DedupEDG2:
		var res edg2DecodedBody
		res, _, err = e.decodeEDG2FromStream(ctx, st, meta, route)
		if res.share != nil {
			defer res.share.Free()
		}
		if err == nil {
			if res.stream != nil {
				h := sha256.New()
				if _, err = io.Copy(h, res.stream); err == nil {
					gotSHA256 = hex.EncodeToString(h.Sum(nil))
				}
			} else {
				gotSHA256 = edgeproto.ComputePreEncodeSHA256(res.data)
				res.data = nil
			}
		}
	case edgeproto.DedupZstd:
		zr, zerr := zstd.NewReader(st,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderLowmem(true),
		)
		if zerr != nil {
			err = zerr
		} else {
			h := sha256.New()
			_, err = io.Copy(h, io.LimitReader(zr, int64(e.cfg.MaxFrameBytes)+1))
			zr.Close()
			if err == nil {
				gotSHA256 = hex.EncodeToString(h.Sum(nil))
			}
		}
	case edgeproto.DedupOff, "":
		h := sha256.New()
		_, err = io.Copy(h, io.LimitReader(st, int64(e.cfg.MaxFrameBytes)+1))
		if err == nil {
			gotSHA256 = hex.EncodeToString(h.Sum(nil))
		}
	default:
		err = fmt.Errorf("unsupported dedup mode %q", meta.DedupMode)
	}
	if err != nil {
		if errStatus == http.StatusServiceUnavailable {
			e.sendBudgetSaturated503(st)
			return
		}
		if errStatus < 400 || errStatus > 599 {
			errStatus = http.StatusBadRequest
		}
		e.sendErrorHead(st, errStatus, fmt.Sprintf("shadow decode: %v", err))
		return
	}

	if !shadowVerified && meta.PreEncodeSHA256 != "" {
		if strings.EqualFold(gotSHA256, meta.PreEncodeSHA256) {
			e.shadowOK.Add(1)
		} else {
			e.shadowMismatch.Add(1)
		}
	}

	wantsSSE := false
	if meta.Headers != nil {
		for _, v := range meta.Headers.Values("Accept") {
			if strings.Contains(strings.ToLower(v), "text/event-stream") {
				wantsSSE = true
				break
			}
		}
	}

	if !wantsSSE {
		_ = e.sendResponseHead(st, edgeproto.ResponseHead{
			StatusCode: http.StatusOK,
		})
		_ = st.CloseWrite()
		return
	}

	if err := e.sendResponseHead(st, edgeproto.ResponseHead{
		StatusCode: http.StatusOK,
		SSE:        true,
		Headers: http.Header{
			"Content-Type":  {"text/event-stream"},
			"Cache-Control": {"no-cache"},
		},
	}); err != nil {
		return
	}

	var dst io.Writer = st
	var coalescer *edgeproto.SSECoalescer
	if route.SSECoalesceMS > 0 {
		coalescer = edgeproto.NewSSECoalescer(
			st,
			time.Duration(route.SSECoalesceMS)*time.Millisecond,
			edgeproto.DefaultSSEMaxBytes,
		)
		dst = coalescer
	}

	deadline := time.NewTimer(e.cfg.ShadowSSEDuration)
	defer deadline.Stop()
	ticker := time.NewTicker(e.cfg.ShadowSSEInterval)
	defer ticker.Stop()

	// Emit first heartbeat immediately (0ms TTFB) so downstream verifies live SSE flow.
	seq := 1
	if _, err := fmt.Fprintf(dst, "data: {\"shadow\":\"ok\",\"seq\":%d}\n\n", seq); err != nil {
		if coalescer != nil {
			_ = coalescer.Close()
		}
		return
	}

	for {
		select {
		case <-ctx.Done():
			if coalescer != nil {
				_ = coalescer.Close()
			}
			_ = st.CloseWrite()
			return
		case <-deadline.C:
			if coalescer != nil {
				_ = coalescer.Close()
			}
			_ = st.CloseWrite()
			return
		case <-ticker.C:
			seq++
			if _, err := fmt.Fprintf(dst, "data: {\"shadow\":\"ok\",\"seq\":%d}\n\n", seq); err != nil {
				if coalescer != nil {
					_ = coalescer.Close()
				}
				return
			}
		}
	}
}

// handleUpgradeStream dials the local upstream over raw TCP/TLS, sends an
// HTTP/1.1 Upgrade request using standard library Request.Write (preventing
// CRLF request smuggling), forwards the 101 Switching Protocols response head,
// and bridges the connection bidirectionally with st.
func (e *Engine) handleUpgradeStream(ctx context.Context, st *edgemux.Stream, meta edgeproto.StreamOpenMeta, route edgeproto.Route) {
	u, err := url.Parse(route.Upstream)
	if err != nil {
		e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("invalid upstream url: %v", err))
		return
	}
	target, err := joinUpstreamURL(u, meta.Path, meta.RawQuery)
	if err != nil {
		e.sendErrorHead(st, http.StatusBadRequest, fmt.Sprintf("invalid upgrade path: %v", err))
		return
	}

	hdr := make(http.Header, len(meta.Headers)+2)
	for k, vals := range meta.Headers {
		hdr[k] = append([]string(nil), vals...)
	}
	if hdr.Get("Upgrade") == "" {
		hdr.Set("Upgrade", meta.Upgrade)
	}
	if hdr.Get("Connection") == "" {
		hdr.Set("Connection", "Upgrade")
	}
	if _, hasUA := hdr["User-Agent"]; !hasUA {
		hdr["User-Agent"] = nil
	}

	req := &http.Request{
		Method:     meta.Method,
		URL:        target,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     hdr,
		Host:       meta.Host,
	}

	var reqBuf bytes.Buffer
	if err := req.Write(&reqBuf); err != nil {
		e.sendErrorHead(st, http.StatusBadRequest, fmt.Sprintf("encode upgrade request: %v", err))
		return
	}

	scheme := strings.ToLower(u.Scheme)
	hostPort := u.Host
	if _, _, splitErr := net.SplitHostPort(hostPort); splitErr != nil {
		if scheme == "https" {
			hostPort = net.JoinHostPort(hostPort, "443")
		} else {
			hostPort = net.JoinHostPort(hostPort, "80")
		}
	}

	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	var upConn net.Conn
	if scheme == "https" {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config: &tls.Config{
				ServerName: u.Hostname(),
				MinVersion: tls.VersionTLS12,
			},
		}
		upConn, err = tlsDialer.DialContext(ctx, "tcp", hostPort)
	} else {
		upConn, err = dialer.DialContext(ctx, "tcp", hostPort)
	}
	if err != nil {
		e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("dial upgrade upstream: %v", err))
		return
	}
	defer upConn.Close()

	_ = upConn.SetDeadline(time.Now().Add(upgradeHandshakeLimit))
	if _, err := upConn.Write(reqBuf.Bytes()); err != nil {
		e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("write upgrade request: %v", err))
		return
	}

	br := bufio.NewReader(upConn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		e.sendErrorHead(st, http.StatusBadGateway, fmt.Sprintf("read upgrade response: %v", err))
		return
	}
	_ = upConn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		_ = e.sendResponseHead(st, edgeproto.ResponseHead{
			StatusCode: resp.StatusCode,
			Headers:    resp.Header.Clone(),
		})
		_, _ = io.Copy(st, resp.Body)
		_ = st.CloseWrite()
		return
	}

	if err := e.sendResponseHead(st, edgeproto.ResponseHead{
		StatusCode: http.StatusSwitchingProtocols,
		Upgrade:    true,
		Headers:    resp.Header.Clone(),
	}); err != nil {
		return
	}

	// Bidirectional full-duplex bridge between st and upConn.
	var bridgeWG sync.WaitGroup
	bridgeWG.Add(2)

	// Upstream -> Stream (drain any already-buffered bytes in br first).
	go func() {
		defer bridgeWG.Done()
		_, _ = io.Copy(st, br)
		_ = st.CloseWrite()
		_ = st.SetReadDeadline(time.Now().Add(upgradeHalfCloseGrace))
	}()

	// Stream -> Upstream.
	go func() {
		defer bridgeWG.Done()
		_, _ = io.Copy(upConn, st)
		if tc, ok := upConn.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		} else {
			_ = upConn.Close()
		}
		_ = upConn.SetReadDeadline(time.Now().Add(upgradeHalfCloseGrace))
	}()

	done := make(chan struct{})
	go func() {
		bridgeWG.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		_ = upConn.Close()
		_ = st.Close()
		<-done
	}
}

func (e *Engine) handleTCPStream(ctx context.Context, egress EgressConfig, st *edgemux.Stream, meta edgeproto.StreamOpenMeta) {
	route, _, ok := e.routes.LookupTCP(meta.Host)
	if !ok {
		e.cfg.Logger.Warn("lan: tcp route not found", "tcp_route", meta.Host)
		_ = st.Reset(edgemux.ErrCodeCancel)
		return
	}

	// Defense-in-depth: verify tcp route is authorized for this egress by name/tags.
	if !edgeproto.TCPRouteMatchesEgress(route, egress.Name, egress.Tags) {
		e.cfg.Logger.Warn("lan: tcp route not allowed on egress", "tcp_route", meta.Host, "egress", egress.Name)
		_ = st.Reset(edgemux.ErrCodeCancel)
		return
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	upConn, err := dialer.DialContext(ctx, "tcp", route.Upstream)
	if err != nil {
		e.cfg.Logger.Warn("lan: tcp upstream dial failed", "tcp_route", route.Name, "upstream", route.Upstream, "err", err)
		_ = st.Reset(edgemux.ErrCodeCancel)
		return
	}
	defer upConn.Close()

	// Send 1-byte OK confirmation so Edge knows upstream TCP connection succeeded.
	if _, err := st.WriteContext(ctx, []byte{0x00}); err != nil {
		_ = st.Reset(edgemux.ErrCodeCancel)
		return
	}

	var bridgeWG sync.WaitGroup
	bridgeWG.Add(2)

	// Upstream -> Stream
	go func() {
		defer bridgeWG.Done()
		_, copyErr := io.Copy(st, upConn)
		if copyErr != nil {
			_ = st.Reset(edgemux.ErrCodeCancel)
			_ = upConn.Close()
			return
		}
		_ = st.CloseWrite()
	}()

	// Stream -> Upstream
	go func() {
		defer bridgeWG.Done()
		_, copyErr := io.Copy(upConn, st)
		if copyErr != nil {
			_ = st.Reset(edgemux.ErrCodeCancel)
			_ = upConn.Close()
			return
		}
		if tc, ok := upConn.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		} else {
			_ = upConn.Close()
		}
	}()

	done := make(chan struct{})
	go func() {
		bridgeWG.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		_ = upConn.Close()
		_ = st.Reset(edgemux.ErrCodeCancel)
		<-done
	}
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// joinUpstreamURL joins base's optional path prefix with metaPath (preserving
// percent-encoding in RawPath) and merges query parameters (P0-1, P2-6).
func joinUpstreamURL(base *url.URL, metaPath, rawQuery string) (*url.URL, error) {
	if metaPath == "" {
		metaPath = "/"
	}
	if metaPath[0] != '/' {
		metaPath = "/" + metaPath
	}
	unescapedMeta, err := url.PathUnescape(metaPath)
	if err != nil {
		return nil, fmt.Errorf("unescape path %q: %w", metaPath, err)
	}
	if hasControlChar(unescapedMeta) {
		return nil, fmt.Errorf("control character in request path")
	}

	target := *base
	if base.Path == "" || base.Path == "/" {
		target.Path = unescapedMeta
		target.RawPath = metaPath
	} else {
		basePath := strings.TrimRight(base.Path, "/")
		baseRaw := strings.TrimRight(base.EscapedPath(), "/")
		target.Path = basePath + unescapedMeta
		target.RawPath = baseRaw + metaPath
	}

	switch {
	case base.RawQuery == "":
		target.RawQuery = rawQuery
	case rawQuery != "":
		target.RawQuery = base.RawQuery + "&" + rawQuery
	}
	return &target, nil
}

func buildUpstreamRequest(ctx context.Context, upstreamBase string, meta edgeproto.StreamOpenMeta, body io.Reader, contentLength int64) (*http.Request, error) {
	base, err := url.Parse(upstreamBase)
	if err != nil {
		return nil, err
	}
	target, err := joinUpstreamURL(base, meta.Path, meta.RawQuery)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, meta.Method, target.String(), body)
	if err != nil {
		return nil, err
	}
	req.Host = meta.Host
	for k, vals := range meta.Headers {
		if isHopByHopHeader(k) {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if contentLength >= 0 {
		req.ContentLength = contentLength
		req.Header.Set("Content-Length", strconv.FormatInt(contentLength, 10))
	} else {
		req.ContentLength = -1
		req.Header.Del("Content-Length")
	}
	return req, nil
}

func isHopByHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func hasBodyMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

// releasingReader streams data to http.Transport and immediately drops the
// backing byte slice and releases the InflightBudget share on EOF or Close,
// before waiting for a slow upstream (e.g. LLM reasoning) to emit response headers.
type releasingReader struct {
	mu    sync.Mutex
	data  []byte
	off   int
	share *edg2.BudgetShare
}

func newReleasingReader(data []byte, share *edg2.BudgetShare) *releasingReader {
	return &releasingReader{data: data, share: share}
}

func (r *releasingReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.off >= len(r.data) {
		r.releaseLocked()
		return 0, io.EOF
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	if r.off >= len(r.data) {
		r.releaseLocked()
	}
	return n, nil
}

func (r *releasingReader) Close() error {
	r.mu.Lock()
	r.releaseLocked()
	r.mu.Unlock()
	return nil
}

func (r *releasingReader) releaseLocked() {
	r.data = nil
	if r.share != nil {
		r.share.Free()
		r.share = nil
	}
}
