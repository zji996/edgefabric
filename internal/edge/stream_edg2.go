package edge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/pkg/webpstage"
)

const (
	// Fixed O(1) per-request memory budgets for streaming EDG2_STREAM.
	streamBaseBudgetPlain = (4 << 20) + (512 << 10) // 4.5 MiB
	streamBaseBudgetWebP  = (5 << 20) + (512 << 10) // 5.5 MiB
	streamBaseBudgetComp  = (7 << 20) + (512 << 10) // 7.5 MiB

	// maxStreamSegRetries caps retries per segment (1st retry re-encodes with
	// EncodeSegment2, 2nd retry sends literal-only zstd EncodeLiteralSegment2).
	maxStreamSegRetries = 2
)

func isSeg0RetryableErr(err error) bool {
	if err == nil {
		return false
	}
	var resetErr *edgemux.StreamResetError
	if errors.As(err, &resetErr) {
		return resetErr.Code == edgemux.ErrCodeRefusedStream || resetErr.Code == edgemux.ErrCodeCancel
	}
	return errors.Is(err, edgemux.ErrSessionClosed) ||
		errors.Is(err, edgemux.ErrSessionDraining) ||
		errors.Is(err, io.EOF)
}

// handleEDG2Segmented executes the O(1)-memory streaming segmented EDG2 pipeline
// (EDG2_STREAM) for peers advertising CapEDG2Stream.
func (e *Engine) handleEDG2Segmented(
	w http.ResponseWriter,
	r *http.Request,
	binding edgeproto.RouteBinding,
	carrier *edgeproto.Carrier,
	ns *NodeEncoderState,
	eff effectivePolicy,
	contentEncoding string,
	maxBodyBytes int64,
) {
	ctx := r.Context()

	// 1. Reserve fixed O(1) memory budget (independent of total Content-Length).
	baseNeed := int64(streamBaseBudgetPlain)
	if contentEncoding == edg2.CodingZstd || contentEncoding == codingGzip {
		baseNeed = int64(streamBaseBudgetComp)
	} else if binding.Route.Images == edgeproto.ImageWebP && ns.WebP != nil {
		baseNeed = int64(streamBaseBudgetWebP)
	}

	share := e.budget.TakeWithin(ctx, baseNeed, e.cfg.InflightWait)
	if share == nil {
		e.handleBypass(w, r, binding, carrier, ns, eff,
			bypassReasonBusy, zstdBypassBusy, reject503Busy,
			r.Body, r.ContentLength)
		return
	}
	defer share.Free()

	// 2. Build streaming read pipeline:
	//    r.Body (MaxBytesReader -> idleBodyReader) -> optional zstd/gzip decoder -> optional WebP stream -> StreamChunker.
	startedAt := time.Now()
	rc := http.NewResponseController(w)
	bodyReader := newIdleBodyReader(ctx, r.Body, rc, e.cfg.BodyReadTimeout, e.cfg.MaxBodyReadDuration)
	defer bodyReader.Clear()
	var src io.Reader = bodyReader
	var bodyCoding string
	var decCloser io.Closer
	var webpCloser io.Closer

	cleanupReaders := func() {
		if webpCloser != nil {
			_ = webpCloser.Close()
			webpCloser = nil
		}
		if decCloser != nil {
			_ = decCloser.Close()
			decCloser = nil
		}
	}
	defer cleanupReaders()

	clearReadDeadline := bodyReader.Clear

	switch contentEncoding {
	case edg2.CodingZstd:
		zr, err := edg2.NewZstdStreamReader(src, maxBodyBytes)
		if err != nil {
			clearReadDeadline()
			ns.recordReject400CorruptEncoding()
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		decCloser = zr
		src = zr
		bodyCoding = edg2.CodingZstd
	case codingGzip:
		gr, err := edg2.NewGzipStreamReader(src, maxBodyBytes)
		if err != nil {
			clearReadDeadline()
			ns.recordReject400CorruptEncoding()
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		decCloser = gr
		src = gr
		bodyCoding = codingGzip
	}

	if binding.Route.Images == edgeproto.ImageWebP && ns.WebP != nil {
		var spoolMu sync.Mutex
		var spoolBytes int64
		growFn := func(gctx context.Context, n int64) bool {
			if !share.Grow(gctx, n, e.cfg.InflightWait) {
				return false
			}
			spoolMu.Lock()
			spoolBytes += n
			spoolMu.Unlock()
			return true
		}
		shrinkFn := func(n int64) {
			if n <= 0 {
				return
			}
			spoolMu.Lock()
			if n > spoolBytes {
				n = spoolBytes
			}
			spoolBytes -= n
			target := baseNeed + spoolBytes
			spoolMu.Unlock()
			share.Shrink(target)
		}
		wr := ns.WebP.NewStreamReader(
			ctx,
			src,
			binding.Route.ImagesWait,
			webpstage.WithMaxSpoolBytes(webpstage.DefaultMaxStreamImageBase64Bytes),
			webpstage.WithBudgetHooks(growFn, shrinkFn),
		)
		webpCloser = wr
		src = wr
	}

	chunker := edg2.NewStreamChunker(src, edg2.DefaultStreamSegmentBytes)

	// 3. Fill segment 0 BEFORE opening the tunnel stream so early 413/400/408
	//    errors and 0-byte chunked bodies incur zero tunnel overhead.
	seg, isFinal, err := chunker.NextSegment()
	clearReadDeadline()
	if err != nil {
		e.writeBodyReadError(w, r, ns, err, bodyReader.BytesRead(), maxBodyBytes, startedAt)
		return
	}
	if int64(len(seg.Plain)) > maxBodyBytes {
		clearReadDeadline()
		ns.recordReject413(uint64(len(seg.Plain)))
		http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
		return
	}

	// Empty 0-byte body (e.g. chunked request with immediate 0-chunk): send as empty request.
	if len(seg.Plain) == 0 && isFinal {
		clearReadDeadline()
		cleanupReaders()
		share.Free()
		ns.passthroughRequests.Add(1)
		e.handlePassthrough(w, r, binding, carrier, ns, bypassReasonRouteOff, http.NoBody, 0, maxBodyBytes)
		return
	}

	// 4. Open tunnel stream with DedupMode = DedupEDG2Stream, OrigLen = 0.
	meta := edgeproto.StreamOpenMeta{
		Method:        r.Method,
		Host:          r.Host,
		Path:          escapedRequestPath(r.URL),
		RawQuery:      r.URL.RawQuery,
		Proto:         r.Proto,
		Headers:       cloneHeadersForTunnel(r.Header, false),
		ContentLength: 0,
		RouteGen:      binding.Gen,
		DedupMode:     edgeproto.DedupEDG2Stream,
		BodyCoding:    bodyCoding,
		OrigLen:       0,
		BaseEpoch:     ns.BaseEpoch(),
		Shadow:        false,
	}
	metaBytes, err := edgeproto.EncodeStreamOpenMeta(meta)
	if err != nil {
		clearReadDeadline()
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}

	openOpts := edgemux.OpenOptions{
		Flags:         edgemux.FlagEDG2,
		InitialWindow: binding.Route.RecvWindowKiB * 1024,
		Metadata:      metaBytes,
	}
	openAt := time.Now()
	stream, activeCarrier, err := e.openStreamWithFailover(ctx, binding.NodeID, carrier, edgeproto.CapEDG2Stream, openOpts)
	if err != nil {
		clearReadDeadline()
		ns.edg2Errors.Add(1)
		errCarrierID := ""
		if activeCarrier != nil {
			errCarrierID = activeCarrier.CarrierID
			if !isCarrierDrainOrCloseErr(err) && ctx.Err() == nil {
				e.pool.RecordError(binding.NodeID, activeCarrier.CarrierID)
			}
		} else if carrier != nil {
			errCarrierID = carrier.CarrierID
		}
		e.cfg.Logger.Warn("edge: edg2_stream open failed", "host", r.Host, "node_id", binding.NodeID, "carrier_id", errCarrierID, "err", err)
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}
	carrier = activeCarrier
	defer func() {
		if stream != nil {
			_ = stream.Close()
		}
	}()

	ns.edg2Requests.Add(1)
	ns.edg2StreamRequests.Add(1)

	// Reusable encoding buffer (2 MiB + slack) to avoid per-segment heap churn.
	frameScratch := make([]byte, 0, edg2.DefaultStreamSegmentBytes+(64<<10))
	var totalOrigBytes uint64
	var sentFinalFlag bool
	var earlyResp *edgeproto.ResponseHead
	seg0OpenAttempts := 1
	seg0Accounted := false

	retrySeg0 := func(failErr error, resPtr **edg2.EncodeResult) bool {
		if seg.Index != 0 || seg0OpenAttempts >= 2 || !isSeg0RetryableErr(failErr) || ctx.Err() != nil {
			return false
		}
		if resPtr != nil && *resPtr != nil {
			(*resPtr).Settle(false)
			*resPtr = nil
		}
		failedID := ""
		refusedOrDraining := isRefusedOrDraining(failErr, carrier)
		if carrier != nil {
			failedID = carrier.CarrierID
			if refusedOrDraining {
				carrier.SetDraining(true)
			}
		}
		var exclude map[string]struct{}
		if failedID != "" {
			exclude = map[string]struct{}{failedID: {}}
		}
		newStream, newCarrier, openErr := e.openStreamWithFailoverExcluding(
			ctx, binding.NodeID, nil, edgeproto.CapEDG2Stream, openOpts, exclude,
		)
		if openErr != nil {
			return false
		}
		if carrier != nil && !refusedOrDraining {
			e.pool.RecordError(binding.NodeID, carrier.CarrierID)
		}
		if stream != nil {
			_ = stream.Close()
		}
		stream = newStream
		carrier = newCarrier
		openAt = time.Now()
		seg0OpenAttempts++
		return true
	}

	for {
		segOrigLen := uint64(len(seg.Plain))
		if seg.Index > 0 || !seg0Accounted {
			totalOrigBytes += segOrigLen
			ns.origBytes.Add(segOrigLen)
			ns.edg2StreamSegments.Add(1)
			if seg.Index == 0 {
				seg0Accounted = true
			}
		}

		enc := ns.GetEncoder()
		if enc == nil {
			clearReadDeadline()
			_ = writeSegAbort(ctx, stream, seg.Index, http.StatusBadGateway, "edg2 encoder closed")
			_ = stream.Reset(edgemux.ErrCodeCancel)
			ns.edg2Errors.Add(1)
			http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
			return
		}
		res, encErr := enc.EncodeSegment2(seg, frameScratch[:0], edg2.CompressAuto, e.cfg.EDG2Options)
		if encErr != nil {
			clearReadDeadline()
			_ = writeSegAbort(ctx, stream, seg.Index, http.StatusBadGateway, "edg2 encode error")
			_ = stream.Reset(edgemux.ErrCodeCancel)
			ns.edg2Errors.Add(1)
			http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
			return
		}
		frameScratch = res.Frame

		var segFlags byte
		if isFinal {
			segFlags = edgeproto.FlagSegFinal
			sentFinalFlag = true
		}

		ns.wireBytes.Add(uint64(len(res.Frame)))
		if err := writeSegFrameRecord(ctx, stream, edgeproto.SegRecordData, segFlags, seg.Index, uint32(len(seg.Plain)), res.Frame); err != nil {
			res.Settle(false)
			res = nil
			if rh := tryRecvEarlyResponse(stream); rh != nil {
				earlyResp = rh
				break
			}
			if retrySeg0(err, &res) {
				continue
			}
			clearReadDeadline()
			_ = stream.Reset(edgemux.ErrCodeCancel)
			ns.edg2Errors.Add(1)
			if carrier != nil && !isRefusedOrDraining(err, carrier) && ctx.Err() == nil {
				e.pool.RecordError(binding.NodeID, carrier.CarrierID)
			}
			http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
			return
		}

		// Wait for FrameEDG2OK(seg.Index), FrameEDG2Missing(seg.Index), or early FrameOpenAck.
		ackCtx, ackCancel := context.WithTimeout(ctx, e.cfg.EDG2AckTimeout)
		retryAttempts := 0
		segConfirmed := false
		reopenSeg0 := false

		for !segConfirmed && earlyResp == nil {
			f, rerr := stream.RecvControl(ackCtx)
			if rerr != nil {
				ackCancel()
				if res != nil {
					res.Settle(false)
					res = nil
				}
				if retrySeg0(rerr, &res) {
					reopenSeg0 = true
					break
				}
				clearReadDeadline()
				_ = stream.Reset(edgemux.ErrCodeCancel)
				ns.edg2Errors.Add(1)
				if carrier != nil && !isRefusedOrDraining(rerr, carrier) && ctx.Err() == nil {
					e.pool.RecordError(binding.NodeID, carrier.CarrierID)
				}
				e.cfg.Logger.Warn("edge: edg2_stream wait ack failed", "host", r.Host, "seg", seg.Index, "err", rerr)
				http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
				return
			}

			switch f.Header.Type {
			case edgemux.FrameEDG2OK:
				ack, derr := edgeproto.DecodeEDG2Ack(f.Payload)
				if derr != nil || ack.SegIndex != seg.Index {
					ackCancel()
					if res != nil {
						res.Settle(false)
					}
					clearReadDeadline()
					_ = stream.Reset(edgemux.ErrCodeProtocol)
					ns.edg2Errors.Add(1)
					http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
					return
				}
				if seg.Index == 0 && retryAttempts == 0 {
					e.pool.RecordRTT(binding.NodeID, carrier.CarrierID, time.Since(openAt))
				}
				if res != nil {
					res.Settle(true)
					res = nil
				}
				segConfirmed = true

			case edgemux.FrameEDG2Missing:
				mp, derr := edgeproto.DecodeEDG2Missing(f.Payload)
				if derr != nil || mp.SegIndex != seg.Index {
					ackCancel()
					if res != nil {
						res.Settle(false)
					}
					clearReadDeadline()
					_ = stream.Reset(edgemux.ErrCodeProtocol)
					ns.edg2Errors.Add(1)
					http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
					return
				}
				if res != nil {
					res.Settle(false)
					res = nil
				}
				ns.edg2MissingCount.Add(1)
				ns.edg2StreamSegmentRetries.Add(1)

				curEnc := ns.GetEncoder()
				if mp.ResetAll {
					ns.ResetEncoder(mp.BaseEpoch, mp.InstanceGen)
					curEnc = ns.GetEncoder()
				} else if len(mp.Missing) > 0 && curEnc != nil {
					edg2.ApplyMissing(curEnc.Known, curEnc.Recipes, mp.Missing)
				}

				retryAttempts++
				if retryAttempts > maxStreamSegRetries+1 {
					ackCancel()
					clearReadDeadline()
					_ = writeSegAbort(ctx, stream, seg.Index, http.StatusBadGateway, "segment retry limit exceeded")
					_ = stream.Reset(edgemux.ErrCodeCancel)
					ns.edg2Errors.Add(1)
					http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
					return
				}

				var retryFrame []byte
				if retryAttempts == 1 && curEnc != nil {
					newRes, reErr := curEnc.EncodeSegment2(seg, frameScratch[:0], edg2.CompressAuto, e.cfg.EDG2Options)
					if reErr == nil {
						res = newRes
						retryFrame = newRes.Frame
						frameScratch = retryFrame
					}
				}
				if retryFrame == nil {
					// 2nd round (or fallback): emit literal-only zstd EDG2 frame (zero plaintext).
					litFrame, litErr := edg2.EncodeLiteralSegment2(seg, frameScratch[:0], edg2.CompressAuto, e.cfg.EDG2Options)
					if litErr != nil {
						ackCancel()
						clearReadDeadline()
						_ = writeSegAbort(ctx, stream, seg.Index, http.StatusBadGateway, "literal encode error")
						_ = stream.Reset(edgemux.ErrCodeCancel)
						ns.edg2Errors.Add(1)
						http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
						return
					}
					retryFrame = litFrame
					frameScratch = retryFrame
				}

				ns.wireBytes.Add(uint64(len(retryFrame)))
				if err := writeSegFrameRecord(ctx, stream, edgeproto.SegRecordRetry, segFlags, seg.Index, uint32(len(seg.Plain)), retryFrame); err != nil {
					ackCancel()
					if res != nil {
						res.Settle(false)
						res = nil
					}
					if retrySeg0(err, &res) {
						reopenSeg0 = true
						break
					}
					clearReadDeadline()
					_ = stream.Reset(edgemux.ErrCodeCancel)
					ns.edg2Errors.Add(1)
					if carrier != nil && !isRefusedOrDraining(err, carrier) && ctx.Err() == nil {
						e.pool.RecordError(binding.NodeID, carrier.CarrierID)
					}
					http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
					return
				}

			case edgemux.FrameOpenAck:
				rh, derr := edgeproto.DecodeResponseHead(f.Payload)
				if derr != nil {
					ackCancel()
					if res != nil {
						res.Settle(false)
					}
					clearReadDeadline()
					_ = stream.Reset(edgemux.ErrCodeProtocol)
					ns.edg2Errors.Add(1)
					http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
					return
				}
				if res != nil {
					res.Settle(false)
					res = nil
				}
				earlyResp = &rh
			}
		}
		ackCancel()
		if reopenSeg0 {
			continue
		}

		if earlyResp != nil || isFinal {
			break
		}

		// Read the next FastCDC-aligned segment. idleBodyReader automatically
		// re-arms and slides the idle read deadline while reading from r.Body,
		// and we disarm it immediately after the segment completes so WAN I/O
		// never consumes the client read deadline.
		nextSeg, nextFinal, nextErr := chunker.NextSegment()
		clearReadDeadline()
		if nextErr != nil {
			status, reason := classifyBodyReadError(nextErr)
			_ = writeSegAbort(ctx, stream, seg.Index+1, uint16(status), reason)
			_ = stream.CloseWrite()
			cleanupReaders()
			share.Free()
			e.writeBodyReadError(w, r, ns, nextErr, max(bodyReader.BytesRead(), totalOrigBytes), maxBodyBytes, startedAt)
			return
		}
		if totalOrigBytes+uint64(len(nextSeg.Plain)) > uint64(maxBodyBytes) {
			clearReadDeadline()
			_ = writeSegAbort(ctx, stream, nextSeg.Index, http.StatusRequestEntityTooLarge, "body exceeds max_body_mib")
			_ = stream.CloseWrite()
			cleanupReaders()
			share.Free()
			ns.recordReject413(totalOrigBytes + uint64(len(nextSeg.Plain)))
			http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
			return
		}
		if len(nextSeg.Plain) == 0 && nextFinal {
			break
		}
		seg = nextSeg
		isFinal = nextFinal
	}

	// All segments confirmed (or early response received): release body/budget
	// immediately BEFORE streaming the potentially long SSE response.
	clearReadDeadline()
	if earlyResp == nil && !sentFinalFlag {
		if err := writeSegEOF(ctx, stream, seg.Index+1, totalOrigBytes); err != nil {
			_ = stream.Reset(edgemux.ErrCodeCancel)
			ns.edg2Errors.Add(1)
			http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
			return
		}
	}

	cleanupReaders()
	frameScratch = nil
	share.Free()

	if err := stream.CloseWrite(); err != nil && earlyResp == nil {
		_ = stream.Reset(edgemux.ErrCodeCancel)
		ns.edg2Errors.Add(1)
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}

	e.relayResponse(ctx, w, stream, earlyResp, nil, time.Time{}, nil)
}

func classifyBodyReadError(err error) (status int, reason string) {
	var maxBytesErr *http.MaxBytesError
	switch {
	case errors.Is(err, edg2.ErrBodyTooLarge) || errors.As(err, &maxBytesErr):
		return http.StatusRequestEntityTooLarge, "body exceeds max_body_mib"
	case errors.Is(err, edg2.ErrCorruptEncoding):
		return http.StatusBadRequest, "corrupt content encoding"
	case errors.Is(err, os.ErrDeadlineExceeded):
		return http.StatusRequestTimeout, "body read timeout"
	default:
		return http.StatusBadRequest, "client body read error"
	}
}

func (e *Engine) writeBodyReadError(
	w http.ResponseWriter,
	r *http.Request,
	ns *NodeEncoderState,
	err error,
	readBytes uint64,
	maxBodyBytes int64,
	startedAt time.Time,
) {
	status, reason := classifyBodyReadError(err)
	switch status {
	case http.StatusRequestEntityTooLarge:
		recorded := readBytes
		if recorded < uint64(maxBodyBytes) && maxBodyBytes > 0 {
			recorded = uint64(maxBodyBytes)
		}
		ns.recordReject413(recorded)
	case http.StatusBadRequest:
		if errors.Is(err, edg2.ErrCorruptEncoding) {
			ns.recordReject400CorruptEncoding()
		}
	}
	if e.cfg.Logger != nil {
		e.cfg.Logger.Warn("edge: client request body read failed",
			"status", status,
			"reason", reason,
			"host", r.Host,
			"method", r.Method,
			"path", r.URL.Path,
			"content_length", r.ContentLength,
			"read_bytes", readBytes,
			"elapsed", time.Since(startedAt).Round(time.Millisecond),
			"err", err,
		)
	}
	if status == http.StatusRequestTimeout {
		w.Header().Set("Connection", "close")
	}
	http.Error(w, http.StatusText(status), status)
}

func writeAllStreamContext(ctx context.Context, stream *edgemux.Stream, p []byte) error {
	for len(p) > 0 {
		n, err := stream.WriteContext(ctx, p)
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

func writeSegFrameRecord(ctx context.Context, stream *edgemux.Stream, kind, flags byte, segIdx, segOrigLen uint32, frame []byte) error {
	hdr := edgeproto.SegRecordHeader{
		Kind:     kind,
		Flags:    flags,
		SegIndex: segIdx,
		Length:   uint32(4 + len(frame)),
	}
	if err := edgeproto.WriteSegRecordHeader(ctx, stream, hdr); err != nil {
		return err
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], segOrigLen)
	if err := writeAllStreamContext(ctx, stream, lenBuf[:]); err != nil {
		return err
	}
	return writeAllStreamContext(ctx, stream, frame)
}

func writeSegEOF(ctx context.Context, stream *edgemux.Stream, segIdx uint32, totalOrigBytes uint64) error {
	hdr := edgeproto.SegRecordHeader{
		Kind:     edgeproto.SegRecordEOF,
		Flags:    0,
		SegIndex: segIdx,
		Length:   8,
	}
	if err := edgeproto.WriteSegRecordHeader(ctx, stream, hdr); err != nil {
		return err
	}
	var payload [8]byte
	binary.BigEndian.PutUint64(payload[:], totalOrigBytes)
	return writeAllStreamContext(ctx, stream, payload[:])
}

func writeSegAbort(ctx context.Context, stream *edgemux.Stream, segIdx uint32, httpStatus uint16, reason string) error {
	if len(reason) > 256 {
		reason = reason[:256]
	}
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload[0:2], httpStatus)
	copy(payload[2:], reason)
	hdr := edgeproto.SegRecordHeader{
		Kind:     edgeproto.SegRecordAbort,
		Flags:    0,
		SegIndex: segIdx,
		Length:   uint32(len(payload)),
	}
	if err := edgeproto.WriteSegRecordHeader(ctx, stream, hdr); err != nil {
		return err
	}
	return writeAllStreamContext(ctx, stream, payload)
}

// tryRecvEarlyResponse checks whether LAN already queued an early FrameOpenAck
// (e.g., 503 budget saturated or early upstream 4xx) before closing/resetting
// the stream while Edge was writing a segment.
func tryRecvEarlyResponse(stream *edgemux.Stream) *edgeproto.ResponseHead {
	checkCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	for {
		f, err := stream.RecvControl(checkCtx)
		if err != nil {
			return nil
		}
		if f.Header.Type == edgemux.FrameOpenAck {
			if rh, derr := edgeproto.DecodeResponseHead(f.Payload); derr == nil {
				return &rh
			}
			return nil
		}
	}
}

// Keep fmt imported only if needed.
var _ = fmt.Sprintf
