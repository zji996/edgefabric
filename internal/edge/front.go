package edge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
)

var errStrictPlainBypassRejected = errors.New("edge: strict_dedup forbids raw plaintext fallback")

func isCarrierDrainOrCloseErr(err error) bool {
	return errors.Is(err, edgemux.ErrSessionDraining) ||
		errors.Is(err, edgemux.ErrSessionClosed) ||
		errors.Is(err, edgeproto.ErrNoHealthyCarrier)
}

func isRefusedOrDraining(err error, c *edgeproto.Carrier) bool {
	var resetErr *edgemux.StreamResetError
	if errors.As(err, &resetErr) && resetErr.Code == edgemux.ErrCodeRefusedStream {
		return true
	}
	if isCarrierDrainOrCloseErr(err) {
		return true
	}
	return c != nil && (c.IsDraining() || c.IsClosed())
}

func (e *Engine) pickCandidateCarrier(nodeID, requireCap string, tried map[string]struct{}) (*edgeproto.Carrier, error) {
	// Fast path: P2C selection from the healthy carrier pool.
	for i := 0; i < 2; i++ {
		c, err := e.pool.Pick(nodeID)
		if err != nil {
			return nil, err
		}
		if _, seen := tried[c.CarrierID]; seen {
			continue
		}
		if requireCap != "" && !c.HasCapability(requireCap) {
			continue
		}
		if c.Session != nil && c.IsHealthy() {
			return c, nil
		}
	}

	// Fallback scan: deterministically find any untried healthy carrier matching requireCap.
	for _, c := range e.pool.List(nodeID) {
		if c == nil || c.Session == nil || !c.IsHealthy() {
			continue
		}
		if _, seen := tried[c.CarrierID]; seen {
			continue
		}
		if requireCap != "" && !c.HasCapability(requireCap) {
			continue
		}
		return c, nil
	}
	return nil, edgeproto.ErrNoHealthyCarrier
}

// openStreamWithFailover opens a tunnel stream on initialCarrier if healthy,
// transparently failing over across healthy carriers in e.pool when a carrier
// is draining or closed (without penalizing RecordError).
func (e *Engine) openStreamWithFailover(
	ctx context.Context,
	nodeID string,
	initialCarrier *edgeproto.Carrier,
	requireCap string,
	opts edgemux.OpenOptions,
) (*edgemux.Stream, *edgeproto.Carrier, error) {
	return e.openStreamWithFailoverExcluding(ctx, nodeID, initialCarrier, requireCap, opts, nil)
}

func (e *Engine) openStreamWithFailoverExcluding(
	ctx context.Context,
	nodeID string,
	initialCarrier *edgeproto.Carrier,
	requireCap string,
	opts edgemux.OpenOptions,
	exclude map[string]struct{},
) (*edgemux.Stream, *edgeproto.Carrier, error) {
	poolLen := len(e.pool.List(nodeID))
	maxAttempts := max(poolLen, 4)
	tried := make(map[string]struct{}, maxAttempts+len(exclude))
	for id := range exclude {
		tried[id] = struct{}{}
	}

	var lastErr error
	var lastCarrier *edgeproto.Carrier
	cand := initialCarrier

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 ||
			cand == nil ||
			cand.Session == nil ||
			cand.IsDraining() ||
			cand.IsClosed() ||
			(requireCap != "" && !cand.HasCapability(requireCap)) {
			picked, pickErr := e.pickCandidateCarrier(nodeID, requireCap, tried)
			if pickErr != nil {
				if lastErr != nil {
					return nil, lastCarrier, lastErr
				}
				return nil, lastCarrier, pickErr
			}
			cand = picked
		} else if _, excluded := tried[cand.CarrierID]; excluded {
			picked, pickErr := e.pickCandidateCarrier(nodeID, requireCap, tried)
			if pickErr != nil {
				if lastErr != nil {
					return nil, lastCarrier, lastErr
				}
				return nil, lastCarrier, pickErr
			}
			cand = picked
		}

		tried[cand.CarrierID] = struct{}{}
		lastCarrier = cand

		st, err := cand.Session.OpenStreamWithOptions(ctx, opts)
		if err == nil {
			return st, cand, nil
		}
		lastErr = err
		if errors.Is(err, edgemux.ErrSessionDraining) || errors.Is(err, edgemux.ErrSessionClosed) {
			if errors.Is(err, edgemux.ErrSessionDraining) {
				cand.SetDraining(true)
			}
			cand = nil
			continue
		}
		return nil, cand, err
	}

	if lastErr != nil {
		return nil, lastCarrier, lastErr
	}
	return nil, lastCarrier, edgeproto.ErrNoHealthyCarrier
}

func (e *Engine) newFrontServer() *http.Server {
	return &http.Server{
		Handler:           http.HandlerFunc(e.serveFront),
		ReadTimeout:       0,
		WriteTimeout:      0,
		ReadHeaderTimeout: 15 * time.Second,
	}
}

func (e *Engine) serveFront(w http.ResponseWriter, r *http.Request) {
	e.frontWG.Add(1)
	defer e.frontWG.Done()

	if e.cfg.ExposeReadyzOnFront && r.URL.Path == e.cfg.ReadyzPath && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if e.cfg.ReadyzToken != "" && !verifyReadyzToken(r, e.cfg.ReadyzToken) {
			http.NotFound(w, r)
			return
		}
		e.handleReadyz(w, r)
		return
	}

	// Stream-level route snapshot lookup (§5.2).
	binding, ok := e.registry.Lookup(r.Host)
	if !ok || binding.Route.ShadowOnly {
		http.NotFound(w, r)
		return
	}

	// Phase 3 zero-copy Fallback / Canary: O(1) decision BEFORE reading r.Body (§6.2).
	carrier, pickErr := e.pool.Pick(binding.NodeID)
	if binding.Route.FallbackUpstream != "" {
		needFallback := pickErr != nil
		if !needFallback && binding.Route.CanaryPct < 100 {
			sessionKey := sessionKeyFromRequest(r)
			if !edgeproto.StickySample(r.Host, sessionKey, binding.Route.CanaryPct) {
				needFallback = true
			}
		}
		if needFallback {
			if ns, ok := e.GetNodeState(binding.NodeID); ok {
				ns.requests.Add(1)
				ns.fallbackRequests.Add(1)
			}
			e.serveFallback(w, r, binding.Route.FallbackUpstream)
			return
		}
	}

	if pickErr != nil {
		e.cfg.Logger.Warn("edge: no healthy carrier available", "host", r.Host, "node_id", binding.NodeID, "err", pickErr)
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}

	ns, _ := e.GetNodeState(binding.NodeID)
	if ns != nil {
		ns.requests.Add(1)
	}

	eff := effectiveGuardrail(e.cfg, binding.Route)

	// Mode D: WebSocket / HTTP Upgrade bidirectional full-duplex tunnel.
	// Guardrail #1: enforce AllowUpgrade BEFORE bypassing max_body_mib / EDG2.
	if r.Header.Get("Upgrade") != "" {
		if !eff.AllowUpgrade {
			writeUpgradeForbidden(w, ns)
			return
		}
		if ns != nil {
			ns.upgradeRequests.Add(1)
		}
		e.handleUpgrade(w, r, binding, carrier)
		return
	}

	// Enforce per-route max_body_mib across all non-Upgrade modes (P1-1).
	maxBodyBytes := int64(binding.Route.MaxBodyMiB) << 20
	if maxBodyBytes <= 0 {
		maxBodyBytes = int64(edgeproto.DefaultMaxBodyMiB) << 20
	}
	if r.ContentLength > maxBodyBytes {
		ns.recordReject413(uint64(r.ContentLength))
		http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
		return
	}
	if r.ContentLength == 0 {
		r.Body = http.NoBody
	} else if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	}

	hasBody := r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody

	// Mode A: EDG2 deduplication.
	if binding.Route.Dedup == edgeproto.DedupEDG2 && ns != nil && hasBody {
		ce := parseContentEncoding(r.Header.Values("Content-Encoding"))
		if carrier.HasCapability(edgeproto.CapEDG2Stream) {
			// Streaming EDG2_STREAM covers chunked, small bodies (1B..MinChunk),
			// non-POST/PUT/PATCH bodies, and streaming zstd/gzip with O(1) memory.
			if ce == "" || ce == edg2.CodingZstd || ce == codingGzip {
				e.handleEDG2Segmented(w, r, binding, carrier, ns, eff, ce, maxBodyBytes)
				return
			}
			// Content-Encoding: other (e.g. br, stacked encodings).
			e.handleBypass(w, r, binding, carrier, ns, eff,
				bypassReasonCEOther, zstdBypassCEOther, reject503CEOther,
				r.Body, r.ContentLength)
			return
		}

		// Legacy single-frame EDG2 path for older LAN peers without CapEDG2Stream.
		if isEDG2Method(r.Method) &&
			r.ContentLength > edg2.MinChunk &&
			r.ContentLength <= maxBodyBytes &&
			(ce == "" || ce == edg2.CodingZstd) {
			e.handleEDG2(w, r, binding, carrier, ns, eff, ce, maxBodyBytes)
			return
		}

		// Legacy non-EDG2 bypass reason classification.
		pReason := bypassReasonSmallBody
		zReason := zstdBypassBusy
		rReason := reject503Busy
		switch {
		case ce == "other" || ce == codingGzip:
			pReason = bypassReasonCEOther
			zReason = zstdBypassCEOther
			rReason = reject503CEOther
		case r.ContentLength < 0:
			pReason = bypassReasonChunkedLegacy
		case !isEDG2Method(r.Method):
			pReason = bypassReasonNonEDG2Method
		default:
			pReason = bypassReasonSmallBody
		}
		e.handleBypass(w, r, binding, carrier, ns, eff,
			pReason, zReason, rReason,
			r.Body, r.ContentLength)
		return
	}

	// Mode B: streaming zstd compression without chunk cache pollution.
	if binding.Route.Dedup == edgeproto.DedupZstd {
		if ns != nil {
			ns.zstdRequests.Add(1)
		}
		e.handleZstd(w, r, binding, carrier, ns, -1, maxBodyBytes)
		return
	}

	// Guardrail #2: dedup: off with non-empty body on a strict_dedup egress.
	if binding.Route.Dedup == edgeproto.DedupOff && hasBody && eff.StrictDedup {
		if eff.MaxPlainBypassBytes >= 0 && (r.ContentLength < 0 || r.ContentLength > eff.MaxPlainBypassBytes) {
			writeGuardrail503(w, eff.RetryAfterSeconds, ns, reject503RouteOffStrict)
			return
		}
	}

	// Mode C: passthrough / off / empty-body GET.
	if ns != nil {
		ns.passthroughRequests.Add(1)
	}
	e.handlePassthrough(w, r, binding, carrier, ns, bypassReasonRouteOff, r.Body, r.ContentLength, maxBodyBytes)
}

// handleBypass enforces the effective guardrail policy when a request on a
// dedup: edg2 route cannot enter EDG2 (busy, ce_other, legacy chunked/small).
func (e *Engine) handleBypass(
	w http.ResponseWriter,
	r *http.Request,
	binding edgeproto.RouteBinding,
	carrier *edgeproto.Carrier,
	ns *NodeEncoderState,
	eff effectivePolicy,
	pReason plainBypassReason,
	zReason zstdBypassReason,
	rReason reject503Reason,
	bodyReader io.Reader,
	contentLength int64,
) {
	maxBodyBytes := int64(binding.Route.MaxBodyMiB) << 20
	if maxBodyBytes <= 0 {
		maxBodyBytes = int64(edgeproto.DefaultMaxBodyMiB) << 20
	}

	switch eff.OnDedupBypass {
	case edgeproto.BypassReject503:
		writeGuardrail503(w, eff.RetryAfterSeconds, ns, rReason)
		return

	case edgeproto.BypassZstd:
		if contentLength >= 0 && contentLength <= eff.MaxZstdBypassBytes {
			if ns != nil {
				ns.zstdRequests.Add(1)
			}
			e.handleZstd(w, r, binding, carrier, ns, zReason, maxBodyBytes)
			return
		}
		writeGuardrail503(w, eff.RetryAfterSeconds, ns, reject503ZstdBypassTooLarge)
		return

	default: // BypassPlain
		if eff.StrictDedup && eff.MaxPlainBypassBytes >= 0 && (contentLength < 0 || contentLength > eff.MaxPlainBypassBytes) {
			writeGuardrail503(w, eff.RetryAfterSeconds, ns, rReason)
			return
		}
		if ns != nil {
			ns.passthroughRequests.Add(1)
		}
		e.handlePassthrough(w, r, binding, carrier, ns, pReason, bodyReader, contentLength, maxBodyBytes)
	}
}

func verifyReadyzToken(r *http.Request, expected string) bool {
	if expected == "" {
		return true
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Edge-Readyz-Token")); tok != "" {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1 {
			return true
		}
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

func escapedRequestPath(u *url.URL) string {
	if u == nil {
		return "/"
	}
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	return p
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func isEDG2Method(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

func sessionKeyFromRequest(r *http.Request) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if len(auth) > 64 {
			return auth[:64]
		}
		return auth
	}
	if sid := strings.TrimSpace(r.Header.Get("X-Session-ID")); sid != "" {
		return sid
	}
	return r.RemoteAddr
}

func (e *Engine) serveFallback(w http.ResponseWriter, r *http.Request, upstream string) {
	proxy, err := e.getFallbackProxy(upstream)
	if err != nil {
		e.cfg.Logger.Warn("edge: invalid fallback upstream", "upstream", upstream, "err", err)
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}
	proxy.ServeHTTP(w, r)
}

func (e *Engine) getFallbackProxy(upstream string) (*httputil.ReverseProxy, error) {
	e.fallbackMu.RLock()
	p, ok := e.fallbackProxies[upstream]
	e.fallbackMu.RUnlock()
	if ok {
		return p, nil
	}

	target, err := url.Parse(upstream)
	if err != nil {
		return nil, err
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
		},
		FlushInterval: -1,
	}

	e.fallbackMu.Lock()
	if existing, ok := e.fallbackProxies[upstream]; ok {
		e.fallbackMu.Unlock()
		return existing, nil
	}
	e.fallbackProxies[upstream] = rp
	e.fallbackMu.Unlock()
	return rp, nil
}

// handleEDG2 executes Mode A: InflightBudget -> optional zstd decode -> optional
// WebP transcode -> EDG2 encode -> same-stream EDG2_OK / EDG2_MISSING loop with
// immediate 1-RTT body & budget release upon EDG2_OK (§5.3).
func (e *Engine) handleEDG2(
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

	need := 2 * r.ContentLength
	if contentEncoding == edg2.CodingZstd {
		need += edg2.RequestOverhead
	}
	share := e.budget.TakeWithin(ctx, need, e.cfg.InflightWait)
	if share == nil {
		e.handleBypass(w, r, binding, carrier, ns, eff,
			bypassReasonBusy, zstdBypassBusy, reject503Busy,
			r.Body, r.ContentLength)
		return
	}
	defer share.Free()

	startedAt := time.Now()
	rc := http.NewResponseController(w)
	bodyReader := newIdleBodyReader(ctx, r.Body, rc, e.cfg.BodyReadTimeout, e.cfg.MaxBodyReadDuration)
	raw, err := io.ReadAll(bodyReader)
	bodyReader.Clear()
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			ns.recordReject413(max(uint64(len(raw)), uint64(maxBodyBytes)))
			http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
			return
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if e.cfg.Logger != nil {
				e.cfg.Logger.Warn("edge: client request body read timeout",
					"host", r.Host,
					"method", r.Method,
					"path", r.URL.Path,
					"content_length", r.ContentLength,
					"read_bytes", len(raw),
					"elapsed", time.Since(startedAt).Round(time.Millisecond),
					"err", err,
				)
			}
			w.Header().Set("Connection", "close")
			http.Error(w, http.StatusText(http.StatusRequestTimeout), http.StatusRequestTimeout)
			return
		}
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	if int64(len(raw)) > maxBodyBytes {
		ns.recordReject413(uint64(len(raw)))
		http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
		return
	}

	var body []byte
	var bodyCoding string
	if contentEncoding == edg2.CodingZstd {
		decoded, ok := edg2.DecodeZstdBudgeted(ctx, raw, share, maxBodyBytes, e.cfg.InflightWait)
		if !ok {
			if eff.StrictDedup {
				ns.recordReject400CorruptEncoding()
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}
			// Graceful degradation to Mode C passthrough with the original zstd body.
			ns.passthroughRequests.Add(1)
			e.handlePassthrough(w, r, binding, carrier, ns, bypassReasonZstdBudget, bytes.NewReader(raw), int64(len(raw)), maxBodyBytes)
			return
		}
		body = decoded
		bodyCoding = edg2.CodingZstd
		raw = nil
	} else {
		body = raw
		raw = nil
	}

	if binding.Route.Images == edgeproto.ImageWebP && ns.WebP != nil {
		imgCtx := ctx
		var imgCancel context.CancelFunc
		if binding.Route.ImagesWait > 0 {
			imgCtx, imgCancel = context.WithTimeout(ctx, binding.Route.ImagesWait)
		}
		body = ns.WebP.Process(imgCtx, body)
		if imgCancel != nil {
			imgCancel()
		}
	}

	ns.edg2Requests.Add(1)
	ns.origBytes.Add(uint64(len(body)))

	stream, earlyResp, activeCarrier, err := e.sendEDG2Stream(
		ctx,
		r.Method,
		r.Host,
		escapedRequestPath(r.URL),
		r.URL.RawQuery,
		r.Proto,
		r.Header,
		binding,
		carrier,
		ns,
		eff,
		body,
		bodyCoding,
		false, // not shadow
		share,
	)
	// Release local reference to body immediately regardless of outcome so GC can reclaim it
	// as soon as sendEDG2Stream releases share on EDG2_OK.
	body = nil
	if err != nil {
		if errors.Is(err, errStrictPlainBypassRejected) {
			writeGuardrail503(w, eff.RetryAfterSeconds, ns, reject503LANForceRaw)
			return
		}
		ns.edg2Errors.Add(1)
		errCarrierID := carrier.CarrierID
		if activeCarrier != nil {
			errCarrierID = activeCarrier.CarrierID
			if !isCarrierDrainOrCloseErr(err) && ctx.Err() == nil {
				e.pool.RecordError(binding.NodeID, activeCarrier.CarrierID)
			}
		}
		e.cfg.Logger.Warn("edge: edg2 stream failed", "host", r.Host, "node_id", binding.NodeID, "carrier_id", errCarrierID, "err", err)
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}
	defer stream.Close()

	e.relayResponse(ctx, w, stream, earlyResp, nil, time.Time{}, nil)
}

// sendEDG2Stream encodes body into an EDG2 frame, opens a stream on carrier,
// sends [4B frameLen][frame], and handles EDG2_OK / EDG2_MISSING reframe loop.
// Upon receiving EDG2_OK, it immediately settles the EncodeResult, nils body,
// frees share, and half-closes the stream write direction.
func (e *Engine) sendEDG2Stream(
	ctx context.Context,
	method, host, path, rawQuery, proto string,
	headers http.Header,
	binding edgeproto.RouteBinding,
	carrier *edgeproto.Carrier,
	ns *NodeEncoderState,
	eff effectivePolicy,
	body []byte,
	bodyCoding string,
	shadow bool,
	share *edg2.BudgetShare,
) (*edgemux.Stream, *edgeproto.ResponseHead, *edgeproto.Carrier, error) {
	var preEncodeSHA256 string
	if shadow {
		preEncodeSHA256 = edgeproto.ComputePreEncodeSHA256(body)
	}

	enc := ns.GetEncoder()
	if enc == nil {
		return nil, nil, carrier, errors.New("edg2 encode: node encoder closed")
	}
	res, err := enc.EncodeFrame2(body, edg2.CompressAuto, e.cfg.EDG2Options)
	if err != nil {
		return nil, nil, carrier, fmt.Errorf("edg2 encode: %w", err)
	}
	defer func() {
		if res != nil {
			res.Settle(false)
		}
	}()

	meta := edgeproto.StreamOpenMeta{
		Method:          method,
		Host:            host,
		Path:            path,
		RawQuery:        rawQuery,
		Proto:           proto,
		Headers:         cloneHeadersForTunnel(headers, false),
		ContentLength:   int64(len(body)),
		RouteGen:        binding.Gen,
		DedupMode:       edgeproto.DedupEDG2,
		BodyCoding:      bodyCoding,
		OrigLen:         len(body),
		BaseEpoch:       ns.BaseEpoch(),
		Shadow:          shadow,
		PreEncodeSHA256: preEncodeSHA256,
	}
	metaBytes, err := edgeproto.EncodeStreamOpenMeta(meta)
	if err != nil {
		return nil, nil, carrier, fmt.Errorf("encode open meta: %w", err)
	}

	flags := edgemux.FlagEDG2
	if shadow {
		flags |= edgemux.FlagShadow
	}
	openAt := time.Now()
	stream, activeCarrier, err := e.openStreamWithFailover(ctx, binding.NodeID, carrier, "", edgemux.OpenOptions{
		Flags:         flags,
		InitialWindow: binding.Route.RecvWindowKiB * 1024,
		Metadata:      metaBytes,
	})
	if err != nil {
		return nil, nil, activeCarrier, fmt.Errorf("open stream: %w", err)
	}

	// Write initial EDG2 frame: [4B uint32 BE frameLen][frameBytes].
	// Do NOT CloseWrite yet; keep write direction open for potential EDG2_MISSING reframe.
	ns.wireBytes.Add(uint64(len(res.Frame)))
	if err := writeLengthPrefixed(ctx, stream, res.Frame); err != nil {
		_ = stream.Reset(edgemux.ErrCodeCancel)
		return nil, nil, activeCarrier, fmt.Errorf("write initial edg2 frame: %w", err)
	}
	res.Frame = nil

	ackCtx, ackCancel := context.WithTimeout(ctx, e.cfg.EDG2AckTimeout)
	defer ackCancel()

	reframeAttempts := 0
	for {
		f, err := stream.RecvControl(ackCtx)
		if err != nil {
			_ = stream.Reset(edgemux.ErrCodeCancel)
			return nil, nil, activeCarrier, fmt.Errorf("wait edg2 ack: %w", err)
		}

		switch f.Header.Type {
		case edgemux.FrameEDG2OK:
			if reframeAttempts == 0 {
				e.pool.RecordRTT(binding.NodeID, activeCarrier.CarrierID, time.Since(openAt))
			}
			if res != nil {
				res.Settle(true)
				res = nil
			}
			// 1-RTT early release: drop uncompressed body reference and free InflightBudget
			// BEFORE waiting for slow upstream inference to emit the first response byte (§5.3).
			body = nil
			if share != nil {
				share.Free()
			}
			if err := stream.CloseWrite(); err != nil {
				_ = stream.Reset(edgemux.ErrCodeCancel)
				return nil, nil, activeCarrier, fmt.Errorf("close write after edg2_ok: %w", err)
			}
			return stream, nil, activeCarrier, nil

		case edgemux.FrameEDG2Missing:
			mp, err := edgeproto.DecodeEDG2Missing(f.Payload)
			if err != nil {
				_ = stream.Reset(edgemux.ErrCodeProtocol)
				return nil, nil, activeCarrier, fmt.Errorf("decode edg2_missing: %w", err)
			}
			if res != nil {
				res.Settle(false)
				res = nil
			}
			ns.edg2MissingCount.Add(1)

			curEnc := ns.GetEncoder()
			if mp.ResetAll {
				ns.ResetEncoder(mp.BaseEpoch, mp.InstanceGen)
				curEnc = ns.GetEncoder()
			} else if len(mp.Missing) > 0 && curEnc != nil {
				edg2.ApplyMissing(curEnc.Known, curEnc.Recipes, mp.Missing)
			}

			reframeAttempts++
			var retryKind byte
			var retryData []byte
			if mp.ForceRaw || reframeAttempts > DefaultMaxReframeRetries {
				retryKind = edgeproto.EDG2RetryKindRaw
				retryData = body
			} else if curEnc == nil {
				_ = stream.Reset(edgemux.ErrCodeCancel)
				return nil, nil, activeCarrier, errors.New("edg2 reframe: node encoder closed")
			} else {
				newRes, reErr := curEnc.EncodeFrame2(body, edg2.CompressAuto, e.cfg.EDG2Options)
				if reErr == nil {
					res = newRes
					retryKind = edgeproto.EDG2RetryKindReframe
					retryData = newRes.Frame
				} else {
					retryKind = edgeproto.EDG2RetryKindRaw
					retryData = body
				}
			}

			if retryKind == edgeproto.EDG2RetryKindRaw &&
				eff.StrictDedup &&
				eff.MaxPlainBypassBytes >= 0 &&
				int64(len(retryData)) > eff.MaxPlainBypassBytes {
				_ = stream.Reset(edgemux.ErrCodeCancel)
				return nil, nil, activeCarrier, errStrictPlainBypassRejected
			}

			ns.wireBytes.Add(uint64(len(retryData)))
			if retryKind == edgeproto.EDG2RetryKindRaw {
				ns.recordPlainBypass(bypassReasonLANForceRaw, uint64(len(retryData)))
			}
			if err := edgeproto.WriteEDG2RetryFrame(ctx, stream, retryKind, retryData); err != nil {
				_ = stream.Reset(edgemux.ErrCodeCancel)
				return nil, nil, activeCarrier, fmt.Errorf("write edg2 retry frame: %w", err)
			}
			if res != nil {
				res.Frame = nil
			}

		case edgemux.FrameOpenAck:
			rh, err := edgeproto.DecodeResponseHead(f.Payload)
			if err != nil {
				_ = stream.Reset(edgemux.ErrCodeProtocol)
				return nil, nil, activeCarrier, fmt.Errorf("decode early response head: %w", err)
			}
			if res != nil {
				res.Settle(false)
				res = nil
			}
			body = nil
			if share != nil {
				share.Free()
			}
			_ = stream.CloseWrite()
			return stream, &rh, activeCarrier, nil
		}
	}
}

// handleZstd executes Mode B: streaming zstd compression over the tunnel stream.
// When bypassReason >= 0, streamed original bytes are accounted under
// zstd_bypass_*_by_reason[bypassReason].
func (e *Engine) handleZstd(
	w http.ResponseWriter,
	r *http.Request,
	binding edgeproto.RouteBinding,
	carrier *edgeproto.Carrier,
	ns *NodeEncoderState,
	bypassReason zstdBypassReason,
	maxBodyBytes int64,
) {
	ctx := r.Context()
	meta := edgeproto.StreamOpenMeta{
		Method:        r.Method,
		Host:          r.Host,
		Path:          escapedRequestPath(r.URL),
		RawQuery:      r.URL.RawQuery,
		Proto:         r.Proto,
		Headers:       cloneHeadersForTunnel(r.Header, false),
		ContentLength: r.ContentLength,
		RouteGen:      binding.Gen,
		DedupMode:     edgeproto.DedupZstd,
	}
	metaBytes, err := edgeproto.EncodeStreamOpenMeta(meta)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}

	openAt := time.Now()
	stream, activeCarrier, err := e.openStreamWithFailover(ctx, binding.NodeID, carrier, "", edgemux.OpenOptions{
		InitialWindow: binding.Route.RecvWindowKiB * 1024,
		Metadata:      metaBytes,
	})
	if err != nil {
		errCarrierID := ""
		if activeCarrier != nil {
			errCarrierID = activeCarrier.CarrierID
			if !isCarrierDrainOrCloseErr(err) && ctx.Err() == nil {
				e.pool.RecordError(binding.NodeID, activeCarrier.CarrierID)
			}
		} else if carrier != nil {
			errCarrierID = carrier.CarrierID
		}
		e.cfg.Logger.Warn("edge: zstd open stream failed", "host", r.Host, "node_id", binding.NodeID, "carrier_id", errCarrierID, "err", err)
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}
	carrier = activeCarrier
	defer stream.Close()

	uploadCtx, cancelUpload := context.WithCancel(ctx)
	defer cancelUpload()

	zw, err := zstd.NewWriter(&ctxStreamWriter{ctx: uploadCtx, stream: stream},
		zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithLowerEncoderMem(true),
	)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	rc := http.NewResponseController(w)
	var zstdBodyReader *idleBodyReader
	if e.cfg.BodyReadTimeout > 0 && r.Body != nil && (r.ContentLength != 0 || isEDG2Method(r.Method)) {
		zstdBodyReader = newIdleBodyReader(uploadCtx, r.Body, rc, e.cfg.BodyReadTimeout, e.cfg.MaxBodyReadDuration)
	}

	var uploadTooLarge atomic.Bool
	var copiedBytes atomic.Uint64
	uploadDone := make(chan error, 1)
	go func() {
		defer func() {
			if zstdBodyReader != nil {
				zstdBodyReader.Clear()
			}
		}()
		var n int64
		var uerr error
		if zstdBodyReader != nil {
			n, uerr = copyWithContext(uploadCtx, zw, zstdBodyReader)
			if n > 0 {
				copiedBytes.Store(uint64(n))
			}
		} else if r.Body != nil {
			n, uerr = copyWithContext(uploadCtx, zw, r.Body)
			if n > 0 {
				copiedBytes.Store(uint64(n))
			}
		}
		var maxBytesErr *http.MaxBytesError
		if errors.As(uerr, &maxBytesErr) {
			uploadTooLarge.Store(true)
			ns.recordReject413(max(uint64(n), uint64(maxBodyBytes)))
			_ = zw.Close()
			_ = stream.Reset(edgemux.ErrCodeCancel)
			uploadDone <- uerr
			return
		}
		if cerr := zw.Close(); uerr == nil {
			uerr = cerr
		}
		if uploadCtx.Err() == nil && uerr == nil {
			if werr := stream.CloseWrite(); uerr == nil {
				uerr = werr
			}
		}
		uploadDone <- uerr
	}()

	e.relayResponse(ctx, w, stream, nil, carrier, openAt, &uploadTooLarge)
	e.stopAndWaitUpload(w, r.Body, stream, cancelUpload, uploadDone)
	if bypassReason >= 0 && !uploadTooLarge.Load() {
		ns.recordZstdBypass(bypassReason, copiedBytes.Load())
	}
}

// handlePassthrough executes Mode C: zero-copy streaming of body to the tunnel stream.
func (e *Engine) handlePassthrough(
	w http.ResponseWriter,
	r *http.Request,
	binding edgeproto.RouteBinding,
	carrier *edgeproto.Carrier,
	ns *NodeEncoderState,
	reason plainBypassReason,
	bodyReader io.Reader,
	contentLength int64,
	maxBodyBytes int64,
) {
	ctx := r.Context()
	meta := edgeproto.StreamOpenMeta{
		Method:        r.Method,
		Host:          r.Host,
		Path:          escapedRequestPath(r.URL),
		RawQuery:      r.URL.RawQuery,
		Proto:         r.Proto,
		Headers:       cloneHeadersForTunnel(r.Header, false),
		ContentLength: contentLength,
		RouteGen:      binding.Gen,
		DedupMode:     edgeproto.DedupOff,
	}
	metaBytes, err := edgeproto.EncodeStreamOpenMeta(meta)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}

	openAt := time.Now()
	stream, activeCarrier, err := e.openStreamWithFailover(ctx, binding.NodeID, carrier, "", edgemux.OpenOptions{
		InitialWindow: binding.Route.RecvWindowKiB * 1024,
		Metadata:      metaBytes,
	})
	if err != nil {
		errCarrierID := ""
		if activeCarrier != nil {
			errCarrierID = activeCarrier.CarrierID
			if !isCarrierDrainOrCloseErr(err) && ctx.Err() == nil {
				e.pool.RecordError(binding.NodeID, activeCarrier.CarrierID)
			}
		} else if carrier != nil {
			errCarrierID = carrier.CarrierID
		}
		e.cfg.Logger.Warn("edge: passthrough open stream failed", "host", r.Host, "node_id", binding.NodeID, "carrier_id", errCarrierID, "err", err)
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}
	carrier = activeCarrier
	defer stream.Close()

	uploadCtx, cancelUpload := context.WithCancel(ctx)
	defer cancelUpload()

	rc := http.NewResponseController(w)
	isReqBody := bodyReader == r.Body && r.Body != nil
	var passBodyReader *idleBodyReader
	if e.cfg.BodyReadTimeout > 0 && isReqBody && (contentLength != 0 || isEDG2Method(r.Method)) {
		passBodyReader = newIdleBodyReader(uploadCtx, bodyReader, rc, e.cfg.BodyReadTimeout, e.cfg.MaxBodyReadDuration)
	}

	var uploadTooLarge atomic.Bool
	var copiedBytes atomic.Uint64
	uploadDone := make(chan error, 1)
	go func() {
		defer func() {
			if passBodyReader != nil {
				passBodyReader.Clear()
			}
		}()
		var n int64
		var uerr error
		if passBodyReader != nil {
			n, uerr = copyToStreamContext(uploadCtx, stream, passBodyReader)
			if n > 0 {
				copiedBytes.Store(uint64(n))
			}
		} else if bodyReader != nil {
			n, uerr = copyToStreamContext(uploadCtx, stream, bodyReader)
			if n > 0 {
				copiedBytes.Store(uint64(n))
			}
		}
		var maxBytesErr *http.MaxBytesError
		if errors.As(uerr, &maxBytesErr) {
			uploadTooLarge.Store(true)
			ns.recordReject413(max(uint64(n), uint64(maxBodyBytes)))
			_ = stream.Reset(edgemux.ErrCodeCancel)
			uploadDone <- uerr
			return
		}
		if uploadCtx.Err() == nil && uerr == nil {
			if werr := stream.CloseWrite(); uerr == nil {
				uerr = werr
			}
		}
		uploadDone <- uerr
	}()

	e.relayResponse(ctx, w, stream, nil, carrier, openAt, &uploadTooLarge)
	e.stopAndWaitUpload(w, bodyReader, stream, cancelUpload, uploadDone)
	if n := copiedBytes.Load(); n > 0 {
		ns.recordPlainBypass(reason, n)
	}
}

func (e *Engine) stopAndWaitUpload(
	w http.ResponseWriter,
	bodyReader io.Reader,
	stream *edgemux.Stream,
	cancelUpload context.CancelFunc,
	uploadDone <-chan error,
) {
	cancelUpload()
	select {
	case <-uploadDone:
		return
	default:
	}
	// Upstream returned early while request body upload is still in progress.
	// Reset the stream immediately to unblock WriteContext (P0-2), and give the
	// upload goroutine a short window to exit before touching the connection's
	// read deadline (avoiding spurious backgroundRead cancellation on keep-alive).
	_ = stream.Reset(edgemux.ErrCodeCancel)
	timer := time.NewTimer(50 * time.Millisecond)
	select {
	case <-uploadDone:
		timer.Stop()
		return
	case <-timer.C:
	}
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now()); err != nil {
		if closer, ok := bodyReader.(io.Closer); ok {
			_ = closer.Close()
		}
	}
	<-uploadDone
	_ = rc.SetReadDeadline(time.Time{})
}

type ctxStreamWriter struct {
	ctx    context.Context
	stream *edgemux.Stream
}

func (w *ctxStreamWriter) Write(p []byte) (int, error) {
	return w.stream.WriteContext(w.ctx, p)
}

func copyToStreamContext(ctx context.Context, stream *edgemux.Stream, src io.Reader) (int64, error) {
	if src == nil {
		return 0, nil
	}
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if _, werr := stream.WriteContext(ctx, buf[:n]); werr != nil {
				return total, werr
			}
			total += int64(n)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	if src == nil {
		return 0, nil
	}
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total, werr
			}
			total += int64(n)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

// handleUpgrade executes Mode D: WebSocket / HTTP Upgrade bidirectional full-duplex relay.
func (e *Engine) handleUpgrade(
	w http.ResponseWriter,
	r *http.Request,
	binding edgeproto.RouteBinding,
	carrier *edgeproto.Carrier,
) {
	// Reject decoded ASCII control chars (e.g. %0d%0a) before opening a tunnel stream (P0-1).
	if hasControlChar(r.URL.Path) {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	// Verify Hijacker support before allocating a tunnel stream (P1-5).
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}

	ctx := r.Context()
	upgradeProto := strings.ToLower(strings.TrimSpace(r.Header.Get("Upgrade")))
	meta := edgeproto.StreamOpenMeta{
		Method:    r.Method,
		Host:      r.Host,
		Path:      escapedRequestPath(r.URL),
		RawQuery:  r.URL.RawQuery,
		Proto:     r.Proto,
		Headers:   cloneHeadersForTunnel(r.Header, true),
		RouteGen:  binding.Gen,
		DedupMode: edgeproto.DedupOff,
		Upgrade:   upgradeProto,
	}
	metaBytes, err := edgeproto.EncodeStreamOpenMeta(meta)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}

	openAt := time.Now()
	stream, activeCarrier, err := e.openStreamWithFailover(ctx, binding.NodeID, carrier, "", edgemux.OpenOptions{
		Flags:         edgemux.FlagUpgrade,
		InitialWindow: binding.Route.RecvWindowKiB * 1024,
		Metadata:      metaBytes,
	})
	if err != nil {
		errCarrierID := ""
		if activeCarrier != nil {
			errCarrierID = activeCarrier.CarrierID
			if !isCarrierDrainOrCloseErr(err) && ctx.Err() == nil {
				e.pool.RecordError(binding.NodeID, activeCarrier.CarrierID)
			}
		} else if carrier != nil {
			errCarrierID = carrier.CarrierID
		}
		e.cfg.Logger.Warn("edge: upgrade open stream failed", "host", r.Host, "node_id", binding.NodeID, "carrier_id", errCarrierID, "err", err)
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}
	carrier = activeCarrier
	defer stream.Close()

	respHead, err := recvResponseHead(ctx, stream)
	if err != nil {
		_ = stream.Reset(edgemux.ErrCodeCancel)
		e.cfg.Logger.Warn("edge: upgrade response head failed", "host", r.Host, "err", err)
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}
	e.pool.RecordRTT(binding.NodeID, carrier.CarrierID, time.Since(openAt))
	if respHead.StatusCode != http.StatusSwitchingProtocols {
		e.writeResponseHeadAndBody(ctx, w, stream, respHead)
		return
	}

	clientConn, brw, err := hj.Hijack()
	if err != nil {
		_ = stream.Reset(edgemux.ErrCodeCancel)
		return
	}
	defer clientConn.Close()

	// Write HTTP/1.1 101 Switching Protocols response directly to clientConn.
	if err := writeUpgrade101Response(brw, respHead.Headers); err != nil {
		_ = stream.Reset(edgemux.ErrCodeCancel)
		return
	}

	const halfCloseGrace = 5 * time.Second

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Stream
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, brw)
		_ = stream.CloseWrite()
		_ = stream.SetReadDeadline(time.Now().Add(halfCloseGrace))
	}()

	// Stream -> Client
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, stream)
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		_ = clientConn.SetReadDeadline(time.Now().Add(halfCloseGrace))
	}()

	bridgeDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(bridgeDone)
	}()

	var engineDone <-chan struct{}
	if e.runCtx != nil {
		engineDone = e.runCtx.Done()
	}

	select {
	case <-bridgeDone:
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = stream.Reset(edgemux.ErrCodeCancel)
		<-bridgeDone
	case <-engineDone:
		_ = clientConn.Close()
		_ = stream.Reset(edgemux.ErrCodeCancel)
		<-bridgeDone
	}
}

func writeUpgrade101Response(brw *bufio.ReadWriter, headers http.Header) error {
	var buf bytes.Buffer
	buf.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	if headers != nil {
		if headers.Get("Connection") == "" {
			buf.WriteString("Connection: Upgrade\r\n")
		}
		if headers.Get("Upgrade") == "" {
			buf.WriteString("Upgrade: websocket\r\n")
		}
		_ = headers.Write(&buf)
	} else {
		buf.WriteString("Connection: Upgrade\r\nUpgrade: websocket\r\n")
	}
	buf.WriteString("\r\n")
	if _, err := brw.Write(buf.Bytes()); err != nil {
		return err
	}
	return brw.Flush()
}

func (e *Engine) relayResponse(
	ctx context.Context,
	w http.ResponseWriter,
	stream *edgemux.Stream,
	earlyResp *edgeproto.ResponseHead,
	carrier *edgeproto.Carrier,
	openAt time.Time,
	uploadTooLarge *atomic.Bool,
) {
	var respHead edgeproto.ResponseHead
	if earlyResp != nil {
		respHead = *earlyResp
	} else {
		var err error
		respHead, err = recvResponseHead(ctx, stream)
		if err != nil {
			_ = stream.Reset(edgemux.ErrCodeCancel)
			if uploadTooLarge != nil && uploadTooLarge.Load() {
				http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
				return
			}
			if ctx.Err() == nil {
				e.cfg.Logger.Warn("edge: receive response head failed", "err", err)
				http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
			}
			return
		}
		if carrier != nil {
			if ewma := carrier.Session.Stats().EWMARTT; ewma > 0 {
				e.pool.RecordRTT(carrier.NodeID, carrier.CarrierID, ewma)
			} else if !openAt.IsZero() && !respHead.SSE {
				e.pool.RecordRTT(carrier.NodeID, carrier.CarrierID, time.Since(openAt))
			}
		}
	}
	e.writeResponseHeadAndBody(ctx, w, stream, respHead)
}

func (e *Engine) writeResponseHeadAndBody(ctx context.Context, w http.ResponseWriter, stream *edgemux.Stream, respHead edgeproto.ResponseHead) {
	if respHead.StatusCode == 0 {
		e.cfg.Logger.Warn("edge: upstream error response", "detail", respHead.Error)
		http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		return
	}
	if respHead.Error != "" && (respHead.StatusCode == http.StatusBadGateway || respHead.StatusCode == http.StatusGatewayTimeout) {
		e.cfg.Logger.Warn("edge: upstream gateway error", "status", respHead.StatusCode, "detail", respHead.Error)
		http.Error(w, http.StatusText(respHead.StatusCode), respHead.StatusCode)
		return
	}

	copyResponseHeaders(w.Header(), respHead.Headers)
	w.WriteHeader(respHead.StatusCode)
	rc := http.NewResponseController(w)
	_ = rc.Flush()

	isStreaming := respHead.SSE ||
		strings.Contains(strings.ToLower(respHead.Headers.Get("Content-Type")), "text/event-stream") ||
		respHead.Headers.Get("Content-Length") == ""

	buf := make([]byte, 32*1024)
	for {
		n, rerr := stream.ReadContext(ctx, buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				_ = stream.Reset(edgemux.ErrCodeCancel)
				return
			}
			if isStreaming {
				_ = rc.Flush()
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				_ = stream.Reset(edgemux.ErrCodeCancel)
			}
			return
		}
	}
}

func recvResponseHead(ctx context.Context, stream *edgemux.Stream) (edgeproto.ResponseHead, error) {
	for {
		f, err := stream.RecvControl(ctx)
		if err != nil {
			return edgeproto.ResponseHead{}, err
		}
		if f.Header.Type == edgemux.FrameOpenAck {
			return edgeproto.DecodeResponseHead(f.Payload)
		}
	}
}

func writeLengthPrefixed(ctx context.Context, stream *edgemux.Stream, data []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := stream.WriteContext(ctx, hdr[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		if _, err := stream.WriteContext(ctx, data); err != nil {
			return err
		}
	}
	return nil
}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailers":            {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

func cloneHeadersForTunnel(src http.Header, keepUpgrade bool) http.Header {
	if len(src) == 0 {
		return nil
	}
	dst := make(http.Header, len(src))
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, hop := hopByHopHeaders[ck]; hop {
			if !keepUpgrade || (ck != "Upgrade" && ck != "Connection") {
				continue
			}
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		dst[ck] = cp
	}
	return dst
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, hop := hopByHopHeaders[ck]; hop {
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		dst[ck] = cp
	}
}

// Helper to ensure errors package is used if needed.
var _ = errors.Is
