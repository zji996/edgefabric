package webpstage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultMaxStreamImageBase64Bytes is the default per-image spool cap (8 MiB)
	// for streaming PNG->WebP transcoding. Images exceeding this cap are drained
	// immediately and passed through with incremental SHA-256 format pinning.
	DefaultMaxStreamImageBase64Bytes = 8 << 20

	// streamLookaheadBytes is the bounded sliding lookahead window (1 MiB) used
	// to discover and batch-enqueue multiple complete PNGs concurrently before
	// waiting on worker transcoding.
	streamLookaheadBytes = 1 << 20

	// streamReadChunkBytes is the chunk size for incremental reads from src.
	streamReadChunkBytes = 32 << 10

	// streamIHDRCheckBytes is the minimum base64 prefix length before running the
	// early PNG IHDR dimension/pixel/budget check (44 base64 bytes decode the 33-byte
	// PNG signature + IHDR chunk; 64 bytes gives headroom for optional line breaks).
	streamIHDRCheckBytes = 64

	// streamMaxHeaderLen is the maximum bytes in `"data:image/<mime>;base64,`
	// where <mime> is bounded to 32 bytes (matching FindDataImages).
	streamMaxHeaderLen = len(`"data:image/`) + 32 + len(";base64,")
)

var (
	pngDataURLPrefix  = []byte(`"data:image/png;base64,`)
	webpDataURLPrefix = []byte(`"data:image/webp;base64,`)
	base64HeaderTail  = []byte(";base64,")

	errStreamClosed = errors.New("webpstage: stream reader closed")
)

type streamConfig struct {
	maxSpoolBytes int
	grow          func(ctx context.Context, n int64) bool
	shrink        func(n int64)
}

// StreamOption configures Stage.NewStreamReader.
type StreamOption func(*streamConfig)

// WithMaxSpoolBytes sets the maximum base64 bytes spooled for a single PNG
// before falling back to zero-buffer passthrough with incremental SHA-256 pinning.
// Values <= 0 keep DefaultMaxStreamImageBase64Bytes.
func WithMaxSpoolBytes(n int) StreamOption {
	return func(c *streamConfig) {
		if n > 0 {
			c.maxSpoolBytes = n
		}
	}
}

// WithBudgetHooks registers optional memory budget accounting hooks for PNG
// spooling. grow is called before buffering additional spool bytes; if it
// returns false, the reader drains spooled bytes immediately and streams the
// remainder through. shrink is called when spooled bytes are released or on Close.
func WithBudgetHooks(grow func(ctx context.Context, n int64) bool, shrink func(n int64)) StreamOption {
	return func(c *streamConfig) {
		c.grow = grow
		c.shrink = shrink
	}
}

// NewStreamReader wraps src in a streaming JSON PNG->WebP scanner and transcoder
// that preserves SHA-256 cache keys, first-turn format pinning, and a shared
// per-request wait budget totalWait (if totalWait <= 0, the stage's configured
// Wait is used).
//
// When s is nil, ModeOff, or a !cgo stub, src is passed through with zero extra
// buffering. Closing the returned io.ReadCloser releases all budget hooks and
// cancels internal waits, without closing src.
func (s *Stage) NewStreamReader(ctx context.Context, src io.Reader, totalWait time.Duration, opts ...StreamOption) io.ReadCloser {
	if s == nil || s.Mode() == ModeOff || s.stub {
		return io.NopCloser(src)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := streamConfig{
		maxSpoolBytes: DefaultMaxStreamImageBase64Bytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if totalWait <= 0 {
		totalWait = s.wait
	}

	s.stats.bodies.Add(1)
	rctx, cancel := context.WithCancel(ctx)
	return &streamReader{
		stage:         s,
		src:           src,
		ctx:           rctx,
		cancel:        cancel,
		remWait:       totalWait,
		maxSpoolBytes: cfg.maxSpoolBytes,
		grow:          cfg.grow,
		shrink:        cfg.shrink,
		state:         streamStateScan,
	}
}

type streamState uint8

const (
	streamStateScan streamState = iota
	streamStatePassOther
	streamStatePassEscaped
	streamStateSpoolPNG
	streamStatePassPNG
)

type passPNGReason uint8

const (
	passReasonSpoolLimit passPNGReason = iota
	passReasonIHDR
)

type outChunk struct {
	data        []byte
	budgetBytes int64
}

type streamReader struct {
	stage  *Stage
	src    io.Reader
	ctx    context.Context
	cancel context.CancelFunc

	remWait       time.Duration
	maxSpoolBytes int
	grow          func(ctx context.Context, n int64) bool
	shrink        func(n int64)

	budgetMu   sync.Mutex
	budgetUsed int64
	closedFlag atomic.Bool

	state streamState

	// Sliding input buffer. Unread bytes are inBuf[inOff:].
	// Compaction only happens inside fillInBuf when outQueue is empty.
	inBuf  []byte
	inOff  int
	srcEOF bool
	srcErr error

	// Ready output chunks drained by Read before advancing step().
	outQueue []outChunk

	// Active PNG spool buffer (state == streamStateSpoolPNG).
	spool       []byte
	spoolBudget int64
	ihdrChecked bool

	// Active zero-buffer passthrough tracking (PassOther / PassEscaped / PassPNG).
	hasher      hash.Hash
	passLen     int64
	passEscaped bool
	passReason  passPNGReason

	done     bool
	finalErr error
}

func (r *streamReader) Read(p []byte) (int, error) {
	if r.closedFlag.Load() {
		return 0, errStreamClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if n := r.drainOut(p); n > 0 {
			return n, nil
		}
		if r.done {
			return 0, r.finalErr
		}
		if r.closedFlag.Load() {
			return 0, errStreamClosed
		}
		if err := r.step(); err != nil {
			r.done = true
			r.finalErr = err
			if n := r.drainOut(p); n > 0 {
				return n, nil
			}
			r.finishCleanup()
			return 0, r.finalErr
		}
	}
}

func (r *streamReader) Close() error {
	r.closedFlag.Store(true)
	r.cancel()
	r.releaseAllBudget()
	return nil
}

func (r *streamReader) finishCleanup() {
	r.cancel()
	r.releaseAllBudget()
}

func (r *streamReader) acquireBudget(n int64) bool {
	if n <= 0 {
		return true
	}
	r.budgetMu.Lock()
	defer r.budgetMu.Unlock()
	if r.closedFlag.Load() || r.budgetUsed+n > int64(r.maxSpoolBytes) {
		return false
	}
	if r.grow != nil && !r.grow(r.ctx, n) {
		return false
	}
	r.budgetUsed += n
	return true
}

func (r *streamReader) releaseBudget(n int64) {
	if n <= 0 {
		return
	}
	r.budgetMu.Lock()
	if n > r.budgetUsed {
		n = r.budgetUsed
	}
	r.budgetUsed -= n
	r.budgetMu.Unlock()
	if n > 0 && r.shrink != nil {
		r.shrink(n)
	}
}

func (r *streamReader) releaseAllBudget() {
	r.budgetMu.Lock()
	held := r.budgetUsed
	r.budgetUsed = 0
	r.budgetMu.Unlock()
	if held > 0 && r.shrink != nil {
		r.shrink(held)
	}
}

func (r *streamReader) drainOut(p []byte) int {
	total := 0
	for len(r.outQueue) > 0 && total < len(p) {
		front := &r.outQueue[0]
		n := copy(p[total:], front.data)
		total += n
		front.data = front.data[n:]
		if len(front.data) == 0 {
			budget := front.budgetBytes
			r.outQueue[0] = outChunk{}
			r.outQueue = r.outQueue[1:]
			if budget > 0 {
				r.releaseBudget(budget)
			}
		}
	}
	if len(r.outQueue) == 0 {
		r.outQueue = r.outQueue[:0]
		if r.done {
			r.finishCleanup()
		}
	}
	return total
}

func (r *streamReader) emitSlice(b []byte, budget int64) {
	if len(b) == 0 {
		if budget > 0 {
			r.releaseBudget(budget)
		}
		return
	}
	r.outQueue = append(r.outQueue, outChunk{data: b, budgetBytes: budget})
}

func (r *streamReader) emitSpool() {
	b := r.spool
	budget := r.spoolBudget
	r.spool = nil
	r.spoolBudget = 0
	r.emitSlice(b, budget)
}

func (r *streamReader) releaseSpool() {
	budget := r.spoolBudget
	r.spool = nil
	r.spoolBudget = 0
	if budget > 0 {
		r.releaseBudget(budget)
	}
}

func (r *streamReader) unread() []byte {
	return r.inBuf[r.inOff:]
}

func (r *streamReader) consumeIn(n int) {
	r.inOff += n
	if r.inOff >= len(r.inBuf) {
		r.inOff = 0
		r.inBuf = r.inBuf[:0]
	}
}

// fillInBuf reads up to maxBytes (or streamReadChunkBytes if maxBytes <= 0)
// from src into r.inBuf. Must only be called when r.outQueue is empty so that
// compacting r.inBuf cannot alias any pending output slice.
func (r *streamReader) fillInBuf(maxBytes int) bool {
	if r.srcEOF {
		return false
	}
	if maxBytes <= 0 {
		maxBytes = streamReadChunkBytes
	}
	if maxBytes > streamReadChunkBytes {
		maxBytes = streamReadChunkBytes
	}
	// Compact unread tail to front of inBuf.
	if r.inOff > 0 {
		rem := len(r.inBuf) - r.inOff
		if rem > 0 {
			copy(r.inBuf[:rem], r.inBuf[r.inOff:])
		}
		r.inBuf = r.inBuf[:rem]
		r.inOff = 0
	}
	cur := len(r.inBuf)
	needCap := cur + maxBytes
	if cap(r.inBuf) < needCap {
		newCap := max(cap(r.inBuf)*2, needCap)
		if newCap > streamLookaheadBytes+streamReadChunkBytes && needCap <= streamLookaheadBytes+streamReadChunkBytes {
			newCap = streamLookaheadBytes + streamReadChunkBytes
		}
		grown := make([]byte, cur, newCap)
		copy(grown, r.inBuf)
		r.inBuf = grown
	}
	n, err := r.src.Read(r.inBuf[cur : cur+maxBytes])
	if n > 0 {
		r.inBuf = r.inBuf[:cur+n]
		r.stage.stats.bodyBytes.Add(int64(n))
	}
	if err != nil {
		r.srcEOF = true
		r.srcErr = err
	}
	return n > 0
}

func (r *streamReader) step() error {
	switch r.state {
	case streamStateScan:
		return r.stepScan()
	case streamStatePassOther:
		return r.stepPassOther()
	case streamStatePassEscaped:
		return r.stepPassEscaped()
	case streamStateSpoolPNG:
		return r.stepSpoolPNG()
	case streamStatePassPNG:
		return r.stepPassPNG()
	default:
		return io.EOF
	}
}

func (r *streamReader) stepScan() error {
	for {
		buf := r.unread()
		if len(buf) == 0 {
			if r.srcEOF {
				return r.srcErr
			}
			r.fillInBuf(streamReadChunkBytes)
			continue
		}

		idx := bytes.Index(buf, dataImagePrefix)
		if idx < 0 {
			if r.srcEOF {
				r.emitSlice(buf, 0)
				r.consumeIn(len(buf))
				return r.srcErr
			}
			keep := min(len(buf), len(dataImagePrefix)-1)
			emitLen := len(buf) - keep
			if emitLen > 0 {
				r.emitSlice(buf[:emitLen], 0)
				r.consumeIn(emitLen)
				return nil
			}
			r.fillInBuf(streamReadChunkBytes)
			continue
		}

		if idx > 0 {
			r.emitSlice(buf[:idx], 0)
			r.consumeIn(idx)
			return nil
		}

		// buf starts with `"data:image/`. Ensure we have enough bytes to check
		// `<mime>;base64,` (up to 32 bytes for mime + ";base64,").
		for len(r.unread()) < streamMaxHeaderLen && !r.srcEOF {
			r.fillInBuf(streamReadChunkBytes)
		}
		buf = r.unread()
		at := len(dataImagePrefix)
		semi := bytes.IndexByte(buf[at:min(len(buf), at+32)], ';')
		if semi <= 0 || !bytes.HasPrefix(buf[at+semi:], base64HeaderTail) {
			// Not a base64 data URL: emit `"data:image/` and resume scanning at `at`,
			// matching FindDataImages's `i = at`.
			r.emitSlice(buf[:at], 0)
			r.consumeIn(at)
			return nil
		}

		mime := buf[at : at+semi]
		headerLen := at + semi + len(base64HeaderTail)
		if !bytes.Equal(mime, []byte("png")) {
			r.emitSlice(buf[:headerLen], 0)
			r.consumeIn(headerLen)
			r.passLen = 0
			r.passEscaped = false
			r.state = streamStatePassOther
			return nil
		}

		// Matched `"data:image/png;base64,`.
		r.consumeIn(headerLen)
		r.spool = nil
		r.spoolBudget = 0
		r.ihdrChecked = false
		r.state = streamStateSpoolPNG
		return r.stepSpoolPNG()
	}
}

func (r *streamReader) stepPassOther() error {
	for {
		buf := r.unread()
		if len(buf) == 0 {
			if r.srcEOF {
				return r.srcErr
			}
			r.fillInBuf(streamReadChunkBytes)
			continue
		}
		end := bytes.IndexByte(buf, '"')
		if end < 0 {
			if !r.passEscaped && bytes.IndexByte(buf, '\\') >= 0 {
				r.passEscaped = true
			}
			r.passLen += int64(len(buf))
			r.emitSlice(buf, 0)
			r.consumeIn(len(buf))
			return nil
		}
		chunk := buf[:end]
		if !r.passEscaped && bytes.IndexByte(chunk, '\\') >= 0 {
			r.passEscaped = true
		}
		r.passLen += int64(end)
		if r.passLen > 0 && !r.passEscaped {
			r.stage.stats.otherFormat.Add(1)
			r.stage.stats.otherBytes.Add(r.passLen)
		}
		r.emitSlice(chunk, 0)
		// Leave the closing `"` at unread()[0] (matching FindDataImages's `i = end`).
		r.consumeIn(end)
		r.state = streamStateScan
		if end > 0 {
			return nil
		}
		return r.stepScan()
	}
}

func (r *streamReader) stepPassEscaped() error {
	for {
		buf := r.unread()
		if len(buf) == 0 {
			if r.srcEOF {
				return r.srcErr
			}
			r.fillInBuf(streamReadChunkBytes)
			continue
		}
		end := bytes.IndexByte(buf, '"')
		if end < 0 {
			r.emitSlice(buf, 0)
			r.consumeIn(len(buf))
			return nil
		}
		r.emitSlice(buf[:end], 0)
		r.consumeIn(end)
		r.state = streamStateScan
		if end > 0 {
			return nil
		}
		return r.stepScan()
	}
}

func (r *streamReader) stepPassPNG() error {
	for {
		buf := r.unread()
		if len(buf) == 0 {
			if r.srcEOF {
				// Unterminated data URL: do not pin or count as seen.
				r.hasher = nil
				return r.srcErr
			}
			r.fillInBuf(streamReadChunkBytes)
			continue
		}
		end := bytes.IndexByte(buf, '"')
		chunk := buf
		if end >= 0 {
			chunk = buf[:end]
		}
		if !r.passEscaped {
			if bytes.IndexByte(chunk, '\\') >= 0 {
				r.passEscaped = true
				r.hasher = nil
			} else if len(chunk) > 0 && r.hasher != nil {
				_, _ = r.hasher.Write(chunk)
			}
		}
		r.passLen += int64(len(chunk))
		r.emitSlice(chunk, 0)
		if end < 0 {
			r.consumeIn(len(buf))
			return nil
		}

		// Closing `"` reached.
		r.consumeIn(end)
		if !r.passEscaped && r.passLen > 0 {
			if r.passLen < MinBase64Bytes {
				r.stage.stats.small.Add(1)
			} else if r.hasher != nil {
				r.stage.stats.seen.Add(1)
				r.stage.stats.seenBytes.Add(r.passLen)
				var key [32]byte
				r.hasher.Sum(key[:0])
				r.finishPassPNG(key, int(r.passLen), r.passReason)
			}
		}
		r.hasher = nil
		r.state = streamStateScan
		if end > 0 {
			return nil
		}
		return r.stepScan()
	}
}

func (r *streamReader) finishPassPNG(key [32]byte, n int, reason passPNGReason) {
	s := r.stage
	s.mu.Lock()
	res, ok := s.cache.Get(key)
	if !ok {
		switch {
		case reason == passReasonIHDR:
			s.stats.tooLarge.Add(1)
			s.settlePNGLocked(key, n)
		case s.mode == ModeWebP:
			s.stats.shed.Add(1)
			s.settlePNGLocked(key, n)
		default:
			s.stats.busy.Add(1)
			s.settlePNGLocked(key, n)
		}
	}
	s.mu.Unlock()
	if ok {
		s.stats.known.Add(1)
		s.stats.knownBytes.Add(int64(n))
		s.stats.knownWebp.Add(int64(res.Size))
	}
}

func (s *Stage) isIHDRTooLarge(b64 []byte) bool {
	w, h, err := pngHeaderSize(b64)
	if err != nil {
		return false
	}
	if w > webpMaxSide || h > webpMaxSide || w*h > imageMaxPixels {
		return true
	}
	return imageDecodeEstimate(b64) > s.decodeBudget.limit
}

func (r *streamReader) transitionSpoolToPassPNG(reason passPNGReason) {
	h := sha256.New()
	if len(r.spool) > 0 {
		_, _ = h.Write(r.spool)
	}
	r.hasher = h
	r.passLen = int64(len(r.spool))
	r.passEscaped = false
	r.passReason = reason

	r.emitSlice(pngDataURLPrefix, 0)
	r.emitSpool()
	r.state = streamStatePassPNG
}

func (r *streamReader) stepSpoolPNG() error {
	for {
		buf := r.unread()
		if len(buf) == 0 {
			if r.srcEOF {
				// Unterminated PNG data URL: emit prefix + spooled bytes untouched.
				r.emitSlice(pngDataURLPrefix, 0)
				r.emitSpool()
				return r.srcErr
			}
			r.fillInBuf(streamReadChunkBytes)
			continue
		}

		end := bytes.IndexByte(buf, '"')
		chunk := buf
		if end >= 0 {
			chunk = buf[:end]
		}

		// Layer 1: JSON escape `\` check (FindDataImages skips escaped payloads).
		if bytes.IndexByte(chunk, '\\') >= 0 {
			r.emitSlice(pngDataURLPrefix, 0)
			r.emitSpool()
			r.emitSlice(chunk, 0)
			if end >= 0 {
				r.consumeIn(end)
				r.state = streamStateScan
			} else {
				r.consumeIn(len(buf))
				r.state = streamStatePassEscaped
			}
			return nil
		}

		// Layer 3: Per-image spool cap + optional budget grow hook.
		if len(chunk) > 0 {
			if !r.acquireBudget(int64(len(chunk))) {
				// Drain spooled bytes immediately and stream remainder with incremental SHA-256.
				// Leave buf unconsumed so stepPassPNG processes it right after outQueue drains.
				r.transitionSpoolToPassPNG(passReasonSpoolLimit)
				return nil
			}
			r.spool = append(r.spool, chunk...)
			r.spoolBudget += int64(len(chunk))
		}

		if end >= 0 {
			r.consumeIn(end)
		} else {
			r.consumeIn(len(buf))
		}

		// Layer 2: Early IHDR check once we have the first 64 base64 bytes.
		if !r.ihdrChecked && len(r.spool) >= streamIHDRCheckBytes {
			r.ihdrChecked = true
			if r.stage.isIHDRTooLarge(r.spool) {
				if end >= 0 {
					// Already complete in spool; settle directly.
					if len(r.spool) < MinBase64Bytes {
						r.stage.stats.small.Add(1)
					} else {
						r.stage.stats.seen.Add(1)
						r.stage.stats.seenBytes.Add(int64(len(r.spool)))
						key := sha256.Sum256(r.spool)
						r.finishPassPNG(key, len(r.spool), passReasonIHDR)
					}
					r.emitSlice(pngDataURLPrefix, 0)
					r.emitSpool()
					r.state = streamStateScan
					return nil
				}
				r.transitionSpoolToPassPNG(passReasonIHDR)
				return nil
			}
		}

		if end >= 0 {
			return r.handleCompleteSpooledPNG()
		}
	}
}

func (r *streamReader) handleCompleteSpooledPNG() error {
	s := r.stage
	b64 := r.spool

	// Empty payload `"data:image/png;base64,"`: not a DataImage.
	if len(b64) == 0 {
		r.emitSlice(pngDataURLPrefix, 0)
		r.releaseSpool()
		r.state = streamStateScan
		return nil
	}

	// Small icons/thumbnails (< MinBase64Bytes): pass through untouched.
	if len(b64) < MinBase64Bytes {
		s.stats.small.Add(1)
		r.emitSlice(pngDataURLPrefix, 0)
		r.emitSpool()
		r.state = streamStateScan
		return nil
	}

	s.stats.seen.Add(1)
	s.stats.seenBytes.Add(int64(len(b64)))
	key := sha256.Sum256(b64)

	if s.mode == ModeShadow {
		s.mu.Lock()
		res, ok := s.cache.Get(key)
		if !ok && s.pending[key] == nil && !s.settleTooLargeLocked(key, b64) && s.enqueueLocked(key, b64, imagePixels(b64)) == nil {
			s.stats.busy.Add(1)
		}
		s.mu.Unlock()
		if ok {
			s.countKnown(b64, res)
		}
		r.emitSlice(pngDataURLPrefix, 0)
		r.emitSpool()
		r.state = streamStateScan
		return nil
	}

	// ModeWebP fast-path: cache hit (0ms even when remWait <= 0), tooLarge, or remWait exhausted.
	s.mu.Lock()
	if res, ok := s.cache.Get(key); ok {
		s.mu.Unlock()
		s.countKnown(b64, res)
		r.emitResolvedPNG(b64, res)
		r.state = streamStateScan
		return nil
	}
	if s.settleTooLargeLocked(key, b64) {
		s.mu.Unlock()
		s.countKnown(b64, ImageResult{Size: len(b64)})
		r.emitSlice(pngDataURLPrefix, 0)
		r.emitSpool()
		r.state = streamStateScan
		return nil
	}
	if r.remWait <= 0 {
		if s.pending[key] == nil {
			s.stats.shed.Add(1)
			s.settlePNGLocked(key, len(b64))
			s.mu.Unlock()
			s.countKnown(b64, ImageResult{Size: len(b64)})
		} else {
			s.mu.Unlock()
		}
		r.emitSlice(pngDataURLPrefix, 0)
		r.emitSpool()
		r.state = streamStateScan
		return nil
	}
	s.mu.Unlock()

	// Cache miss with remWait > 0: fill up to the 1 MiB lookahead window so any
	// additional complete PNGs inside the window are enqueued concurrently.
	return r.processBatchWithLookahead(key)
}

func (r *streamReader) emitResolvedPNG(b64 []byte, res ImageResult) {
	s := r.stage
	if res.WebP != nil {
		r.emitSlice(webpDataURLPrefix, 0)
		r.emitSlice(res.WebP, 0)
		s.stats.replaced.Add(1)
		s.stats.replacedBytes.Add(int64(len(b64)))
		s.stats.replacedWebp.Add(int64(len(res.WebP)))
		r.releaseSpool()
		return
	}
	r.emitSlice(pngDataURLPrefix, 0)
	r.emitSpool()
}

func (r *streamReader) processBatchWithLookahead(firstKey [32]byte) error {
	s := r.stage
	firstB64 := r.spool

	// Fill up to streamLookaheadBytes (1 MiB) into r.inBuf.
	// Note: outQueue is guaranteed empty here, so fillInBuf may safely compact inBuf.
	lookaheadLimit := min(streamLookaheadBytes, r.maxSpoolBytes)
	for len(r.unread()) < lookaheadLimit && !r.srcEOF {
		want := lookaheadLimit - len(r.unread())
		if !r.fillInBuf(want) {
			break
		}
	}

	// Scan the unread lookahead window for additional complete data URLs.
	// r.unread()[0] is the closing `"` of firstB64, matching FindDataImages's `i = end`.
	window := r.unread()
	found := FindDataImages(window)
	var batchEnd int
	var batchBuf []byte
	var batchPNGs []DataImage
	if len(found) > 0 {
		batchEnd = found[len(found)-1].End
		batchBuf = window[:batchEnd]
		for _, img := range found {
			b64 := batchBuf[img.Start:img.End]
			switch {
			case img.Mime != "png":
				s.stats.otherFormat.Add(1)
				s.stats.otherBytes.Add(int64(len(b64)))
			case len(b64) < MinBase64Bytes:
				s.stats.small.Add(1)
			default:
				s.stats.seen.Add(1)
				s.stats.seenBytes.Add(int64(len(b64)))
				batchPNGs = append(batchPNGs, img)
			}
		}
	}

	waitStart := time.Now()
	deadline := waitStart.Add(r.remWait)

	keys := make([][32]byte, len(batchPNGs))
	results := make(map[[32]byte]ImageResult, 1+len(batchPNGs))
	waiting := make(map[[32]byte]*imageJob)

	s.mu.Lock()
	submitLocked := func(key [32]byte, b64 []byte) {
		if _, ok := results[key]; ok {
			return
		}
		if waiting[key] != nil {
			return
		}
		if res, ok := s.cache.Get(key); ok {
			results[key] = res
			return
		}
		if job := s.pending[key]; job != nil {
			waiting[key] = job
			return
		}
		if s.isIHDRTooLarge(b64) {
			s.stats.tooLarge.Add(1)
			s.settlePNGLocked(key, len(b64))
			results[key] = ImageResult{Size: len(b64)}
			return
		}
		if s.settleTooLargeLocked(key, b64) {
			results[key] = ImageResult{Size: len(b64)}
			return
		}
		pixels := imagePixels(b64)
		var job *imageJob
		if s.finishesInTimeLocked(pixels, time.Until(deadline)) {
			job = s.enqueueLocked(key, b64, pixels)
		}
		if job == nil {
			s.stats.shed.Add(1)
			s.settlePNGLocked(key, len(b64))
			results[key] = ImageResult{Size: len(b64)}
			return
		}
		waiting[key] = job
	}

	submitLocked(firstKey, firstB64)
	for i, img := range batchPNGs {
		b64 := batchBuf[img.Start:img.End]
		k := sha256.Sum256(b64)
		keys[i] = k
		submitLocked(k, b64)
	}
	s.mu.Unlock()

	if len(waiting) > 0 {
		s.awaitJobs(r.ctx, waiting, deadline)
		elapsed := time.Since(waitStart)
		r.remWait -= elapsed
		if r.remWait < 0 {
			r.remWait = 0
		}
		waited := int64(elapsed)
		s.stats.waits.Add(1)
		s.stats.waitNanos.Add(waited)
		for {
			prev := s.stats.waitMaxNanos.Load()
			if waited <= prev || s.stats.waitMaxNanos.CompareAndSwap(prev, waited) {
				break
			}
		}

		s.mu.Lock()
		for key, job := range waiting {
			if res, ok := s.cache.Get(key); ok {
				results[key] = res
				continue
			}
			if r.ctx.Err() != nil {
				continue
			}
			if !job.cancelled {
				s.cancelLocked(job)
				s.stats.late.Add(1)
				s.settlePNGLocked(key, len(job.b64))
			}
		}
		s.mu.Unlock()
	}

	// Emit firstB64.
	if res, ok := results[firstKey]; ok {
		s.countKnown(firstB64, res)
		r.emitResolvedPNG(firstB64, res)
	} else {
		r.emitSlice(pngDataURLPrefix, 0)
		r.emitSpool()
	}

	// Emit spliced lookahead batch (if any).
	if batchEnd > 0 {
		spliced := s.splice(batchBuf, batchPNGs, keys, results)
		r.emitSlice(spliced, 0)
		r.consumeIn(batchEnd)
	}

	r.state = streamStateScan
	return nil
}
