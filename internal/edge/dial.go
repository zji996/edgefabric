package edge

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
)

const (
	dialQuotaBuckets = 60
	dialCopyBufSize  = 32 << 10
)

var errDialQuotaExceeded = errors.New("edge: dial sliding window quota exceeded")

// DialStats reports stealth Named TCP Dial metrics when DialPath and DialKeys are enabled.
type DialStats struct {
	ActiveConns      int64  `json:"active_conns"`
	TotalConns       uint64 `json:"total_conns"`
	BytesIn          uint64 `json:"bytes_in"`
	BytesOut         uint64 `json:"bytes_out"`
	WindowBytes      int64  `json:"window_bytes"`
	WindowQuotaBytes int64  `json:"window_quota_bytes"`
	RejectedMaxConns uint64 `json:"rejected_max_conns"`
	RejectedQuota    uint64 `json:"rejected_quota"`
	ClosedIdle       uint64 `json:"closed_idle"`
	ClosedQuota      uint64 `json:"closed_quota"`
}

func (e *Engine) dialEnabled() bool {
	return e.dialAuth != nil && e.dialGuard != nil && e.cfg.DialPath != ""
}

// serveDial handles stealth HTTPS Named TCP Dial requests on Config.DialPath.
// It is strictly isolated from EDG2 InflightBudget, NodeEncoderState, and WebP.
func (e *Engine) serveDial(w http.ResponseWriter, r *http.Request) {
	// 1. Stealth check: method and enablement.
	if r.Method != http.MethodPost || !e.dialEnabled() {
		http.NotFound(w, r)
		return
	}

	// 2. Domain-separated cryptographic verification ("DIAL\n" HMAC-SHA256).
	now := e.dialGuard.now()
	clientID, target, err := e.dialAuth.VerifyDial(r, now)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// 3. Edge-side allowlist check (silent 404 prevents route enumeration).
	if _, allowed := e.dialAllowed[target]; !allowed {
		http.NotFound(w, r)
		return
	}

	// 4. Draining check.
	if e.draining.Load() {
		http.Error(w, "edge draining", http.StatusServiceUnavailable)
		return
	}

	// 5. Concurrent connection cap.
	if !e.dialGuard.acquireConn() {
		http.Error(w, "dial max connections exceeded", http.StatusServiceUnavailable)
		return
	}
	defer e.dialGuard.releaseConn()

	// 6. Sliding-window quota pre-check.
	if ok, retryAfter := e.dialGuard.allowNewConn(e.dialGuard.now()); !ok {
		sec := int(math.Ceil(retryAfter.Seconds()))
		if sec < 1 {
			sec = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(sec))
		http.Error(w, "dial quota exceeded", http.StatusTooManyRequests)
		return
	}

	// 7. Resolve named TCP route and open stream with 0x00 connect ACK.
	binding, ok := e.registry.LookupTCP(target)
	if !ok {
		http.Error(w, "target route not found", http.StatusBadGateway)
		return
	}
	metaBytes, err := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Mode:     edgeproto.StreamModeTCP,
		Host:     target,
		RouteGen: binding.Gen,
	})
	if err != nil {
		http.Error(w, "encode stream meta failed", http.StatusBadGateway)
		return
	}
	openOpts := edgemux.OpenOptions{
		InitialWindow: dialStreamInitialWindow,
		Metadata:      metaBytes,
	}
	stream, _, err := e.openTCPStreamWithAck(r.Context(), binding.NodeID, target, openOpts)
	if err != nil {
		http.Error(w, "target dial failed", http.StatusBadGateway)
		return
	}
	defer stream.Close()

	// 8. All checks succeeded: switch to full-duplex streaming response.
	rc := http.NewResponseController(w)
	if err := rc.EnableFullDuplex(); err != nil {
		_ = stream.Reset(edgemux.ErrCodeCancel)
		http.Error(w, "full duplex required", http.StatusHTTPVersionNotSupported)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		_ = stream.Reset(edgemux.ErrCodeCancel)
		return
	}

	// 9. Track under tcpWG so SIGUSR2 Drain waits for active dial sessions.
	e.tcpWG.Add(1)
	defer e.tcpWG.Done()

	connCtx, connCancel := context.WithCancel(r.Context())
	defer connCancel()

	coalescer := newDialCoalescer(w, rc, e.cfg.DialCoalesceDelay, dialCoalesceFlushBytes, e.dialGuard.now)
	defer coalescer.Close()

	var lastActivity atomic.Int64
	lastActivity.Store(e.dialGuard.now().UnixNano())

	var abortOnce sync.Once
	abort := func(reason string) {
		abortOnce.Do(func() {
			switch reason {
			case "quota":
				e.dialGuard.closedQuota.Add(1)
				e.cfg.Logger.Warn("edge: dial connection aborted due to sliding window quota",
					"client_id", clientID, "target", target,
					"window_bytes", e.dialGuard.windowBytes(),
					"quota_bytes", e.cfg.DialQuotaBytes)
			case "idle":
				e.dialGuard.closedIdle.Add(1)
				e.cfg.Logger.Warn("edge: dial connection closed due to idle timeout",
					"client_id", clientID, "target", target,
					"idle_timeout", e.cfg.DialIdleTimeout)
			}
			connCancel()
			_ = stream.Reset(edgemux.ErrCodeCancel)
			_ = r.Body.Close()
		})
	}

	bridgeDone := make(chan struct{})
	var watcherWG sync.WaitGroup

	// Watch engine runCtx so Engine.Close() unblocks active dial sessions promptly.
	e.mu.Lock()
	runCtx := e.runCtx
	e.mu.Unlock()
	if runCtx != nil {
		watcherWG.Add(1)
		go func() {
			defer watcherWG.Done()
			select {
			case <-runCtx.Done():
				abort("shutdown")
			case <-r.Context().Done():
				abort("req_cancel")
			case <-bridgeDone:
			}
		}()
	} else {
		watcherWG.Add(1)
		go func() {
			defer watcherWG.Done()
			select {
			case <-r.Context().Done():
				abort("req_cancel")
			case <-bridgeDone:
			}
		}()
	}

	// Guardrail 3a: Idle timeout watcher.
	if idleTimeout := e.cfg.DialIdleTimeout; idleTimeout > 0 {
		watcherWG.Add(1)
		go func() {
			defer watcherWG.Done()
			timer := time.NewTimer(idleTimeout)
			defer timer.Stop()
			for {
				select {
				case <-bridgeDone:
					return
				case <-connCtx.Done():
					return
				case <-timer.C:
					last := time.Unix(0, lastActivity.Load())
					elapsed := e.dialGuard.now().Sub(last)
					if elapsed >= idleTimeout {
						abort("idle")
						return
					}
					rem := idleTimeout - elapsed
					if rem < time.Millisecond {
						rem = time.Millisecond
					}
					timer.Reset(rem)
				}
			}
		}()
	}

	var copyWG sync.WaitGroup
	copyWG.Add(2)

	// Uplink: client r.Body -> edgemux stream.
	go func() {
		defer copyWG.Done()
		buf := make([]byte, dialCopyBufSize)
		for {
			n, rerr := r.Body.Read(buf)
			if n > 0 {
				lastActivity.Store(e.dialGuard.now().UnixNano())
				if gerr := e.dialGuard.recordTransfer(connCtx, int64(n), true); gerr != nil {
					if errors.Is(gerr, errDialQuotaExceeded) {
						abort("quota")
					} else {
						abort("uplink_limit")
					}
					return
				}
				if _, werr := stream.Write(buf[:n]); werr != nil {
					abort("stream_write")
					return
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					// Half-close: propagate EOF to remote TCP peer without canceling downlink.
					_ = stream.CloseWrite()
					return
				}
				if connCtx.Err() == nil {
					abort("client_read")
				}
				return
			}
		}
	}()

	// Downlink: edgemux stream -> micro-batch coalescer -> http.ResponseWriter.
	go func() {
		defer copyWG.Done()
		buf := make([]byte, dialCopyBufSize)
		for {
			n, rerr := stream.ReadContext(connCtx, buf)
			if n > 0 {
				lastActivity.Store(e.dialGuard.now().UnixNano())
				if gerr := e.dialGuard.recordTransfer(connCtx, int64(n), false); gerr != nil {
					if errors.Is(gerr, errDialQuotaExceeded) {
						abort("quota")
					} else {
						abort("downlink_limit")
					}
					return
				}
				if _, werr := coalescer.Write(buf[:n]); werr != nil {
					abort("client_write")
					return
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					// Flush all buffered downlink bytes before ending the response.
					_ = coalescer.Close()
					// Unblock uplink r.Body.Read if client is waiting for response EOF.
					_ = r.Body.Close()
					return
				}
				if connCtx.Err() == nil {
					abort("stream_read")
				}
				return
			}
		}
	}()

	copyWG.Wait()
	close(bridgeDone)
	watcherWG.Wait()
	_ = coalescer.Close()
}

// dialGuard enforces concurrency cap, token-bucket rate limit, and sliding-window quota.
type dialGuard struct {
	maxConns      int64
	limiter       *dialTokenBucket
	quota         *dialQuotaWindow
	idleTimeout   time.Duration
	coalesceDelay time.Duration
	nowFn         func() time.Time

	activeConns      atomic.Int64
	totalConns       atomic.Uint64
	bytesIn          atomic.Uint64
	bytesOut         atomic.Uint64
	rejectedMaxConns atomic.Uint64
	rejectedQuota    atomic.Uint64
	closedIdle       atomic.Uint64
	closedQuota      atomic.Uint64
}

func newDialGuard(cfg Config) *dialGuard {
	return newDialGuardWithClock(cfg, time.Now)
}

func newDialGuardWithClock(cfg Config, nowFn func() time.Time) *dialGuard {
	if nowFn == nil {
		nowFn = time.Now
	}
	var limiter *dialTokenBucket
	if cfg.DialRateLimitBytesPerSec > 0 {
		limiter = newDialTokenBucket(cfg.DialRateLimitBytesPerSec, cfg.DialBurstBytes, nowFn)
	}
	var quota *dialQuotaWindow
	if cfg.DialQuotaBytes > 0 {
		quota = newDialQuotaWindow(cfg.DialQuotaBytes, cfg.DialQuotaWindow)
	}
	return &dialGuard{
		maxConns:      int64(cfg.DialMaxConns),
		limiter:       limiter,
		quota:         quota,
		idleTimeout:   cfg.DialIdleTimeout,
		coalesceDelay: cfg.DialCoalesceDelay,
		nowFn:         nowFn,
	}
}

func (g *dialGuard) now() time.Time {
	return g.nowFn()
}

func (g *dialGuard) acquireConn() bool {
	if g.maxConns <= 0 {
		g.activeConns.Add(1)
		g.totalConns.Add(1)
		return true
	}
	for {
		cur := g.activeConns.Load()
		if cur >= g.maxConns {
			g.rejectedMaxConns.Add(1)
			return false
		}
		if g.activeConns.CompareAndSwap(cur, cur+1) {
			g.totalConns.Add(1)
			return true
		}
	}
}

func (g *dialGuard) releaseConn() {
	g.activeConns.Add(-1)
}

func (g *dialGuard) allowNewConn(now time.Time) (bool, time.Duration) {
	if g.quota == nil {
		return true, 0
	}
	ok, retryAfter := g.quota.allowNewConn(now)
	if !ok {
		g.rejectedQuota.Add(1)
	}
	return ok, retryAfter
}

func (g *dialGuard) recordTransfer(ctx context.Context, n int64, inbound bool) error {
	if n <= 0 {
		return nil
	}
	if inbound {
		g.bytesIn.Add(uint64(n))
	} else {
		g.bytesOut.Add(uint64(n))
	}
	if g.quota != nil && !g.quota.record(g.now(), n) {
		return errDialQuotaExceeded
	}
	if g.limiter != nil {
		return g.limiter.wait(ctx, n)
	}
	return nil
}

func (g *dialGuard) windowBytes() int64 {
	if g.quota == nil {
		return 0
	}
	return g.quota.used(g.now())
}

func (g *dialGuard) stats(now time.Time) DialStats {
	var winBytes, winQuota int64
	if g.quota != nil {
		winBytes = g.quota.used(now)
		winQuota = g.quota.limit
	}
	return DialStats{
		ActiveConns:      g.activeConns.Load(),
		TotalConns:       g.totalConns.Load(),
		BytesIn:          g.bytesIn.Load(),
		BytesOut:         g.bytesOut.Load(),
		WindowBytes:      winBytes,
		WindowQuotaBytes: winQuota,
		RejectedMaxConns: g.rejectedMaxConns.Load(),
		RejectedQuota:    g.rejectedQuota.Load(),
		ClosedIdle:       g.closedIdle.Load(),
		ClosedQuota:      g.closedQuota.Load(),
	}
}

// dialTokenBucket is a zero-dependency, context-aware token bucket rate limiter.
type dialTokenBucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
	nowFn  func() time.Time
}

func newDialTokenBucket(rateBytesPerSec, burstBytes int64, nowFn func() time.Time) *dialTokenBucket {
	if nowFn == nil {
		nowFn = time.Now
	}
	if burstBytes < 1 {
		burstBytes = 1
	}
	return &dialTokenBucket{
		rate:   float64(rateBytesPerSec),
		burst:  float64(burstBytes),
		tokens: float64(burstBytes),
		last:   nowFn(),
		nowFn:  nowFn,
	}
}

func (tb *dialTokenBucket) wait(ctx context.Context, n int64) error {
	if tb == nil || n <= 0 {
		return nil
	}
	maxChunk := int64(tb.burst)
	if maxChunk < 1 {
		maxChunk = 1
	}
	for remaining := n; remaining > 0; {
		chunk := remaining
		if chunk > maxChunk {
			chunk = maxChunk
		}
		if err := tb.waitChunk(ctx, float64(chunk)); err != nil {
			return err
		}
		remaining -= chunk
	}
	return nil
}

func (tb *dialTokenBucket) waitChunk(ctx context.Context, want float64) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	tb.mu.Lock()
	now := tb.nowFn()
	if elapsed := now.Sub(tb.last).Seconds(); elapsed > 0 {
		tb.tokens = min(tb.burst, tb.tokens+elapsed*tb.rate)
		tb.last = now
	}
	if tb.tokens >= want {
		tb.tokens -= want
		tb.mu.Unlock()
		return nil
	}
	tb.tokens -= want
	deficit := -tb.tokens
	waitDur := time.Duration(deficit / tb.rate * float64(time.Second))
	if waitDur < time.Microsecond {
		waitDur = time.Microsecond
	}
	tb.mu.Unlock()

	timer := time.NewTimer(waitDur)
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		tb.mu.Lock()
		tb.tokens = min(tb.burst, tb.tokens+want)
		tb.mu.Unlock()
		return ctx.Err()
	}
}

// dialQuotaWindow tracks aggregate bytes in a fixed 60-bucket ring sliding window in O(1).
type dialQuotaWindow struct {
	mu          sync.Mutex
	limit       int64
	window      time.Duration
	bucketDur   time.Duration
	buckets     [dialQuotaBuckets]int64
	headIdx     int64
	total       int64
	initialized bool
}

func newDialQuotaWindow(limitBytes int64, window time.Duration) *dialQuotaWindow {
	if window <= 0 {
		window = DefaultDialQuotaWindow
	}
	bucketDur := window / dialQuotaBuckets
	if bucketDur <= 0 {
		bucketDur = time.Millisecond
	}
	return &dialQuotaWindow{
		limit:     limitBytes,
		window:    window,
		bucketDur: bucketDur,
	}
}

func (q *dialQuotaWindow) advanceLocked(now time.Time) {
	idx := now.UnixNano() / q.bucketDur.Nanoseconds()
	if !q.initialized {
		q.headIdx = idx
		q.initialized = true
		return
	}
	diff := idx - q.headIdx
	if diff <= 0 {
		return
	}
	if diff >= dialQuotaBuckets {
		clear(q.buckets[:])
		q.total = 0
		q.headIdx = idx
		return
	}
	for step := int64(1); step <= diff; step++ {
		slot := int((q.headIdx + step) % dialQuotaBuckets)
		if slot < 0 {
			slot += dialQuotaBuckets
		}
		q.total -= q.buckets[slot]
		q.buckets[slot] = 0
	}
	q.headIdx = idx
}

func (q *dialQuotaWindow) allowNewConn(now time.Time) (bool, time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.advanceLocked(now)
	if q.total < q.limit {
		return true, 0
	}
	var freed int64
	for age := int64(0); age < dialQuotaBuckets; age++ {
		bIdx := q.headIdx - dialQuotaBuckets + 1 + age
		slot := int(bIdx % dialQuotaBuckets)
		if slot < 0 {
			slot += dialQuotaBuckets
		}
		freed += q.buckets[slot]
		if q.total-freed < q.limit {
			return false, time.Duration(age+1) * q.bucketDur
		}
	}
	return false, q.window
}

func (q *dialQuotaWindow) record(now time.Time, n int64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.advanceLocked(now)
	slot := int(q.headIdx % dialQuotaBuckets)
	if slot < 0 {
		slot += dialQuotaBuckets
	}
	q.buckets[slot] += n
	q.total += n
	return q.total <= q.limit
}

func (q *dialQuotaWindow) used(now time.Time) int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.advanceLocked(now)
	return q.total
}

// dialFlusher abstracts *http.ResponseController for unit testing.
type dialFlusher interface {
	Flush() error
}

// dialCoalescer implements 0ms first-packet-after-idle flush and 3ms / 4KiB
// micro-batch coalescing for downlink writes to http.ResponseWriter.
// Close() synchronously stops any pending timer and flushes all residual bytes
// before returning, guaranteeing the underlying ResponseWriter is never touched
// after the HTTP handler exits.
type dialCoalescer struct {
	w          io.Writer
	flusher    dialFlusher
	delay      time.Duration
	flushBytes int
	nowFn      func() time.Time

	mu        sync.Mutex
	buf       []byte
	lastFlush time.Time
	timer     *time.Timer
	closed    bool
	err       error
}

func newDialCoalescer(w io.Writer, flusher dialFlusher, delay time.Duration, flushBytes int, nowFn func() time.Time) *dialCoalescer {
	if flushBytes <= 0 {
		flushBytes = dialCoalesceFlushBytes
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &dialCoalescer{
		w:          w,
		flusher:    flusher,
		delay:      delay,
		flushBytes: flushBytes,
		nowFn:      nowFn,
	}
}

func (c *dialCoalescer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.delay <= 0 {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closed {
			return 0, net.ErrClosed
		}
		if c.err != nil {
			return 0, c.err
		}
		n, err := c.w.Write(p)
		if err != nil {
			c.err = err
			return n, err
		}
		if c.flusher != nil {
			if ferr := c.flusher.Flush(); ferr != nil {
				c.err = ferr
				return n, ferr
			}
		}
		return n, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return 0, c.err
	}
	if c.closed {
		return 0, net.ErrClosed
	}

	now := c.nowFn()
	idleFirst := len(c.buf) == 0 && (c.lastFlush.IsZero() || now.Sub(c.lastFlush) >= c.delay)
	c.buf = append(c.buf, p...)
	if idleFirst || len(c.buf) >= c.flushBytes {
		if err := c.flushLocked(now); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	if c.timer == nil {
		c.timer = time.AfterFunc(c.delay, c.onTimer)
	}
	return len(p), nil
}

func (c *dialCoalescer) onTimer() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.timer = nil
	if len(c.buf) == 0 {
		return
	}
	_ = c.flushLocked(c.nowFn())
}

func (c *dialCoalescer) flushLocked(now time.Time) error {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if len(c.buf) == 0 {
		return c.err
	}
	_, err := c.w.Write(c.buf)
	c.buf = c.buf[:0]
	if err != nil {
		c.err = err
		return err
	}
	if c.flusher != nil {
		if ferr := c.flusher.Flush(); ferr != nil {
			c.err = ferr
			return ferr
		}
	}
	c.lastFlush = now
	return nil
}

func (c *dialCoalescer) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return c.err
	}
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	var err error
	if len(c.buf) > 0 && c.err == nil {
		err = c.flushLocked(c.nowFn())
	} else {
		err = c.err
	}
	c.closed = true
	return err
}
