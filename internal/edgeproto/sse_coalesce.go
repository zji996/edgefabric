package edgeproto

import (
	"errors"
	"io"
	"sync"
	"time"
)

const (
	DefaultSSEMaxDelay = 3 * time.Millisecond
	DefaultSSEMaxBytes = 4 * 1024 // 4 KiB
)

var (
	ErrCoalescerClosed = errors.New("edgeproto: sse coalescer closed")
)

// SSECoalescer micro-batches downstream SSE token writes to reduce packet-per-second
// (PPS) mirroring while preserving 0ms TTFB on the very first write (§3 item 4).
//
// Behavior:
//   - First non-empty Write: written and flushed immediately with 0ms delay.
//   - Subsequent Writes: buffered until len(buf) >= maxBytes or maxDelay elapses,
//     then written in a single underlying Write + Flush.
//   - If maxDelay <= 0, coalescing is disabled and every Write flushes immediately.
type SSECoalescer struct {
	w        io.Writer
	flushFn  func()
	maxDelay time.Duration
	maxBytes int

	mu           sync.Mutex
	buf          []byte
	firstFlushed bool
	closed       bool
	timer        *time.Timer
	timerGen     uint64
	asyncErr     error
}

// NewSSECoalescer creates an SSECoalescer wrapping w. If w implements Flush()
// (e.g., http.Flusher) or Flush() error, it is invoked after every flush.
// Pass maxDelay < 0 to use DefaultSSEMaxDelay (3ms); maxDelay == 0 disables
// micro-batching (immediate pass-through). Pass maxBytes <= 0 for DefaultSSEMaxBytes (4 KiB).
func NewSSECoalescer(w io.Writer, maxDelay time.Duration, maxBytes int) *SSECoalescer {
	var flushFn func()
	if f, ok := w.(interface{ Flush() }); ok {
		flushFn = f.Flush
	} else if f, ok := w.(interface{ Flush() error }); ok {
		flushFn = func() { _ = f.Flush() }
	}
	return NewSSECoalescerWithFlusher(w, flushFn, maxDelay, maxBytes)
}

// NewSSECoalescerWithFlusher creates an SSECoalescer with an explicit flush callback.
func NewSSECoalescerWithFlusher(w io.Writer, flush func(), maxDelay time.Duration, maxBytes int) *SSECoalescer {
	if maxDelay < 0 {
		maxDelay = DefaultSSEMaxDelay
	}
	if maxBytes <= 0 {
		maxBytes = DefaultSSEMaxBytes
	}
	return &SSECoalescer{
		w:        w,
		flushFn:  flush,
		maxDelay: maxDelay,
		maxBytes: maxBytes,
		buf:      make([]byte, 0, maxBytes),
	}
}

// Write appends p to the coalescer. The very first non-empty write bypasses
// buffering and flushes immediately (0ms TTFB).
func (c *SSECoalescer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return 0, ErrCoalescerClosed
	}
	if c.asyncErr != nil {
		return 0, c.asyncErr
	}

	// First packet or disabled coalescing: write & flush immediately (0ms delay).
	if !c.firstFlushed || c.maxDelay == 0 {
		if err := c.writeDirectLocked(p); err != nil {
			return 0, err
		}
		c.firstFlushed = true
		return len(p), nil
	}

	c.buf = append(c.buf, p...)
	if len(c.buf) >= c.maxBytes {
		if err := c.flushLocked(); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	if c.timer == nil {
		gen := c.timerGen
		c.timer = time.AfterFunc(c.maxDelay, func() {
			c.onTimer(gen)
		})
	}
	return len(p), nil
}

// Flush immediately writes any buffered bytes to the underlying writer and invokes flush.
func (c *SSECoalescer) Flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.asyncErr != nil {
		return c.asyncErr
	}
	return c.flushLocked()
}

// Close flushes any remaining buffered bytes, stops any pending timer, and
// prevents further writes. Safe to call multiple times.
func (c *SSECoalescer) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return c.asyncErr
	}
	c.closed = true
	c.stopTimerLocked()
	if c.asyncErr != nil {
		return c.asyncErr
	}
	return c.flushLocked()
}

func (c *SSECoalescer) onTimer(gen uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || gen != c.timerGen {
		return
	}
	c.timer = nil
	if len(c.buf) == 0 {
		return
	}
	if err := c.flushLocked(); err != nil && c.asyncErr == nil {
		c.asyncErr = err
	}
}

func (c *SSECoalescer) stopTimerLocked() {
	c.timerGen++
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
}

func (c *SSECoalescer) flushLocked() error {
	c.stopTimerLocked()
	if len(c.buf) == 0 {
		return nil
	}
	err := c.writeDirectLocked(c.buf)
	c.buf = c.buf[:0]
	return err
}

func (c *SSECoalescer) writeDirectLocked(p []byte) error {
	for len(p) > 0 {
		n, err := c.w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	if c.flushFn != nil {
		c.flushFn()
	}
	return nil
}
