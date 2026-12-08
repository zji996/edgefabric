package edgeproto

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type recordingWriter struct {
	mu          sync.Mutex
	buf         bytes.Buffer
	writeCount  int
	flushCount  int
	writeTimes  []time.Time
	firstNotify chan time.Time
}

func newRecordingWriter() *recordingWriter {
	return &recordingWriter{
		firstNotify: make(chan time.Time, 1),
	}
}

func (w *recordingWriter) Write(p []byte) (int, error) {
	now := time.Now()
	w.mu.Lock()
	w.writeCount++
	w.writeTimes = append(w.writeTimes, now)
	n, err := w.buf.Write(p)
	isFirst := w.writeCount == 1
	w.mu.Unlock()
	if isFirst {
		select {
		case w.firstNotify <- now:
		default:
		}
	}
	return n, err
}

func (w *recordingWriter) Flush() {
	w.mu.Lock()
	w.flushCount++
	w.mu.Unlock()
}

func (w *recordingWriter) stats() (writes, flushes int, data []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	cp := make([]byte, w.buf.Len())
	copy(cp, w.buf.Bytes())
	return w.writeCount, w.flushCount, cp
}

func TestSSECoalescerFirstPacketImmediateTTFB(t *testing.T) {
	rw := newRecordingWriter()
	// Use a long maxDelay (200ms) so any unintended buffering on the first packet would clearly fail.
	c := NewSSECoalescer(rw, 200*time.Millisecond, 4096)
	defer c.Close()

	start := time.Now()
	first := []byte("data: {\"token\":\"hi\"}\n\n")
	if _, err := c.Write(first); err != nil {
		t.Fatalf("first Write: %v", err)
	}

	select {
	case arrival := <-rw.firstNotify:
		if latency := arrival.Sub(start); latency >= 5*time.Millisecond {
			t.Fatalf("first packet delayed by %v (want immediate <1ms)", latency)
		}
	case <-time.After(50 * time.Millisecond):
		t.Fatalf("first packet did not flush immediately")
	}

	writes, flushes, data := rw.stats()
	if writes != 1 || flushes != 1 || !bytes.Equal(data, first) {
		t.Fatalf("unexpected first-packet state: writes=%d flushes=%d data=%q", writes, flushes, data)
	}
}

func TestSSECoalescerMicroBatchRatioAndTailIntegrity(t *testing.T) {
	rw := newRecordingWriter()
	c := NewSSECoalescer(rw, 10*time.Millisecond, 4096)

	var expected bytes.Buffer
	first := []byte("data: first-token\n\n")
	expected.Write(first)
	if _, err := c.Write(first); err != nil {
		t.Fatalf("first write: %v", err)
	}

	// Write 100 small 20-byte tokens rapidly (2000 bytes total < 4 KiB).
	const tokenCount = 100
	for i := 0; i < tokenCount; i++ {
		tok := []byte(fmt.Sprintf("data: tok-%06d\n\n\n", i)) // 19-20 bytes
		if len(tok) < 20 {
			tok = append(tok, 'x')
		}
		tok = tok[:20]
		expected.Write(tok)
		if _, err := c.Write(tok); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}

	// Close must flush the buffered tail without data loss.
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	writes, flushes, got := rw.stats()
	if !bytes.Equal(got, expected.Bytes()) {
		t.Fatalf("output mismatch: got %d bytes, want %d bytes", len(got), expected.Len())
	}
	// 101 input writes should coalesce into <= 20 underlying writes (>= 5x ratio; typically 2 writes!).
	maxAllowedWrites := (tokenCount + 1) / 5
	if writes > maxAllowedWrites {
		t.Fatalf("insufficient coalescing: %d underlying writes for %d writes (want <= %d, >=5x)",
			writes, tokenCount+1, maxAllowedWrites)
	}
	if flushes != writes {
		t.Fatalf("flush count %d != write count %d", flushes, writes)
	}

	// Writing after Close returns ErrCoalescerClosed.
	if _, err := c.Write([]byte("after-close")); !errors.Is(err, ErrCoalescerClosed) {
		t.Fatalf("write after Close got %v, want ErrCoalescerClosed", err)
	}
}

func TestSSECoalescerMaxBytesAndTimerFlush(t *testing.T) {
	rw := newRecordingWriter()
	c := NewSSECoalescer(rw, 15*time.Millisecond, 64)
	defer c.Close()

	// First write flushes immediately (write #1).
	_, _ = c.Write([]byte("head"))

	// Write 64 bytes -> triggers maxBytes flush immediately (write #2).
	chunk := bytes.Repeat([]byte("a"), 64)
	_, _ = c.Write(chunk)
	writes, _, _ := rw.stats()
	if writes != 2 {
		t.Fatalf("expected immediate maxBytes flush (writes=2), got %d", writes)
	}

	// Write small tail (10 bytes) -> should flush via timer within ~15ms (write #3).
	_, _ = c.Write([]byte("0123456789"))
	deadline := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(deadline) {
		writes, _, _ = rw.stats()
		if writes >= 3 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if writes != 3 {
		t.Fatalf("timer flush did not fire: writes=%d, want 3", writes)
	}
}

func TestSSECoalescerConcurrentRace(t *testing.T) {
	rw := newRecordingWriter()
	c := NewSSECoalescer(rw, 3*time.Millisecond, 256)

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_, _ = c.Write([]byte("data: token-12345\n\n"))
				if i%17 == 0 {
					_ = c.Flush()
				}
			}
		}()
	}
	wg.Wait()
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, _, got := rw.stats()
	wantLen := 4 * 50 * len("data: token-12345\n\n")
	if len(got) != wantLen {
		t.Fatalf("lost bytes under concurrency: got %d, want %d", len(got), wantLen)
	}
}
