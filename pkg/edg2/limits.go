package edg2

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RequestOverhead is what an in-flight request holds besides its body and frame:
// compression writers and scratch buffers alone allocate ~0.3-0.8 MiB each.
const RequestOverhead = 2 << 20

// InflightBudget bounds the bytes held by requests being framed or rebuilt.
// A zero limit means unbounded.
type InflightBudget struct {
	limit int64
	used  atomic.Int64

	mu    sync.Mutex
	freed chan struct{} // closed on the next release while someone waits
}

// NewInflightBudget creates a hard inflight byte budget (0 = unlimited).
func NewInflightBudget(limit int64) *InflightBudget {
	return &InflightBudget{limit: limit}
}

// Limit returns the configured hard byte limit (0 = unlimited).
func (b *InflightBudget) Limit() int64 { return b.limit }

// Used returns the currently reserved bytes.
func (b *InflightBudget) Used() int64 { return b.used.Load() }

// CanFit reports whether a single request of n bytes can ever fit within the
// budget limit (for fast graceful-degradation decisions before waiting).
func (b *InflightBudget) CanFit(n int64) bool {
	if b.limit <= 0 {
		return true
	}
	return n <= b.limit
}

func (b *InflightBudget) reserve(n int64) bool {
	if b.limit <= 0 {
		return true
	}
	if n < 0 {
		return false
	}
	if b.used.Add(n) > b.limit {
		b.used.Add(-n)
		return false
	}
	return true
}

func (b *InflightBudget) release(n int64) {
	if b.limit <= 0 || n <= 0 {
		return
	}
	b.used.Add(-n)
	b.mu.Lock()
	if b.freed != nil {
		close(b.freed)
		b.freed = nil
	}
	b.mu.Unlock()
}

// Take reserves n bytes as a BudgetShare, or returns nil immediately when over the limit.
func (b *InflightBudget) Take(n int64) *BudgetShare {
	if !b.reserve(n) {
		return nil
	}
	return &BudgetShare{b: b, n: n}
}

// TakeWithin reserves n bytes, waiting up to wait for other shares to shrink or
// free. Returns nil immediately if n exceeds Limit(), if wait <= 0 and no room
// is available, or when wait/ctx expires.
func (b *InflightBudget) TakeWithin(ctx context.Context, n int64, wait time.Duration) *BudgetShare {
	if s := b.Take(n); s != nil || wait <= 0 || !b.CanFit(n) {
		return s
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		// Subscribe before retrying so a release in between is not missed.
		b.mu.Lock()
		if b.freed == nil {
			b.freed = make(chan struct{})
		}
		freed := b.freed
		b.mu.Unlock()
		if s := b.Take(n); s != nil {
			return s
		}
		select {
		case <-freed:
		case <-timer.C:
			return nil
		case <-ctx.Done():
			return nil
		}
	}
}

// BudgetShare is one request's portion of an InflightBudget. It shrinks as
// buffers become garbage; Free may be called any number of times safely.
type BudgetShare struct {
	mu sync.Mutex
	b  *InflightBudget
	n  int64
}

// Held returns the number of bytes currently held by this share.
func (s *BudgetShare) Held() int64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

// Shrink lowers the share's reservation to to (clamped at 0), returning the
// difference to the parent InflightBudget.
func (s *BudgetShare) Shrink(to int64) {
	if s == nil {
		return
	}
	if to < 0 {
		to = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if to < s.n {
		s.b.release(s.n - to)
		s.n = to
	}
}

// Free releases all remaining bytes held by this share. Safe to call repeatedly.
func (s *BudgetShare) Free() { s.Shrink(0) }

// Grow adds n bytes to the share, waiting up to wait for the budget. On false
// the share is unchanged.
func (s *BudgetShare) Grow(ctx context.Context, n int64, wait time.Duration) bool {
	if s == nil {
		return false
	}
	if n <= 0 {
		return true
	}
	extra := s.b.TakeWithin(ctx, n, wait)
	if extra == nil {
		return false
	}
	s.mu.Lock()
	s.n += extra.n
	s.mu.Unlock()
	return true
}

// MemoryLimits configures process-level memory guardrails and index/cache alignment.
type MemoryLimits struct {
	// MemLimitMiB sets Go's soft memory limit (debug.SetMemoryLimit) unless
	// the GOMEMLIMIT environment variable is already set.
	MemLimitMiB int64
	// OOMScoreAdj raises /proc/self/oom_score_adj (Linux) to at least this value.
	OOMScoreAdj int
}

// Apply enforces the configured memory limits on the current process.
func (m MemoryLimits) Apply() {
	SetMemoryLimit(m.MemLimitMiB)
	PreferOOMKill(m.OOMScoreAdj)
}

// SetMemoryLimit holds the heap near what the caches and budgets allow; with
// only GOGC a full cache lets it grow to twice its live size. GOMEMLIMIT env wins.
func SetMemoryLimit(mib int64) {
	if mib <= 0 || os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	debug.SetMemoryLimit(mib << 20)
}

// PreferOOMKill raises /proc/self/oom_score_adj so that, short of memory, the
// kernel kills this process before the proxy it serves. Raising needs no
// privilege; a higher score set by the service manager is kept.
func PreferOOMKill(score int) error {
	const path = "/proc/self/oom_score_adj"
	if score <= 0 {
		return nil
	}
	cur, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if n, err := strconv.Atoi(strings.TrimSpace(string(cur))); err == nil && n >= score {
		return nil
	}
	return os.WriteFile(path, []byte(strconv.Itoa(score)), 0)
}

// AlignIndexBytes enforces the §5.3 invariant: index_bytes <= 0.90 * cache_bytes,
// preventing the encoder index from outliving the decoder chunk cache and causing
// eviction-induced miss storms.
func AlignIndexBytes(indexBytes, cacheBytes int64) int64 {
	if cacheBytes <= 0 {
		return indexBytes
	}
	maxIndex := cacheBytes * 9 / 10
	if indexBytes <= 0 || indexBytes > maxIndex {
		return maxIndex
	}
	return indexBytes
}
