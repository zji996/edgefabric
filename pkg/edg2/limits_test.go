package edg2

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func heapAfter(fill func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fill()
	runtime.GC()
	runtime.ReadMemStats(&after)
	if after.HeapAlloc < before.HeapAlloc {
		return 0
	}
	return after.HeapAlloc - before.HeapAlloc
}

// A decoder cache costs <= 1.25x its capacity, and an encoder index costs <= 0.125x
// even in the all-MinChunk worst case.
func TestCacheMemoryMatchesFlagHelp(t *testing.T) {
	const capacity = 64 << 20
	body := append([]byte(image(capacity)), prose(capacity/2)...)
	pieces := Chunk(body)
	small := capacity / MinChunk
	for _, c := range []struct {
		name   string
		limit  float64
		values bool
		size   func(i int) int
	}{
		{"cache", 1.25, true, func(i int) int { return len(pieces[i%len(pieces)]) }},
		{"cache-min-chunks", 1.25, true, func(int) int { return MinChunk }},
		{"index-min-chunks", 0.125, false, func(int) int { return MinChunk }},
	} {
		var keep *LRU
		used := heapAfter(func() {
			keep = NewLRU(capacity)
			for i := 0; i < 2*small; i++ {
				n := c.size(i)
				var v []byte
				if c.values {
					v = make([]byte, n)
				}
				var d Key16
				d[0], d[1], d[2], d[3] = byte(i), byte(i>>8), byte(i>>16), byte(i>>24)
				keep.Put(d, n, v)
			}
		})
		ratio := float64(used) / capacity
		t.Logf("%s: %.3fx of capacity", c.name, ratio)
		if ratio > c.limit {
			t.Errorf("%s: heap %.3fx of capacity, want <= %.2fx", c.name, ratio, c.limit)
		}
		runtime.KeepAlive(keep)
	}
}

func TestPreferOOMKillOnlyRaises(t *testing.T) {
	const path = "/proc/self/oom_score_adj"
	cur, err := os.ReadFile(path)
	if err != nil {
		t.Skip(err)
	}
	curVal, err := strconv.Atoi(strings.TrimSpace(string(cur)))
	if err != nil {
		t.Skipf("unexpected oom_score_adj value %q: %v", string(cur), err)
	}
	target := 300
	if curVal >= target {
		target = curVal + 100
	}
	if target > 1000 {
		t.Skipf("current oom_score_adj %d too high to raise further", curVal)
	}
	want := fmt.Sprintf("%d\n", target)
	t.Cleanup(func() { os.WriteFile(path, cur, 0) })
	if err := PreferOOMKill(target); err != nil {
		t.Skipf("cannot raise oom_score_adj in this environment: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != want {
		t.Fatalf("oom_score_adj %q, want %q", got, want)
	}
	if err := PreferOOMKill(target - 100); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != want {
		t.Fatalf("lowered to %q, want %q", got, want)
	}
}

func TestBudgetWaitsForRelease(t *testing.T) {
	b := NewInflightBudget(10)
	first := b.Take(8)
	go func() {
		time.Sleep(50 * time.Millisecond)
		first.Shrink(2)
	}()
	start := time.Now()
	second := b.TakeWithin(context.Background(), 8, time.Second)
	if second == nil {
		t.Fatal("no share after the first shrank")
	}
	if waited := time.Since(start); waited < 40*time.Millisecond {
		t.Fatalf("got a share after %v, before any release", waited)
	}
	if b.TakeWithin(context.Background(), 8, 30*time.Millisecond) != nil {
		t.Fatal("got a share over the limit")
	}
	if b.TakeWithin(context.Background(), 11, time.Hour) != nil {
		t.Fatal("waited for a share larger than the limit")
	}
	first.Free()
	second.Free()
	if b.Used() != 0 {
		t.Fatalf("budget leaked %d", b.Used())
	}
}

func TestBudgetCanFitAndContextCancel(t *testing.T) {
	b := NewInflightBudget(100)
	if !b.CanFit(100) || b.CanFit(101) {
		t.Fatal("CanFit boundary check failed")
	}
	s := b.Take(90)
	defer s.Free()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if got := b.TakeWithin(ctx, 50, time.Hour); got != nil {
		t.Fatal("expected nil on context cancellation")
	}
}

func TestAlignIndexBytes(t *testing.T) {
	if got := AlignIndexBytes(1000, 1000); got != 900 {
		t.Fatalf("AlignIndexBytes(1000, 1000) = %d, want 900", got)
	}
	if got := AlignIndexBytes(500, 1000); got != 500 {
		t.Fatalf("AlignIndexBytes(500, 1000) = %d, want 500", got)
	}
	if got := AlignIndexBytes(0, 1000); got != 900 {
		t.Fatalf("AlignIndexBytes(0, 1000) = %d, want 900", got)
	}
}
