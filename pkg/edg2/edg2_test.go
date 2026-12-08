package edg2

import (
	"bytes"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// TestEDG2MultiTurnConversation verifies Turn 1 (build chunks) -> Turn 2 ('D',
// shorter than 'R'-only) -> Turn 3 ('M', far smaller than EDG1) -> Turn 4 (0 literals).
func TestEDG2MultiTurnConversation(t *testing.T) {
	enc := NewEncoderState(64<<20, DefaultRecipeBytes)
	dec := NewDecoderState(64<<20, DefaultRecipeBytes)
	opts := Options{ZstdWindow: EncodeEDG2Window, ZstdLevel: zstd.SpeedDefault}

	history := prose(2 << 20)
	turn1 := append(append([]byte(`{"turns":[`), history...), []byte(`]}`)...)
	turn2 := append(append([]byte(`{"turns":[`), history...), []byte(`,{"t":2}]}`)...)
	turn3 := append(append([]byte(`{"turns":[`), history...), []byte(`,{"t":2},{"t":3}]}`)...)

	turns := [][]byte{turn1, turn2, turn3, turn3}
	frames := make([][]byte, len(turns))
	for i, body := range turns {
		res, err := enc.EncodeFrame2(body, CompressAuto, opts)
		if err != nil {
			t.Fatalf("turn %d encode: %v", i+1, err)
		}
		out, err := dec.DecodeFrame2(res.Frame, len(body))
		if err != nil || out.HasMissing() || !bytes.Equal(out.Body, body) {
			t.Fatalf("turn %d decode: err=%v missing=%v", i+1, err, out)
		}
		res.Settle(true)
		frames[i] = res.Frame
	}

	tags1 := inspectEDG2Tags(t, frames[0])
	tags2 := inspectEDG2Tags(t, frames[1])
	tags3 := inspectEDG2Tags(t, frames[2])
	tags4 := inspectEDG2Tags(t, frames[3])
	if tags1.L == 0 || tags1.D != 0 || tags1.M != 0 {
		t.Fatalf("turn 1 tags = %+v, want L>0 D=0 M=0", tags1)
	}
	if tags2.D == 0 || tags2.M != 0 {
		t.Fatalf("turn 2 tags = %+v, want D>0 M=0", tags2)
	}
	if tags3.M == 0 {
		t.Fatalf("turn 3 tags = %+v, want M>0", tags3)
	}
	if tags4.M == 0 || tags4.L != 0 {
		t.Fatalf("turn 4 tags = %+v, want M>0 L=0", tags4)
	}

	// Verify Turn 2 'D' record encoding is strictly shorter than 'R'-only EDG2.
	knownD := NewIndexLRU(64 << 20)
	recD := NewIndexLRU(DefaultRecipeBytes)
	t1D, _ := EncodeFrame2(turn1, knownD, recD, CompressOff, Options{})
	t1D.Settle(true)
	t2WithD, _ := EncodeFrame2(turn2, knownD, recD, CompressOff, Options{})

	knownR := NewIndexLRU(64 << 20)
	t1R, _ := EncodeFrame2(turn1, knownR, nil, CompressOff, Options{})
	t1R.Settle(true)
	t2OnlyR, _ := EncodeFrame2(turn2, knownR, nil, CompressOff, Options{})
	if len(t2WithD.Frame) >= len(t2OnlyR.Frame) {
		t.Fatalf("turn 2 with 'D' (%d B) must be shorter than 'R'-only (%d B)", len(t2WithD.Frame), len(t2OnlyR.Frame))
	}

	// Compare Turn 3 & Turn 4 wire frame sizes against EDG1.
	edg1Known := NewIndexLRU(64 << 20)
	e1, _ := EncodeFrame1(turn1, edg1Known, CompressAuto)
	e1.Settle(true)
	e2, _ := EncodeFrame1(turn2, edg1Known, CompressAuto)
	e2.Settle(true)
	e3, _ := EncodeFrame1(turn3, edg1Known, CompressAuto)
	e3.Settle(true)
	e4, _ := EncodeFrame1(turn3, edg1Known, CompressAuto)

	if len(frames[2]) >= len(e3.Frame)/3 {
		t.Fatalf("turn 3 edg2 frame (%d B) not far smaller than edg1 (%d B)", len(frames[2]), len(e3.Frame))
	}
	if len(frames[3]) >= len(e4.Frame)/10 {
		t.Fatalf("turn 4 edg2 frame (%d B) not >=10x smaller than edg1 (%d B)", len(frames[3]), len(e4.Frame))
	}
}

// TestEDG2MacroRefreshesUnderlyingChunkLRU verifies that repeatedly hitting a
// recipe via 'M' refreshes every underlying chunk in cache so they are NOT
// evicted while new filler chunks churn through the cache.
func TestEDG2MacroRefreshesUnderlyingChunkLRU(t *testing.T) {
	const cacheCap = 512 << 10
	cache := NewChunkCache(cacheCap)
	decRecipes := NewRecipeLRU(DefaultRecipeBytes)
	known := NewIndexLRU(64 << 20)
	encRecipes := NewIndexLRU(DefaultRecipeBytes)
	opts := Options{ZstdWindow: FrontEDG2Window, ZstdLevel: zstd.SpeedFastest}

	early := prose(160 << 10)
	earlyPieces := Chunk(early)

	t1, err := EncodeFrame2(early, known, encRecipes, CompressAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	if dec, err := DecodeFrame2(t1.Frame, len(early), cache, decRecipes); err != nil || dec.HasMissing() || !bytes.Equal(dec.Body, early) {
		t.Fatalf("turn 1 decode: err=%v dec=%+v", err, dec)
	}
	t1.Settle(true)

	t2, err := EncodeFrame2(early, known, encRecipes, CompressAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	if t2.RecipesDefined == 0 {
		t.Fatalf("turn 2 defined 0 recipes for %d chunks", len(earlyPieces))
	}
	if dec, err := DecodeFrame2(t2.Frame, len(early), cache, decRecipes); err != nil || dec.HasMissing() || !bytes.Equal(dec.Body, early) {
		t.Fatalf("turn 2 decode: err=%v dec=%+v", err, dec)
	}
	t2.Settle(true)

	cold := []byte(image(80 << 10))
	coldFirstKey := Hash16(Chunk(cold)[0])
	tc, _ := EncodeFrame2(cold, known, encRecipes, CompressAuto, opts)
	if _, err := DecodeFrame2(tc.Frame, len(cold), cache, decRecipes); err != nil {
		t.Fatal(err)
	}
	tc.Settle(true)

	for round := 0; round < 12; round++ {
		filler := []byte(image(120 << 10))
		tf, err := EncodeFrame2(filler, known, encRecipes, CompressAuto, opts)
		if err != nil {
			t.Fatal(err)
		}
		if dec, err := DecodeFrame2(tf.Frame, len(filler), cache, decRecipes); err != nil || dec.HasMissing() || !bytes.Equal(dec.Body, filler) {
			t.Fatalf("filler round %d decode: err=%v dec=%+v", round, err, dec)
		}
		tf.Settle(true)

		tm, err := EncodeFrame2(early, known, encRecipes, CompressAuto, opts)
		if err != nil {
			t.Fatal(err)
		}
		if tm.RecipesUsed == 0 || tm.Literals != 0 {
			t.Fatalf("round %d: expected M hit with 0 literals, got used=%d lits=%d", round, tm.RecipesUsed, tm.Literals)
		}
		dec, err := DecodeFrame2(tm.Frame, len(early), cache, decRecipes)
		if err != nil || dec.HasMissing() || !bytes.Equal(dec.Body, early) {
			t.Fatalf("round %d: early M hit failed (evicted!): err=%v dec=%+v", round, err, dec)
		}
	}

	if _, ok := cache.Get(coldFirstKey); ok {
		t.Fatal("cold chunk was not evicted; test did not apply enough LRU pressure")
	}
	for i, p := range earlyPieces {
		if _, ok := cache.Get(Hash16(p)); !ok {
			t.Fatalf("early chunk %d was evicted despite continuous 'M' hits", i)
		}
	}
}

// TestEDG2ConflictRecoveryReframe2 tests both single-reframe recovery loops:
// (a) recipe-only eviction -> EDG2_MISSING 'M' -> Reframe2 sends only 'D' (0 literals);
// (b) single underlying chunk eviction -> EDG2_MISSING 'C'+'M' -> decoder evicts broken
// recipe -> Reframe2 sends only that 1 literal chunk.
func TestEDG2ConflictRecoveryReframe2(t *testing.T) {
	opts := Options{ZstdWindow: FrontEDG2Window, ZstdLevel: zstd.SpeedFastest}

	setupWarmM := func(t *testing.T) (*EncoderState, *DecoderState, []byte) {
		t.Helper()
		enc := NewEncoderState(64<<20, DefaultRecipeBytes)
		dec := NewDecoderState(64<<20, DefaultRecipeBytes)
		body := prose(600 << 10)
		for turn := 1; turn <= 3; turn++ {
			res, err := enc.EncodeFrame2(body, CompressAuto, opts)
			if err != nil {
				t.Fatal(err)
			}
			out, err := dec.DecodeFrame2(res.Frame, len(body))
			if err != nil || out.HasMissing() || !bytes.Equal(out.Body, body) {
				t.Fatalf("setup turn %d failed: err=%v out=%+v", turn, err, out)
			}
			res.Settle(true)
		}
		if entries, _ := dec.Recipes.Stats(); entries == 0 {
			t.Fatal("expected decoder recipes to be populated")
		}
		return enc, dec, body
	}

	t.Run("RecipeEvictedOnly", func(t *testing.T) {
		enc, dec, body := setupWarmM(t)
		dec.Recipes.Reset()

		first, err := enc.EncodeFrame2(body, CompressAuto, opts)
		if err != nil {
			t.Fatal(err)
		}
		out1, err := dec.DecodeFrame2(first.Frame, len(body))
		if err != nil {
			t.Fatal(err)
		}
		first.Settle(true)
		if len(out1.MissingChunks) != 0 || len(out1.MissingRecipes) == 0 {
			t.Fatalf("want M>0 C=0, got chunks=%d recipes=%d", len(out1.MissingChunks), len(out1.MissingRecipes))
		}

		// Round-trip MissingKeys wire encoding.
		wire := EncodeMissingKeys(out1.MissingKeys)
		parsed, err := DecodeMissingKeys(wire)
		if err != nil || len(parsed) != len(out1.MissingKeys) {
			t.Fatalf("DecodeMissingKeys: err=%v len=%d want %d", err, len(parsed), len(out1.MissingKeys))
		}

		reframed, err := enc.Reframe2(body, parsed, CompressAuto, opts)
		if err != nil {
			t.Fatal(err)
		}
		tags2 := inspectEDG2Tags(t, reframed.Frame)
		if tags2.L != 0 || tags2.D == 0 {
			t.Fatalf("reframed tags = %+v, want L=0 D>0", tags2)
		}
		out2, err := dec.DecodeFrame2(reframed.Frame, len(body))
		if err != nil || out2.HasMissing() || !bytes.Equal(out2.Body, body) {
			t.Fatalf("reframe decode failed: err=%v out=%+v", err, out2)
		}
		reframed.Settle(true)

		// Next request hits 'M' cleanly with 0 literals and 0 missing.
		third, err := enc.EncodeFrame2(body, CompressAuto, opts)
		if err != nil {
			t.Fatal(err)
		}
		tags3 := inspectEDG2Tags(t, third.Frame)
		if tags3.M == 0 || tags3.D != 0 || tags3.L != 0 {
			t.Fatalf("post-recovery tags = %+v, want M>0 D=0 L=0", tags3)
		}
		out3, err := dec.DecodeFrame2(third.Frame, len(body))
		if err != nil || out3.HasMissing() || !bytes.Equal(out3.Body, body) {
			t.Fatalf("post-recovery decode failed: err=%v out=%+v", err, out3)
		}
	})

	t.Run("UnderlyingChunkEvictedWhileRecipeKept", func(t *testing.T) {
		enc, dec, body := setupWarmM(t)
		pieces := Chunk(body)
		victimKey := Hash16(pieces[len(pieces)/2])
		dec.Cache.Remove(victimKey)
		recipesBefore, _ := dec.Recipes.Stats()

		first, err := enc.EncodeFrame2(body, CompressAuto, opts)
		if err != nil {
			t.Fatal(err)
		}
		out1, err := dec.DecodeFrame2(first.Frame, len(body))
		if err != nil {
			t.Fatal(err)
		}
		first.Settle(true)
		if len(out1.MissingChunks) != 1 || out1.MissingChunks[0] != victimKey || len(out1.MissingRecipes) != 1 {
			t.Fatalf("missing = chunks:%d recipes:%d, want 1 chunk + 1 recipe", len(out1.MissingChunks), len(out1.MissingRecipes))
		}

		reframed, err := enc.Reframe2(body, out1.MissingKeys, CompressAuto, opts)
		if err != nil {
			t.Fatal(err)
		}
		tags2 := inspectEDG2Tags(t, reframed.Frame)
		if tags2.L != 1 {
			t.Fatalf("reframed tags = %+v, want L=1", tags2)
		}
		out2, err := dec.DecodeFrame2(reframed.Frame, len(body))
		if err != nil || out2.HasMissing() || !bytes.Equal(out2.Body, body) {
			t.Fatalf("reframe decode failed: err=%v out=%+v", err, out2)
		}
		reframed.Settle(true)

		// Next request succeeds with 0 missing and recipes restored.
		third, err := enc.EncodeFrame2(body, CompressAuto, opts)
		if err != nil {
			t.Fatal(err)
		}
		out3, err := dec.DecodeFrame2(third.Frame, len(body))
		if err != nil || out3.HasMissing() || !bytes.Equal(out3.Body, body) {
			t.Fatalf("post-recovery decode failed: err=%v out=%+v", err, out3)
		}
		third.Settle(true)
		recipesAfter, _ := dec.Recipes.Stats()
		if recipesAfter < recipesBefore {
			t.Fatalf("decoder recipes shrunk from %d to %d after recovery", recipesBefore, recipesAfter)
		}
	})
}

func TestDecodeRejectsUnknownFrameVersion(t *testing.T) {
	cache := NewChunkCache(64 << 20)
	recipes := NewRecipeLRU(DefaultRecipeBytes)

	for _, payload := range [][]byte{
		[]byte("EDG3-binary-payload"),
		[]byte("EDG1-v1-frame-sent-to-v2"),
		[]byte("EDG9"),
	} {
		_, err := DecodeFrame2(payload, 4096, cache, recipes)
		if !errors.Is(err, ErrUnknownVersion) || !errors.Is(err, ErrFrame) {
			t.Fatalf("DecodeFrame2(%q): err = %v, want ErrUnknownVersion + ErrFrame", payload, err)
		}
	}

	// DecodeMissingKeys rejects malformed length and invalid tags.
	if _, err := DecodeMissingKeys([]byte("short")); !errors.Is(err, ErrFrame) {
		t.Fatalf("short missing payload: err = %v, want ErrFrame", err)
	}
	badTag := make([]byte, 17)
	badTag[0] = 'X'
	if _, err := DecodeMissingKeys(badTag); !errors.Is(err, ErrFrame) {
		t.Fatalf("bad tag missing payload: err = %v, want ErrFrame", err)
	}
}

// TestEarlySettleReleasesBodyAndBudget verifies the EDG2_OK 1-RTT early
// confirmation flow: Settle(true) immediately marks chunks held AND runs
// OnSettle callbacks to release the uncompressed body and InflightBudget share;
// subsequent deferred Settle(false) is an idempotent no-op.
func TestEarlySettleReleasesBodyAndBudget(t *testing.T) {
	enc := NewEncoderState(64<<20, DefaultRecipeBytes)
	budget := NewInflightBudget(64 << 20)
	body := prose(400 << 10)

	held := budget.Take(int64(len(body)) + RequestOverhead)
	if held == nil {
		t.Fatal("failed to take budget share")
	}
	rawRef := body

	res, err := enc.EncodeFrame2(body, CompressAuto, Options{ZstdWindow: FrontEDG2Window, ZstdLevel: zstd.SpeedFastest})
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	var settledOK atomic.Bool
	res.OnSettle(func(ok bool) {
		calls.Add(1)
		settledOK.Store(ok)
		rawRef = nil
		held.Free()
	})

	// Simulate receiving EDG2_OK in 1 RTT (concurrently with a deferred Settle(false)).
	res.Settle(true)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res.Settle(false)
		}()
	}
	wg.Wait()

	if calls.Load() != 1 {
		t.Fatalf("OnSettle invoked %d times, want 1", calls.Load())
	}
	if !settledOK.Load() {
		t.Fatal("OnSettle saw ok=false, want true")
	}
	if rawRef != nil {
		t.Fatal("uncompressed body reference was not released on early settle")
	}
	if budget.Used() != 0 {
		t.Fatalf("InflightBudget still holds %d bytes after EDG2_OK Settle(true), want 0", budget.Used())
	}

	// Next encode must see all chunks as held (0 literals).
	res2, err := enc.EncodeFrame2(body, CompressAuto, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Literals != 0 {
		t.Fatalf("next frame sent %d literals after Settle(true), want 0", res2.Literals)
	}
}

func TestLRUMetricsAndReset(t *testing.T) {
	c := NewChunkCache(100)
	if m := c.Metrics(); m.HitRate() != 0 || m.Capacity != 100 {
		t.Fatalf("empty metrics = %+v", m)
	}
	k1, k2, k3 := Key16{1}, Key16{2}, Key16{3}
	c.Put(k1, 50, make([]byte, 50))
	c.Put(k2, 50, make([]byte, 50))
	if _, ok := c.Get(k1); !ok {
		t.Fatal("expected hit on k1")
	}
	if _, ok := c.Get(k3); ok {
		t.Fatal("expected miss on k3")
	}
	// Insert k3 -> evicts k2.
	c.Put(k3, 50, make([]byte, 50))
	m := c.Metrics()
	if m.Entries != 2 || m.UsedBytes != 100 || m.Hits != 1 || m.Misses != 1 || m.Evictions != 1 || m.HitRate() != 0.5 {
		t.Fatalf("unexpected metrics: %+v (hitRate=%v)", m, m.HitRate())
	}
	c.Reset()
	if entries, used := c.Stats(); entries != 0 || used != 0 {
		t.Fatalf("after Reset: stats=(%d, %d), want (0, 0)", entries, used)
	}
}
