package edg2

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"runtime"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// fragmentedReader yields slices of data with pseudo-random read lengths in
// [1, maxStep] and optionally injects occasional (0, nil) reads and (n, io.EOF).
type fragmentedReader struct {
	data    []byte
	off     int
	rng     *rand.Rand
	maxStep int
	zeroCnt int
}

func (r *fragmentedReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	if r.zeroCnt < 3 && r.rng.IntN(17) == 0 {
		r.zeroCnt++
		return 0, nil
	}
	step := 1 + r.rng.IntN(r.maxStep)
	if step > len(p) {
		step = len(p)
	}
	rem := len(r.data) - r.off
	if step > rem {
		step = rem
	}
	n := copy(p[:step], r.data[r.off:r.off+step])
	r.off += n
	if r.off == len(r.data) && r.rng.IntN(2) == 0 {
		return n, io.EOF
	}
	return n, nil
}

func makeTestData(size int, seed uint64, pattern int) []byte {
	buf := make([]byte, size)
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	switch pattern {
	case 0: // high-entropy random
		for i := 0; i < size; i += 8 {
			v := rng.Uint64()
			for j := 0; j < 8 && i+j < size; j++ {
				buf[i+j] = byte(v >> (8 * j))
			}
		}
	case 1: // repetitive JSON-like text with periodic mutations
		const tpl = `{"role":"user","content":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"}` + "\n"
		for i := 0; i < size; {
			n := copy(buf[i:], tpl)
			i += n
		}
		for i := 0; i < size; i += 4096 {
			buf[i] = byte(rng.Uint32())
		}
	case 2: // all zeros (exercises MaxChunk forced cut)
		// buf already zeroed
	}
	return buf
}

func TestStreamChunkerEmptyAndClamping(t *testing.T) {
	// Empty stream: first call returns empty SegmentView, isFinal=true, err=nil.
	sc := NewStreamChunker(bytes.NewReader(nil), 0)
	if sc.targetSegBytes != DefaultStreamSegmentBytes {
		t.Fatalf("default targetSegBytes = %d, want %d", sc.targetSegBytes, DefaultStreamSegmentBytes)
	}
	seg, isFinal, err := sc.NextSegment()
	if err != nil {
		t.Fatalf("empty NextSegment err: %v", err)
	}
	if !isFinal {
		t.Fatal("empty stream must return isFinal=true")
	}
	if seg.Index != 0 || len(seg.Plain) != 0 || len(seg.Pieces) != 0 || len(seg.Keys) != 0 || len(seg.Sizes) != 0 {
		t.Fatalf("unexpected non-empty segment for 0-byte stream: %+v", seg)
	}
	// Subsequent call returns io.EOF.
	if _, final2, err2 := sc.NextSegment(); err2 != io.EOF || !final2 {
		t.Fatalf("post-EOF NextSegment = (final=%v, err=%v), want (true, io.EOF)", final2, err2)
	}

	// Clamping above MaxStreamSegmentBytes.
	scMax := NewStreamChunker(nil, 100<<20)
	if scMax.targetSegBytes != MaxStreamSegmentBytes {
		t.Fatalf("clamped targetSegBytes = %d, want %d", scMax.targetSegBytes, MaxStreamSegmentBytes)
	}
	seg, isFinal, err = scMax.NextSegment()
	if err != nil || !isFinal || len(seg.Plain) != 0 {
		t.Fatalf("nil reader NextSegment = (len=%d, final=%v, err=%v)", len(seg.Plain), isFinal, err)
	}
}

func TestStreamChunkerMatchesFullChunk(t *testing.T) {
	sizes := []int{
		1,
		17,
		MinChunk - 1,
		MinChunk,
		MinChunk + 1,
		AvgChunk,
		MaxChunk - 1,
		MaxChunk,
		MaxChunk + 1,
		256 << 10,
		DefaultStreamSegmentBytes - 1,
		DefaultStreamSegmentBytes,
		DefaultStreamSegmentBytes + 1,
		DefaultStreamSegmentBytes + MaxChunk - 1,
		DefaultStreamSegmentBytes + MaxChunk,
		DefaultStreamSegmentBytes + MaxChunk + 1,
		(4 << 20) + 137,
		16 << 20,
	}

	for idx, size := range sizes {
		pattern := idx % 3
		data := makeTestData(size, uint64(size+idx+1), pattern)
		wantPieces := Chunk(data)

		// Test with multiple maxStep values including tiny and 128 KiB.
		maxSteps := []int{128 << 10}
		if size <= 4<<20 {
			maxSteps = append(maxSteps, 17, 4096)
		}
		for _, maxStep := range maxSteps {
			rng := rand.New(rand.NewPCG(uint64(size), uint64(maxStep)))
			src := &fragmentedReader{data: data, rng: rng, maxStep: maxStep}
			sc := NewStreamChunker(src, DefaultStreamSegmentBytes)

			var gotPieces [][]byte
			var gotKeys []Key16
			var gotSizes []int
			var wantSegIdx uint32

			for {
				seg, isFinal, err := sc.NextSegment()
				if err != nil {
					t.Fatalf("size=%d maxStep=%d seg=%d: NextSegment err: %v", size, maxStep, wantSegIdx, err)
				}
				if seg.Index != wantSegIdx {
					t.Fatalf("size=%d: seg.Index=%d, want %d", size, seg.Index, wantSegIdx)
				}
				wantSegIdx++

				if len(seg.Plain) > DefaultStreamSegmentBytes {
					t.Fatalf("size=%d: seg.Plain len %d > target %d", size, len(seg.Plain), DefaultStreamSegmentBytes)
				}
				if len(seg.Pieces) != len(seg.Keys) || len(seg.Pieces) != len(seg.Sizes) {
					t.Fatalf("size=%d: metadata length mismatch pieces=%d keys=%d sizes=%d",
						size, len(seg.Pieces), len(seg.Keys), len(seg.Sizes))
				}

				// Verify Pieces tile Plain contiguously.
				plainOff := 0
				for i, p := range seg.Pieces {
					if len(p) != seg.Sizes[i] {
						t.Fatalf("size=%d: piece %d len=%d != Sizes=%d", size, i, len(p), seg.Sizes[i])
					}
					if !bytes.Equal(p, seg.Plain[plainOff:plainOff+len(p)]) {
						t.Fatalf("size=%d: piece %d does not match Plain slice", size, i)
					}
					plainOff += len(p)
					cp := make([]byte, len(p))
					copy(cp, p)
					gotPieces = append(gotPieces, cp)
					gotKeys = append(gotKeys, seg.Keys[i])
					gotSizes = append(gotSizes, seg.Sizes[i])
				}
				if plainOff != len(seg.Plain) {
					t.Fatalf("size=%d: pieces sum %d != len(Plain) %d", size, plainOff, len(seg.Plain))
				}

				if isFinal {
					break
				}
			}

			if len(gotPieces) != len(wantPieces) {
				t.Fatalf("size=%d pattern=%d maxStep=%d: chunk count=%d, want %d",
					size, pattern, maxStep, len(gotPieces), len(wantPieces))
			}
			for i := range wantPieces {
				if !bytes.Equal(gotPieces[i], wantPieces[i]) {
					t.Fatalf("size=%d pattern=%d maxStep=%d: chunk %d mismatch (got len=%d, want len=%d)",
						size, pattern, maxStep, i, len(gotPieces[i]), len(wantPieces[i]))
				}
				if wantKey := Hash16(wantPieces[i]); gotKeys[i] != wantKey {
					t.Fatalf("size=%d: chunk %d key mismatch", size, i)
				}
				if gotSizes[i] != len(wantPieces[i]) {
					t.Fatalf("size=%d: chunk %d size mismatch", size, i)
				}
			}
		}
	}
}

func TestEncodeSegment2CrossSegmentDedup(t *testing.T) {
	// 4 MiB body where the second 2 MiB is identical to the first 2 MiB.
	// After seg 0 settles, seg 1 should reference all chunks from seg 0.
	half := makeTestData(DefaultStreamSegmentBytes, 42, 0)
	full := make([]byte, 0, 2*len(half))
	full = append(full, half...)
	full = append(full, half...)

	enc := NewEncoderState(16<<20, DefaultRecipeBytes)
	dec := NewDecoderState(16<<20, DefaultRecipeBytes)

	sc := NewStreamChunker(bytes.NewReader(full), DefaultStreamSegmentBytes)
	encBuf := make([]byte, 0, DefaultStreamSegmentBytes+MaxChunk)
	decBuf := make([]byte, 0, DefaultStreamSegmentBytes)

	var rebuilt bytes.Buffer
	var totalLitBytes, totalRefBytes int
	var segCount int
	for {
		seg, isFinal, err := sc.NextSegment()
		if err != nil {
			t.Fatal(err)
		}
		res, err := enc.EncodeSegment2(seg, encBuf[:0], CompressAuto, Options{})
		if err != nil {
			t.Fatal(err)
		}
		decRes, err := dec.DecodeSegment2(res.Frame, len(seg.Plain), decBuf[:0])
		if err != nil {
			t.Fatal(err)
		}
		if decRes.HasMissing() {
			t.Fatalf("seg %d unexpected missing keys: %d", seg.Index, len(decRes.MissingKeys))
		}
		res.Settle(true)
		rebuilt.Write(decRes.Body)
		totalLitBytes += res.LitBytes
		totalRefBytes += res.RefBytes
		segCount++
		if isFinal {
			break
		}
	}
	if !bytes.Equal(rebuilt.Bytes(), full) {
		t.Fatal("rebuilt body does not match original")
	}
	if segCount < 2 {
		t.Fatalf("expected >= 2 segments, got %d", segCount)
	}
	// Second half is identical to first half, so at least ~45% of total bytes should be refs.
	if totalRefBytes < len(half)*9/10 {
		t.Fatalf("expected cross-segment dedup refs >= %d, got ref=%d lit=%d", len(half)*9/10, totalRefBytes, totalLitBytes)
	}
}

// patternStreamReader streams totalBytes by cycling through a fixed slice of
// pre-generated blocks without allocating the entire stream in memory.
type patternStreamReader struct {
	blocks    [][]byte
	total     int64
	emitted   int64
	blockIdx  int
	blockOff  int
	inputHash io.Writer
}

func (r *patternStreamReader) Read(p []byte) (int, error) {
	if r.emitted >= r.total {
		return 0, io.EOF
	}
	rem := r.total - r.emitted
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	written := 0
	for written < len(p) {
		blk := r.blocks[r.blockIdx]
		n := copy(p[written:], blk[r.blockOff:])
		written += n
		r.blockOff += n
		if r.blockOff == len(blk) {
			r.blockOff = 0
			r.blockIdx = (r.blockIdx + 1) % len(r.blocks)
		}
	}
	r.emitted += int64(written)
	if r.inputHash != nil {
		r.inputHash.Write(p[:written])
	}
	return written, nil
}

func TestStreamRoundTrip200MiB(t *testing.T) {
	const totalBytes int64 = 200 << 20 // 200 MiB

	// 4 distinct 2 MiB blocks = 8 MiB working set repeated across 200 MiB,
	// fitting comfortably in a 16 MiB cache while exercising 100+ segments.
	blocks := make([][]byte, 4)
	for i := range blocks {
		blocks[i] = makeTestData(DefaultStreamSegmentBytes, uint64(100+i), i%2)
	}

	enc := NewEncoderState(16<<20, DefaultRecipeBytes)
	dec := NewDecoderState(24<<20, DefaultRecipeBytes)

	encScratch := make([]byte, 0, DefaultStreamSegmentBytes+MaxChunk)
	decScratch := make([]byte, 0, DefaultStreamSegmentBytes)

	runPass := func(passName string) (wireBytes int64, refBytes int64, litBytes int64, recipesUsed int) {
		inHash := sha256.New()
		outHash := sha256.New()
		src := &patternStreamReader{
			blocks:    blocks,
			total:     totalBytes,
			inputHash: inHash,
		}
		sc := NewStreamChunker(src, DefaultStreamSegmentBytes)

		var totalDecoded int64
		for {
			seg, isFinal, err := sc.NextSegment()
			if err != nil {
				t.Fatalf("%s: NextSegment err: %v", passName, err)
			}
			res, err := enc.EncodeSegment2(seg, encScratch[:0], CompressAuto, Options{})
			if err != nil {
				t.Fatalf("%s seg %d: EncodeSegment2 err: %v", passName, seg.Index, err)
			}
			decRes, err := dec.DecodeSegment2(res.Frame, len(seg.Plain), decScratch[:0])
			if err != nil {
				t.Fatalf("%s seg %d: DecodeSegment2 err: %v", passName, seg.Index, err)
			}
			if decRes.HasMissing() {
				t.Fatalf("%s seg %d: unexpected missing keys=%d", passName, seg.Index, len(decRes.MissingKeys))
			}
			// Verify caller's decScratch backing array is reused.
			if len(decRes.Body) > 0 && cap(decScratch) >= len(seg.Plain) && &decRes.Body[0] != &decScratch[:1][0] {
				t.Fatalf("%s seg %d: DecodeSegment2 did not reuse dst backing array", passName, seg.Index)
			}
			res.Settle(true)
			outHash.Write(decRes.Body)
			totalDecoded += int64(len(decRes.Body))
			wireBytes += int64(len(res.Frame))
			refBytes += int64(res.RefBytes)
			litBytes += int64(res.LitBytes)
			recipesUsed += res.RecipesUsed
			if isFinal {
				break
			}
		}
		if totalDecoded != totalBytes {
			t.Fatalf("%s: decoded %d bytes, want %d", passName, totalDecoded, totalBytes)
		}
		if !bytes.Equal(inHash.Sum(nil), outHash.Sum(nil)) {
			t.Fatalf("%s: SHA-256 mismatch on 200 MiB stream", passName)
		}
		return wireBytes, refBytes, litBytes, recipesUsed
	}

	// Pass 1: cold cache warms up within the first 8 MiB, then deduplicates the rest.
	wire1, ref1, lit1, _ := runPass("pass1")
	t.Logf("200 MiB pass1: wire=%d MiB ref=%d MiB lit=%d MiB", wire1>>20, ref1>>20, lit1>>20)

	// Measure live heap delta during Pass 2 (warm cache, steady-state O(1) memory).
	runtime.GC()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	wire2, ref2, lit2, recipes2 := runPass("pass2")

	runtime.GC()
	runtime.ReadMemStats(&mAfter)

	t.Logf("200 MiB pass2: wire=%d KiB ref=%d MiB lit=%d B recipesUsed=%d heapBefore=%d MiB heapAfter=%d MiB",
		wire2>>10, ref2>>20, lit2, recipes2, mBefore.HeapAlloc>>20, mAfter.HeapAlloc>>20)

	if lit2 != 0 {
		t.Fatalf("pass2 expected 0 literal bytes on warm cache, got %d", lit2)
	}
	if wire2 > 2<<20 {
		t.Fatalf("pass2 wire bytes %d too high for 200 MiB warm dedup (expected < 2 MiB)", wire2)
	}
	if recipes2 == 0 {
		t.Fatal("pass2 expected recipes to be used")
	}
	if mAfter.HeapAlloc > mBefore.HeapAlloc+(16<<20) {
		t.Fatalf("pass2 heap grew by %d MiB (before=%d MiB, after=%d MiB), violates O(1) memory",
			(mAfter.HeapAlloc-mBefore.HeapAlloc)>>20, mBefore.HeapAlloc>>20, mAfter.HeapAlloc>>20)
	}
}

func TestExtremeMissingInvariantAndLiteralSegment(t *testing.T) {
	// Construct the mathematical worst-case 2 MiB segment:
	// 1024 distinct chunks of exact size MinChunk (2 KiB) = 2 MiB total.
	const numChunks = DefaultStreamSegmentBytes / MinChunk // 1024
	plain := make([]byte, numChunks*MinChunk)
	pieces := make([][]byte, numChunks)
	keys := make([]Key16, numChunks)
	sizes := make([]int, numChunks)
	for i := 0; i < numChunks; i++ {
		off := i * MinChunk
		piece := plain[off : off+MinChunk : off+MinChunk]
		// Fill each 2 KiB chunk with distinct deterministic data.
		binary.LittleEndian.PutUint64(piece[0:8], uint64(i+1))
		for j := 8; j < MinChunk; j += 8 {
			binary.LittleEndian.PutUint64(piece[j:j+8], uint64(i)*0x9e3779b97f4a7c15+uint64(j))
		}
		pieces[i] = piece
		keys[i] = Hash16(piece)
		sizes[i] = MinChunk
	}
	seg := SegmentView{
		Index:  0,
		Plain:  plain,
		Pieces: pieces,
		Keys:   keys,
		Sizes:  sizes,
	}

	enc := NewEncoderState(16<<20, DefaultRecipeBytes)
	dec := NewDecoderState(16<<20, DefaultRecipeBytes)
	encBuf := make([]byte, 0, DefaultStreamSegmentBytes+MaxChunk)
	decBuf := make([]byte, 0, DefaultStreamSegmentBytes)

	// Round 1: warm all 1024 chunks.
	res1, err := enc.EncodeSegment2(seg, encBuf[:0], CompressAuto, Options{})
	if err != nil {
		t.Fatal(err)
	}
	decRes1, err := dec.DecodeSegment2(res1.Frame, len(seg.Plain), decBuf[:0])
	if err != nil || decRes1.HasMissing() {
		t.Fatalf("round1 decode failed: err=%v missing=%d", err, len(decRes1.MissingKeys))
	}
	res1.Settle(true)

	// Round 2: define recipes ('D') over the 1024 held chunks.
	res2, err := enc.EncodeSegment2(seg, encBuf[:0], CompressAuto, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res2.RecipesDefined == 0 {
		t.Fatal("round2 expected recipes to be defined")
	}
	decRes2, err := dec.DecodeSegment2(res2.Frame, len(seg.Plain), decBuf[:0])
	if err != nil || decRes2.HasMissing() {
		t.Fatalf("round2 decode failed: err=%v missing=%d", err, len(decRes2.MissingKeys))
	}
	res2.Settle(true)

	// Round 3: emit macro recipe references ('M').
	res3, err := enc.EncodeSegment2(seg, encBuf[:0], CompressAuto, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res3.RecipesUsed == 0 {
		t.Fatal("round3 expected 'M' macro recipes to be used")
	}

	// Extreme worst-case missing check: clear ALL chunks from decoder cache while
	// keeping recipes so every 'M' expands and reports BOTH every missing chunk
	// AND every recipe ID.
	dec.Cache.Reset()
	decResMiss, err := dec.DecodeSegment2(res3.Frame, len(seg.Plain), decBuf[:0])
	if err != nil {
		t.Fatalf("round3 decode err: %v", err)
	}
	if !decResMiss.HasMissing() {
		t.Fatal("expected missing chunks and recipes after cache reset")
	}
	totalMissing := len(decResMiss.MissingChunks) + len(decResMiss.MissingRecipes)
	t.Logf("worst-case 2 MiB segment missing: chunks=%d recipes=%d total=%d",
		len(decResMiss.MissingChunks), len(decResMiss.MissingRecipes), totalMissing)
	if len(decResMiss.MissingChunks) != numChunks {
		t.Fatalf("MissingChunks=%d, want %d", len(decResMiss.MissingChunks), numChunks)
	}
	if len(decResMiss.MissingRecipes) > numChunks/MinRecipeChunks {
		t.Fatalf("MissingRecipes=%d > max %d", len(decResMiss.MissingRecipes), numChunks/MinRecipeChunks)
	}
	if totalMissing > 1152 || totalMissing >= 1800 {
		t.Fatalf("invariant violated: missing total=%d (want <= 1152 < 1800)", totalMissing)
	}
	if len(decResMiss.MissingKeys) != totalMissing {
		t.Fatalf("MissingKeys len=%d != chunks+recipes=%d", len(decResMiss.MissingKeys), totalMissing)
	}
	res3.Settle(false)

	// Also verify full decoder ReleaseAll + EncodeLiteralSegment2 single-pass convergence.
	dec.ReleaseAll()
	litFrame, err := EncodeLiteralSegment2(seg, encBuf[:0], CompressAuto, Options{})
	if err != nil {
		t.Fatalf("EncodeLiteralSegment2 err: %v", err)
	}
	if len(litFrame) < len(FrameMagic2)+1 || string(litFrame[:4]) != FrameMagic2 || litFrame[4] != EDG2CompZstd {
		t.Fatalf("EncodeLiteralSegment2 must emit zstd-compressed EDG2 frame, got header %x", litFrame[:min(5, len(litFrame))])
	}
	decLit, err := dec.DecodeSegment2(litFrame, len(seg.Plain), decBuf[:0])
	if err != nil {
		t.Fatalf("DecodeSegment2 on literal frame err: %v", err)
	}
	if decLit.HasMissing() {
		t.Fatalf("literal frame must never have missing keys, got %d", len(decLit.MissingKeys))
	}
	if !bytes.Equal(decLit.Body, seg.Plain) {
		t.Fatal("literal frame decoded body mismatch")
	}
	entries, _ := dec.Cache.Stats()
	if entries != numChunks {
		t.Fatalf("decoder cache entries=%d after literal frame, want %d", entries, numChunks)
	}

	// Next round should hit 100% of all 1024 chunks on decoder cache (0 missing).
	ApplyMissing(enc.Known, enc.Recipes, decResMiss.MissingKeys)
	// Re-warm encoder index from settled round or fresh encode after literal frame:
	// Simulate encoder knowing chunks are held (e.g. after normal next round).
	for i, k := range seg.Keys {
		enc.Known.Put(k, seg.Sizes[i], nil)
	}
	resNext, err := enc.EncodeSegment2(seg, encBuf[:0], CompressAuto, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if resNext.LitBytes != 0 || resNext.RefBytes != len(seg.Plain) {
		t.Fatalf("expected 100%% cache hit after literal convergence, got lit=%d ref=%d", resNext.LitBytes, resNext.RefBytes)
	}
	decNext, err := dec.DecodeSegment2(resNext.Frame, len(seg.Plain), decBuf[:0])
	if err != nil || decNext.HasMissing() {
		t.Fatalf("post-literal decode failed: err=%v missing=%d", err, len(decNext.MissingKeys))
	}
	if !bytes.Equal(decNext.Body, seg.Plain) {
		t.Fatal("post-literal decoded body mismatch")
	}
	resNext.Settle(true)
}

func compressGzip(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func compressZstdStream(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestZstdAndGzipStreamReaders(t *testing.T) {
	codecs := []struct {
		name      string
		compress  func(*testing.T, []byte) []byte
		newReader func(io.Reader, int64) (io.ReadCloser, error)
	}{
		{"zstd", compressZstdStream, NewZstdStreamReader},
		{"gzip", compressGzip, NewGzipStreamReader},
	}

	for _, tc := range codecs {
		t.Run(tc.name, func(t *testing.T) {
			// 1. Normal decompression (including exact maxDecodedBytes boundary).
			plain := makeTestData(256<<10, 777, 1)
			comp := tc.compress(t, plain)

			rc, err := tc.newReader(bytes.NewReader(comp), int64(len(plain)))
			if err != nil {
				t.Fatalf("newReader exact limit err: %v", err)
			}
			got, err := io.ReadAll(rc)
			if err != nil {
				t.Fatalf("ReadAll exact limit err: %v", err)
			}
			if err := rc.Close(); err != nil {
				t.Fatalf("Close err: %v", err)
			}
			// Idempotent close.
			if err := rc.Close(); err != nil {
				t.Fatalf("second Close err: %v", err)
			}
			if !bytes.Equal(got, plain) {
				t.Fatal("decompressed bytes mismatch")
			}

			// 2. Exact +1 byte over maxDecodedBytes -> ErrBodyTooLarge.
			rcOver1, err := tc.newReader(bytes.NewReader(comp), int64(len(plain)-1))
			if err != nil {
				t.Fatalf("newReader over1 err: %v", err)
			}
			_, err = io.ReadAll(rcOver1)
			rcOver1.Close()
			if !errors.Is(err, ErrBodyTooLarge) {
				t.Fatalf("over by 1 byte: err=%v, want ErrBodyTooLarge", err)
			}

			// 3. Compression bomb: 16 MiB zeros compressed to a few KiB, capped at 64 KiB.
			bombPlain := make([]byte, 16<<20)
			bombComp := tc.compress(t, bombPlain)
			rcBomb, err := tc.newReader(bytes.NewReader(bombComp), 64<<10)
			if err != nil {
				t.Fatalf("newReader bomb err: %v", err)
			}
			var readSoFar int64
			buf := make([]byte, 32<<10)
			var bombErr error
			for {
				n, rerr := rcBomb.Read(buf)
				readSoFar += int64(n)
				if rerr != nil {
					bombErr = rerr
					break
				}
			}
			rcBomb.Close()
			if !errors.Is(bombErr, ErrBodyTooLarge) {
				t.Fatalf("bomb: err=%v, want ErrBodyTooLarge", bombErr)
			}
			if readSoFar > 64<<10 {
				t.Fatalf("bomb: delivered %d bytes > limit 64 KiB", readSoFar)
			}

			// 4. Corrupt input: garbage bytes -> ErrCorruptEncoding.
			garbage := []byte("this is definitely not a valid compressed stream 1234567890")
			rcBad, err := tc.newReader(bytes.NewReader(garbage), 1<<20)
			if err == nil {
				_, err = io.ReadAll(rcBad)
				rcBad.Close()
			}
			if !errors.Is(err, ErrCorruptEncoding) {
				t.Fatalf("garbage: err=%v, want ErrCorruptEncoding", err)
			}

			// 5. Truncated compressed stream -> ErrCorruptEncoding.
			trunc := comp[:len(comp)/2]
			rcTrunc, err := tc.newReader(bytes.NewReader(trunc), 1<<20)
			if err == nil {
				_, err = io.ReadAll(rcTrunc)
				rcTrunc.Close()
			}
			if !errors.Is(err, ErrCorruptEncoding) {
				t.Fatalf("truncated: err=%v, want ErrCorruptEncoding", err)
			}

			// 6. Nil reader -> ErrCorruptEncoding.
			if _, err := tc.newReader(nil, 1<<20); !errors.Is(err, ErrCorruptEncoding) {
				t.Fatalf("nil reader: err=%v, want ErrCorruptEncoding", err)
			}
		})
	}
}
