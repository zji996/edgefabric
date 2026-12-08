package webpstage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"io"
	"math/rand"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fragmentedReader returns random slices of [minChunk, maxChunk] bytes per Read.
type fragmentedReader struct {
	data     []byte
	off      int
	rng      *rand.Rand
	minChunk int
	maxChunk int
}

func (f *fragmentedReader) Read(p []byte) (int, error) {
	if f.off >= len(f.data) {
		return 0, io.EOF
	}
	want := f.minChunk
	if f.maxChunk > f.minChunk {
		want += f.rng.Intn(f.maxChunk - f.minChunk + 1)
	}
	if want > len(p) {
		want = len(p)
	}
	n := copy(p[:want], f.data[f.off:])
	f.off += n
	return n, nil
}

// budgetTracker records grow/shrink calls, net usage, and peak usage.
type budgetTracker struct {
	mu    sync.Mutex
	cur   int64
	peak  int64
	limit int64 // 0 means unlimited
}

func (b *budgetTracker) grow(ctx context.Context, n int64) bool {
	if ctx.Err() != nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit > 0 && b.cur+n > b.limit {
		return false
	}
	b.cur += n
	if b.cur > b.peak {
		b.peak = b.cur
	}
	return true
}

func (b *budgetTracker) shrink(n int64) {
	b.mu.Lock()
	b.cur -= n
	b.mu.Unlock()
}

func (b *budgetTracker) snapshot() (cur, peak int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cur, b.peak
}

// realPNGBase64 encodes a real valid PNG of dimensions w x h with deterministic
// pseudo-random pixels so libwebp compresses it well (> 20% savings).
func realPNGBase64(t *testing.T, w, h int, seed int64) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	rng := rand.New(rand.NewSource(seed))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			// Smooth gradient + mild texture: valid PNG > 64 KiB, shrinks well in WebP.
			r := uint8((x*255/max(w, 1) + rng.Intn(12)) & 0xff)
			g := uint8((y*255/max(h, 1) + rng.Intn(12)) & 0xff)
			b := uint8(((x + y) * 127 / max(w+h, 1)) & 0xff)
			img.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// fakeOversizedIHDRBase64 builds a valid PNG signature + IHDR with the given
// width and height, padded to totalB64Len base64 bytes.
func fakeOversizedIHDRBase64(width, height uint32, totalB64Len int) []byte {
	var raw [33]byte
	copy(raw[:8], "\x89PNG\r\n\x1a\n")
	binary.BigEndian.PutUint32(raw[8:12], 13)
	copy(raw[12:16], "IHDR")
	binary.BigEndian.PutUint32(raw[16:20], width)
	binary.BigEndian.PutUint32(raw[20:24], height)
	raw[24] = 8 // bit depth
	raw[25] = 6 // RGBA
	binary.BigEndian.PutUint32(raw[29:33], crc32.ChecksumIEEE(raw[12:29]))
	prefix := base64.StdEncoding.EncodeToString(raw[:]) // 44 bytes
	if totalB64Len <= len(prefix) {
		return []byte(prefix)
	}
	out := make([]byte, totalB64Len)
	copy(out, prefix)
	for i := len(prefix); i < totalB64Len; i++ {
		out[i] = 'A'
	}
	return out
}

func TestStreamReaderByteParityWithProcess(t *testing.T) {
	png1 := testImage(90 << 10)
	png2 := testImage(150 << 10)
	smallPNG := testImage(12 << 10)
	jpeg := strings.Replace(testImage(100<<10), "image/png", "image/jpeg", 1)
	webp := strings.Replace(testImage(80<<10), "image/png", "image/webp", 1)

	body := []byte(`{"model":"gpt-5","messages":[` +
		`{"content":"prefix text with data:image/png;base64,NOTQUOTED in prose"},` +
		`{"image":"` + png1 + `"},` +
		`{"image":"` + jpeg + `"},` +
		`{"image":"` + smallPNG + `"},` +
		`{"escaped":"data:image/png;base64,` + strings.Repeat("QUJD", 20000) + `\/tail"},` +
		`{"empty":"data:image/png;base64,"},` +
		`{"badhdr":"data:image/png;utf8,AAAA"},` +
		`{"badhdr2":"data:image/png;base64` + `"},` +
		`{"image":"` + png2 + `"},` +
		`{"image":"` + webp + `"},` +
		`{"dup":"` + png1 + `"}` +
		`]}`)

	var callsProcess, callsStream atomic.Int64
	stageProcess := webpStage(t, 2, 2*time.Second, halfTranscoder(&callsProcess))
	stageStream := webpStage(t, 2, 2*time.Second, halfTranscoder(&callsStream))

	want := stageProcess.Process(context.Background(), body)

	// Test multiple fragmented chunk regimes including 1-byte and 1B..37KiB random fragments.
	regimes := []struct {
		name     string
		minChunk int
		maxChunk int
		seed     int64
	}{
		{"random_1B_37KiB", 1, 37 << 10, 42},
		{"random_1B_64B", 1, 64, 99},
		{"exact_1B_prefix_stress", 1, 1, 7},
	}

	for _, tc := range regimes {
		t.Run(tc.name, func(t *testing.T) {
			// Skip 1-byte reads on full 500 KiB body only if slow? No, 500 KiB at 1B is fast (~10ms).
			var bt budgetTracker
			src := &fragmentedReader{
				data:     body,
				rng:      rand.New(rand.NewSource(tc.seed)),
				minChunk: tc.minChunk,
				maxChunk: tc.maxChunk,
			}
			rc := stageStream.NewStreamReader(
				context.Background(),
				src,
				2*time.Second,
				WithBudgetHooks(bt.grow, bt.shrink),
			)
			got, err := io.ReadAll(rc)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if err := rc.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("byte mismatch: got len %d, want len %d", len(got), len(want))
			}
			cur, peak := bt.snapshot()
			if cur != 0 {
				t.Fatalf("budget leaked: cur=%d, want 0", cur)
			}
			if peak > DefaultMaxStreamImageBase64Bytes {
				t.Fatalf("peak budget %d exceeded default cap %d", peak, DefaultMaxStreamImageBase64Bytes)
			}
		})
	}

	// Verify ImageCache keys and results are 100% identical between Process and NewStreamReader.
	for _, img := range []string{png1, png2} {
		b64 := []byte(strings.TrimPrefix(img, "data:image/png;base64,"))
		key := sha256.Sum256(b64)
		rp, okP := stageProcess.Cache().Get(key)
		rs, okS := stageStream.Cache().Get(key)
		if !okP || !okS {
			t.Fatalf("missing cache entry: process=%v stream=%v", okP, okS)
		}
		if rp.Size != rs.Size || !bytes.Equal(rp.WebP, rs.WebP) {
			t.Fatalf("cache mismatch: process=(%d,%d) stream=(%d,%d)", rp.Size, len(rp.WebP), rs.Size, len(rs.WebP))
		}
	}
	if callsProcess.Load() != 2 || callsStream.Load() != 2 {
		t.Fatalf("transcode calls: process=%d stream=%d, want 2 each", callsProcess.Load(), callsStream.Load())
	}
}

func TestStreamReaderNativeOrStubParity(t *testing.T) {
	b64 := realPNGBase64(t, 400, 300, 1234)
	if len(b64) < MinBase64Bytes {
		t.Fatalf("expected real PNG base64 >= %d bytes, got %d", MinBase64Bytes, len(b64))
	}
	body := []byte(`{"img":"data:image/png;base64,` + b64 + `"}`)

	s1, err := New(Config{Mode: ModeWebP, Quality: 85, Workers: 2, Wait: 5 * time.Second})
	if err != nil {
		t.Fatalf("New s1: %v", err)
	}
	defer s1.Close()

	s2, err := New(Config{Mode: ModeWebP, Quality: 85, Workers: 2, Wait: 5 * time.Second})
	if err != nil {
		t.Fatalf("New s2: %v", err)
	}
	defer s2.Close()

	want := s1.Process(context.Background(), body)

	src := &fragmentedReader{
		data:     body,
		rng:      rand.New(rand.NewSource(17)),
		minChunk: 1,
		maxChunk: 37 << 10,
	}
	rc := s2.NewStreamReader(context.Background(), src, 5*time.Second)
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	_ = rc.Close()

	if !bytes.Equal(got, want) {
		t.Fatalf("native/stub parity failed: got len %d, want len %d (stub=%v)", len(got), len(want), s2.IsStub())
	}
	if NativeAvailable() {
		if !bytes.Contains(got, []byte("data:image/webp;base64,")) {
			t.Fatalf("expected real libwebp rewrite under CGO")
		}
		key := sha256.Sum256([]byte(b64))
		r1, ok1 := s1.Cache().Get(key)
		r2, ok2 := s2.Cache().Get(key)
		if !ok1 || !ok2 || !bytes.Equal(r1.WebP, r2.WebP) {
			t.Fatalf("deterministic WebP cache mismatch: ok1=%v ok2=%v", ok1, ok2)
		}
	} else {
		if !s2.IsStub() || !bytes.Equal(got, body) {
			t.Fatalf("expected stub passthrough under CGO_ENABLED=0")
		}
	}
}

func TestStreamReaderNilAndOffPassthrough(t *testing.T) {
	payload := []byte(`{"img":"` + testImage(80<<10) + `"}`)

	var nilStage *Stage
	rc := nilStage.NewStreamReader(context.Background(), bytes.NewReader(payload), time.Second)
	got, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("nil stage passthrough failed: err=%v equal=%v", err, bytes.Equal(got, payload))
	}
	_ = rc.Close()

	offStage := &Stage{mode: ModeOff}
	rc2 := offStage.NewStreamReader(context.Background(), bytes.NewReader(payload), time.Second)
	got2, err := io.ReadAll(rc2)
	if err != nil || !bytes.Equal(got2, payload) {
		t.Fatalf("off stage passthrough failed: err=%v equal=%v", err, bytes.Equal(got2, payload))
	}
	_ = rc2.Close()
}

func TestStreamReaderRemWaitBudgetNotMultipliedAndCachedStillReplaced(t *testing.T) {
	var slowMode atomic.Bool
	var slowCalls atomic.Int64
	s := webpStage(t, 4, 80*time.Millisecond, func(b64 []byte) ([]byte, error) {
		if slowMode.Load() {
			slowCalls.Add(1)
			time.Sleep(250 * time.Millisecond)
		}
		return bytes.Clone(b64[:len(b64)/2]), nil
	})

	// Turn 1: pre-cache 3 images while transcoder is fast.
	cachedImgs := []string{testImage(80 << 10), testImage(80 << 10), testImage(80 << 10)}
	_ = s.Process(context.Background(), conversation(len(cachedImgs), cachedImgs))
	waitIdle(t, s)

	// Verify all 3 are cached as WebP.
	for i, img := range cachedImgs {
		key := sha256.Sum256([]byte(strings.TrimPrefix(img, "data:image/png;base64,")))
		res, ok := s.Cache().Get(key)
		if !ok || res.WebP == nil {
			t.Fatalf("cached image %d not in cache", i)
		}
	}

	// Turn 2: enable slow transcoding, build a request with 50 new slow PNGs
	// followed by the 3 pre-cached PNGs.
	slowMode.Store(true)
	imgs := make([]string, 0, 53)
	for range 50 {
		imgs = append(imgs, testImage(80<<10))
	}
	imgs = append(imgs, cachedImgs...)
	body := conversation(len(imgs), imgs)

	const totalWait = 80 * time.Millisecond
	start := time.Now()
	rc := s.NewStreamReader(context.Background(), bytes.NewReader(body), totalWait)
	got, err := io.ReadAll(rc)
	elapsed := time.Since(start)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}

	// Total blocking time must be strictly bounded by totalWait (never 50 * 80ms = 4s).
	// Allow headroom for -race CPU scanning of 53 embedded images on slower 2-vCPU CI VMs.
	if elapsed > totalWait+600*time.Millisecond {
		t.Fatalf("stream blocked for %v, want <= %v (remWait must not multiply by image count)", elapsed, totalWait+600*time.Millisecond)
	}

	// Even though remWait hit 0 after the first window, all 3 cached images at the
	// end MUST still be replaced with their deterministic WebP.
	for i, img := range cachedImgs {
		wantWebp := asWebp(img)
		if !bytes.Contains(got, []byte(wantWebp)) {
			t.Fatalf("cached image %d was not replaced after remWait==0", i)
		}
	}

	// All 50 new slow images must be pinned as PNG in cache (late or shed).
	for i := range 50 {
		b64 := []byte(strings.TrimPrefix(imgs[i], "data:image/png;base64,"))
		key := sha256.Sum256(b64)
		res, ok := s.Cache().Get(key)
		if !ok {
			t.Fatalf("new image %d not pinned in cache", i)
		}
		if res.WebP != nil {
			t.Fatalf("slow image %d unexpectedly transcoded", i)
		}
	}
}

func TestStreamReaderOversizedAndUnterminatedMemorySafety(t *testing.T) {
	t.Run("32MiB_oversized_png_passthrough_and_pinned", func(t *testing.T) {
		var calls atomic.Int64
		s := webpStage(t, 2, time.Second, halfTranscoder(&calls))

		const bigSize = 32 << 20
		bigB64 := bytes.Repeat([]byte("QUJD"), bigSize/4)
		var buf bytes.Buffer
		buf.Grow(bigSize + 64)
		buf.WriteString(`{"img":"data:image/png;base64,`)
		buf.Write(bigB64)
		buf.WriteString(`","ok":true}`)
		body := buf.Bytes()

		var bt budgetTracker
		rc := s.NewStreamReader(
			context.Background(),
			bytes.NewReader(body),
			time.Second,
			WithMaxSpoolBytes(DefaultMaxStreamImageBase64Bytes),
			WithBudgetHooks(bt.grow, bt.shrink),
		)

		// Stream-compare output against body without duplicating another 32 MiB slice.
		hashOut := sha256.New()
		written, err := io.Copy(hashOut, rc)
		if err != nil {
			t.Fatalf("io.Copy: %v", err)
		}
		if err := rc.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if written != int64(len(body)) {
			t.Fatalf("wrote %d bytes, want %d", written, len(body))
		}
		wantSum := sha256.Sum256(body)
		if !bytes.Equal(hashOut.Sum(nil), wantSum[:]) {
			t.Fatal("32 MiB stream output corrupted")
		}

		cur, peak := bt.snapshot()
		if cur != 0 {
			t.Fatalf("budget net usage %d, want 0", cur)
		}
		if peak > DefaultMaxStreamImageBase64Bytes {
			t.Fatalf("budget peak %d exceeded MaxSpoolBytes %d", peak, DefaultMaxStreamImageBase64Bytes)
		}
		if calls.Load() != 0 {
			t.Fatalf("oversized image must not be transcoded, got %d calls", calls.Load())
		}

		// Verify incremental SHA-256 pinned the 32 MiB PNG in ImageCache.
		imgKey := sha256.Sum256(bigB64)
		res, ok := s.Cache().Get(imgKey)
		if !ok || res.WebP != nil || res.Size != len(bigB64) {
			t.Fatalf("expected 32 MiB PNG pinned as passthrough: ok=%v res=%+v", ok, res)
		}
	})

	t.Run("unterminated_quote_stream", func(t *testing.T) {
		var calls atomic.Int64
		s := webpStage(t, 2, time.Second, halfTranscoder(&calls))

		const size = 12 << 20
		b64 := bytes.Repeat([]byte("QUJD"), size/4)
		var buf bytes.Buffer
		buf.WriteString(`{"img":"data:image/png;base64,`)
		buf.Write(b64)
		// Deliberately NO closing quote!
		body := buf.Bytes()

		var bt budgetTracker
		rc := s.NewStreamReader(
			context.Background(),
			bytes.NewReader(body),
			time.Second,
			WithMaxSpoolBytes(1<<20),
			WithBudgetHooks(bt.grow, bt.shrink),
		)
		hashOut := sha256.New()
		written, err := io.Copy(hashOut, rc)
		if err != nil {
			t.Fatalf("io.Copy: %v", err)
		}
		_ = rc.Close()
		if written != int64(len(body)) {
			t.Fatalf("wrote %d bytes, want %d", written, len(body))
		}
		wantSum := sha256.Sum256(body)
		if !bytes.Equal(hashOut.Sum(nil), wantSum[:]) {
			t.Fatal("unterminated stream output corrupted")
		}
		cur, peak := bt.snapshot()
		if cur != 0 {
			t.Fatalf("budget net usage %d, want 0", cur)
		}
		if peak > 1<<20 {
			t.Fatalf("budget peak %d exceeded 1 MiB cap", peak)
		}
		if s.Cache().Len() != 0 {
			t.Fatalf("unterminated URL must not be pinned in cache, got %d entries", s.Cache().Len())
		}
	})

	t.Run("budget_grow_denied_mid_spool", func(t *testing.T) {
		var calls atomic.Int64
		s := webpStage(t, 2, time.Second, halfTranscoder(&calls))

		img := testImage(256 << 10)
		b64 := []byte(strings.TrimPrefix(img, "data:image/png;base64,"))
		body := []byte(`{"img":"` + img + `"}`)

		bt := budgetTracker{limit: 64 << 10} // deny once spool exceeds 64 KiB
		rc := s.NewStreamReader(
			context.Background(),
			bytes.NewReader(body),
			time.Second,
			WithBudgetHooks(bt.grow, bt.shrink),
		)
		got, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		_ = rc.Close()
		if !bytes.Equal(got, body) {
			t.Fatal("budget-denied passthrough corrupted bytes")
		}
		cur, peak := bt.snapshot()
		if cur != 0 || peak > 64<<10 {
			t.Fatalf("budget cur=%d peak=%d, want cur=0 peak<=64KiB", cur, peak)
		}
		key := sha256.Sum256(b64)
		if res, ok := s.Cache().Get(key); !ok || res.WebP != nil || res.Size != len(b64) {
			t.Fatalf("budget-denied PNG not pinned: ok=%v res=%+v", ok, res)
		}
	})

	t.Run("ihdr_early_reject_zero_spool", func(t *testing.T) {
		var calls atomic.Int64
		s := webpStage(t, 2, time.Second, halfTranscoder(&calls))

		// Valid PNG IHDR with width 20000 (> webpMaxSide=16383), 1 MiB payload.
		b64 := fakeOversizedIHDRBase64(20000, 100, 1<<20)
		body := append([]byte(`{"img":"data:image/png;base64,`), b64...)
		body = append(body, []byte(`"}`)...)

		var bt budgetTracker
		rc := s.NewStreamReader(
			context.Background(),
			bytes.NewReader(body),
			time.Second,
			WithBudgetHooks(bt.grow, bt.shrink),
		)
		got, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		_ = rc.Close()
		if !bytes.Equal(got, body) {
			t.Fatal("IHDR-rejected passthrough corrupted bytes")
		}
		cur, peak := bt.snapshot()
		if cur != 0 {
			t.Fatalf("budget net usage %d, want 0", cur)
		}
		// Must have rejected right after first 32 KiB chunk (>= 64B), never spooling 1 MiB.
		if peak > 64<<10 {
			t.Fatalf("IHDR early reject spooled %d bytes, want <= 64 KiB", peak)
		}
		if calls.Load() != 0 {
			t.Fatalf("IHDR-rejected image must not be transcoded, got %d calls", calls.Load())
		}
		key := sha256.Sum256(b64)
		if res, ok := s.Cache().Get(key); !ok || res.WebP != nil || res.Size != len(b64) {
			t.Fatalf("IHDR-rejected PNG not pinned: ok=%v res=%+v", ok, res)
		}
		if snap := s.Stats(); snap["too_large"] != int64(1) {
			t.Fatalf("too_large=%v, want 1", snap["too_large"])
		}
	})

	t.Run("large_jpeg_zero_spool", func(t *testing.T) {
		var calls atomic.Int64
		s := webpStage(t, 2, time.Second, halfTranscoder(&calls))

		const jpegSize = 16 << 20
		jpegB64 := bytes.Repeat([]byte("QUJD"), jpegSize/4)
		var buf bytes.Buffer
		buf.WriteString(`{"img":"data:image/jpeg;base64,`)
		buf.Write(jpegB64)
		buf.WriteString(`"}`)
		body := buf.Bytes()

		var bt budgetTracker
		rc := s.NewStreamReader(
			context.Background(),
			bytes.NewReader(body),
			time.Second,
			WithBudgetHooks(bt.grow, bt.shrink),
		)
		n, err := io.Copy(io.Discard, rc)
		if err != nil || n != int64(len(body)) {
			t.Fatalf("io.Copy: n=%d err=%v", n, err)
		}
		_ = rc.Close()
		cur, peak := bt.snapshot()
		if cur != 0 || peak != 0 {
			t.Fatalf("JPEG must use 0 spool budget, got cur=%d peak=%d", cur, peak)
		}
		if snap := s.Stats(); snap["other_format"] != int64(1) || snap["other_format_bytes"] != int64(jpegSize) {
			t.Fatalf("other_format stats wrong: %v", snap)
		}
	})
}

func TestStreamReaderLookaheadConcurrentBatching(t *testing.T) {
	const workers = 4
	var started atomic.Int64
	allStarted := make(chan struct{})
	s := webpStage(t, workers, 2*time.Second, func(b64 []byte) ([]byte, error) {
		if started.Add(1) == workers {
			close(allStarted)
		}
		// Only succeed if all 4 images in the 1 MiB window were enqueued concurrently!
		select {
		case <-allStarted:
			return bytes.Clone(b64[:len(b64)/2]), nil
		case <-time.After(1500 * time.Millisecond):
			return nil, context.DeadlineExceeded
		}
	})

	imgs := make([]string, workers)
	for i := range imgs {
		imgs[i] = testImage(90 << 10) // 4 * ~120 KiB = ~480 KiB < 1 MiB lookahead window
	}
	body := conversation(len(imgs), imgs)
	rc := s.NewStreamReader(context.Background(), bytes.NewReader(body), 2*time.Second)
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	for i, img := range imgs {
		if !bytes.Contains(got, []byte(asWebp(img))) {
			t.Fatalf("image %d was not concurrently transcoded in 1 MiB lookahead window", i)
		}
	}
}

func TestStreamReaderCloseCancelsWaitAndReleasesBudget(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	defer close(release)
	s := webpStage(t, 1, 5*time.Second, func(b64 []byte) ([]byte, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return bytes.Clone(b64[:len(b64)/2]), nil
	})

	body := conversation(1, []string{testImage(80 << 10)})
	var bt budgetTracker
	rc := s.NewStreamReader(
		context.Background(),
		bytes.NewReader(body),
		5*time.Second,
		WithBudgetHooks(bt.grow, bt.shrink),
	)

	readDone := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(rc)
		readDone <- err
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker never started")
	}

	// Close while Read is blocked inside awaitJobs; must unblock promptly and release budget.
	if err := rc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Idempotent second Close must not underflow budget.
	if err := rc.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	select {
	case <-readDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not unblock after Close")
	}

	cur, _ := bt.snapshot()
	if cur != 0 {
		t.Fatalf("budget net usage after Close: %d, want 0", cur)
	}
}

func TestStreamReaderShadowModeObservesWithoutModifying(t *testing.T) {
	var calls atomic.Int64
	s := shadowStage(t, 2, 4<<20, halfTranscoder(&calls))

	img1 := testImage(90 << 10)
	img2 := testImage(90 << 10)
	body := conversation(2, []string{img1, img2})

	rc := s.NewStreamReader(context.Background(), bytes.NewReader(body), 0)
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("shadow mode must not modify body")
	}
	waitIdle(t, s)
	if calls.Load() != 2 {
		t.Fatalf("shadow mode transcode calls=%d, want 2", calls.Load())
	}
	if snap := s.Stats(); snap["seen"] != int64(2) || snap["distinct"] != int64(2) {
		t.Fatalf("shadow stats: %v", snap)
	}
}
