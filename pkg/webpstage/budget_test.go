package webpstage

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// headerPayload needs no IDAT: mock codecs only inspect the dimensions.
func headerPayload(w, h uint32) []byte {
	var raw [33]byte
	copy(raw[:], "\x89PNG\r\n\x1a\n")
	binary.BigEndian.PutUint32(raw[8:12], 13)
	copy(raw[12:], "IHDR")
	binary.BigEndian.PutUint32(raw[16:20], w)
	binary.BigEndian.PutUint32(raw[20:24], h)
	raw[24], raw[25] = 8, 2
	binary.BigEndian.PutUint32(raw[29:], crc32.ChecksumIEEE(raw[12:29]))
	return base64.StdEncoding.AppendEncode(nil, raw[:])
}

func TestPNGHeaderSize(t *testing.T) {
	valid := headerPayload(4000, 3000)
	// Invalid base64 after IHDR must not be read, even with a large payload.
	withTail := append(bytes.Clone(valid), strings.Repeat("!", 1<<20)...)
	wrapped := []byte("\r\n" + string(valid[:20]) + "\r\n" + string(valid[20:]))
	for _, in := range [][]byte{valid, withTail, wrapped} {
		w, h, err := pngHeaderSize(in)
		if err != nil || w != 4000 || h != 3000 {
			t.Fatalf("dimensions %dx%d: %v", w, h, err)
		}
	}
	badCRC := bytes.Clone(valid)
	badCRC[43] = 'A'
	for name, in := range map[string][]byte{
		"empty": nil, "truncated": valid[:43],
		"non-PNG":        bytes.Repeat([]byte("QUJD"), 11),
		"invalid base64": bytes.Repeat([]byte("!"), 44),
		"bad CRC":        badCRC, "zero width": headerPayload(0, 10),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := pngHeaderSize(in); err == nil {
				t.Fatal("invalid header accepted")
			}
		})
	}
	if n := imageDecodeEstimate(valid); n != 12_000_000*DecodeBytesPerPixel || n > DecodeBudgetMiB<<20 {
		t.Fatalf("12 MP must fit: %d bytes", n)
	}
	if n := imageDecodeEstimate(headerPayload(6016, 3384)); n > DecodeBudgetMiB<<20 {
		t.Fatalf("a 6K screenshot must fit: %d bytes", n)
	}
	if n := imageDecodeEstimate(headerPayload(1<<31-1, 1<<31-1)); n <= DecodeBudgetMiB<<20 {
		t.Fatalf("huge dimensions must not overflow: %d", n)
	}
}

func waitDecodeWaiter(t *testing.T, b *imageDecodeBudget) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b.mu.Lock()
		waiting := b.changed != nil
		b.mu.Unlock()
		if waiting {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("job never waited for decode budget")
}

func receiveBudget(t *testing.T, ch <-chan bool) bool {
	t.Helper()
	select {
	case ok := <-ch:
		return ok
	case <-time.After(5 * time.Second):
		t.Fatal("budget acquisition did not finish")
		return false
	}
}

func TestImageDecodeBudget(t *testing.T) {
	b := imageDecodeBudget{limit: 100}
	if !b.acquire(60, nil) || b.used != 60 || b.acquire(101, nil) {
		t.Fatal("incorrect acquire accounting or oversized acquisition accepted")
	}
	cancel := make(chan struct{})
	defer close(cancel)
	big := make(chan bool, 1)
	go func() { big <- b.acquire(80, cancel) }()
	waitDecodeWaiter(t, &b)
	small := make(chan bool, 1)
	go func() { small <- b.acquire(20, cancel) }()
	if !receiveBudget(t, small) {
		t.Fatal("small job did not bypass big waiter")
	}
	b.release(20)
	select {
	case <-big:
		t.Fatal("big job acquired before enough bytes were freed")
	default:
	}
	b.release(60)
	if !receiveBudget(t, big) {
		t.Fatal("big job failed to acquire freed budget")
	}
	b.release(80)
	if b.used != 0 {
		t.Fatalf("leaked %d bytes", b.used)
	}
}

func TestImageDecodeBudgetCancellation(t *testing.T) {
	b := imageDecodeBudget{limit: 100}
	b.acquire(100, nil)
	cancel := make(chan struct{})
	done := make(chan bool, 1)
	go func() { done <- b.acquire(1, cancel) }()
	waitDecodeWaiter(t, &b)
	close(cancel)
	if receiveBudget(t, done) {
		t.Fatal("cancelled waiter acquired budget")
	}
	b.release(100)
	if b.used != 0 {
		t.Fatalf("cancelled job leaked %d bytes", b.used)
	}
}

func dimensionURL(w, h uint32) string {
	return "data:image/png;base64," + string(headerPayload(w, h)) + strings.Repeat("A", MinBase64Bytes)
}

func sizedDimensionURL(w, h uint32, b64Bytes int, fill byte) string {
	hdr := headerPayload(w, h)
	pad := max(b64Bytes-len(hdr), 0)
	return "data:image/png;base64," + string(hdr) + strings.Repeat(string(fill), pad)
}

func TestImageTooLargeStaysPNG(t *testing.T) {
	for _, mode := range []string{ModeShadow, ModeWebP} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int64
			s := newStage(mode, 85, 2, time.Second, 1<<20, 1<<20, halfTranscoder(&calls))
			t.Cleanup(s.Close)
			body := conversation(1, []string{dimensionURL(6000, 5000)})
			for range 2 {
				if got := s.Process(context.Background(), body); !bytes.Equal(got, body) {
					t.Fatal("over-budget image changed")
				}
			}
			waitIdle(t, s)
			snap := s.Stats()
			if calls.Load() != 0 || snap["too_large"] != int64(1) || snap["decode_budget_mib"] != DecodeBudgetMiB || snap["distinct"] != int64(0) {
				t.Fatalf("over-budget image must settle once without transcoding: calls=%d stats=%v", calls.Load(), snap)
			}
		})
	}
}

func TestImageWorkersShareDecodeBudget(t *testing.T) {
	started := make(chan int64, 3)
	release := make(chan struct{})
	defer close(release)
	s := shadowStage(t, 3, 1<<20, func(b64 []byte) ([]byte, error) {
		_, h, _ := pngHeaderSize(b64)
		started <- h
		if h == 60 {
			<-release
		}
		return b64[:1], nil
	})
	s.decodeBudget.limit = 100 * DecodeBytesPerPixel
	next := func(want int64) {
		t.Helper()
		select {
		case got := <-started:
			if got != want {
				t.Fatalf("started %d, want %d", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("job %d never started", want)
		}
	}
	s.Observe(conversation(1, []string{dimensionURL(1, 60)}))
	next(60)
	s.Observe(conversation(1, []string{dimensionURL(1, 80)}))
	waitDecodeWaiter(t, &s.decodeBudget)
	s.Observe(conversation(1, []string{dimensionURL(1, 20)}))
	next(20)
	release <- struct{}{}
	next(80)
	waitIdle(t, s)
	s.decodeBudget.mu.Lock()
	used := s.decodeBudget.used
	s.decodeBudget.mu.Unlock()
	if used != 0 {
		t.Fatalf("workers leaked %d decode bytes", used)
	}
}

func TestImagePixelsFallback(t *testing.T) {
	if got := imagePixels(headerPayload(3840, 2160)); got != 3840*2160 {
		t.Fatalf("valid IHDR: got %d pixels, want %d", got, 3840*2160)
	}
	if got := imagePixels(nil); got != 1 {
		t.Fatalf("empty payload: got %d pixels, want 1", got)
	}
	malformed := bytes.Repeat([]byte("A"), 1024)
	if got := imagePixels(malformed); got != 1024*FallbackPixelsPerByte {
		t.Fatalf("malformed payload: got %d pixels, want %d", got, 1024*FallbackPixelsPerByte)
	}
}

func TestImagePixelRatePreventsFalseShedAfter4K(t *testing.T) {
	var calls atomic.Int64
	s := webpStage(t, 1, time.Second, func(b64 []byte) ([]byte, error) {
		calls.Add(1)
		w, h, _ := pngHeaderSize(b64)
		if w*h >= 8_000_000 {
			time.Sleep(350 * time.Millisecond)
		} else {
			time.Sleep(20 * time.Millisecond)
		}
		return bytes.Clone(b64[:len(b64)/4]), nil
	})

	// 4K solid-color terminal screenshot: small byte count, high pixel count.
	small4K := sizedDimensionURL(3840, 2160, 350<<10, 'A')
	got4K := s.Process(context.Background(), conversation(1, []string{small4K}))
	if imgs := FindDataImages(got4K); len(imgs) != 1 || imgs[0].Mime != "webp" {
		t.Fatalf("4K image should transcode, got %+v (stats=%v)", imgs, s.Stats())
	}

	// Rich 1080p screenshot: large byte count (2.4 MiB), quarter the pixels.
	large1080p := sizedDimensionURL(1920, 1080, 2400<<10, 'B')
	got1080p := s.Process(context.Background(), conversation(1, []string{large1080p}))
	if imgs := FindDataImages(got1080p); len(imgs) != 1 || imgs[0].Mime != "webp" {
		t.Fatalf("1080p image was falsely shed after 4K: imgs=%+v stats=%v", imgs, s.Stats())
	}

	snap := s.Stats()
	if snap["shed"] != int64(0) || snap["replaced"] != int64(2) || calls.Load() != 2 {
		t.Fatalf("unexpected stats: calls=%d snap=%v", calls.Load(), snap)
	}
	if mpix, ok := snap["rate_mpix_s"].(float64); !ok || mpix <= 0 {
		t.Fatalf("rate_mpix_s missing or non-positive: %v", snap["rate_mpix_s"])
	}
	if kib, ok := snap["rate_kib_s"].(float64); !ok || kib <= 0 {
		t.Fatalf("rate_kib_s missing or non-positive: %v", snap["rate_kib_s"])
	}

	// Conversely, a high-pixel image that genuinely cannot finish within a tight
	// wait must still be shed even if its base64 size is small.
	var shedCalls atomic.Int64
	tight := webpStage(t, 1, 500*time.Millisecond, halfTranscoder(&shedCalls))
	// 12 MP at default 10 MP/s takes 1.2 s > 500 ms.
	tiny12MP := sizedDimensionURL(4000, 3000, 100<<10, 'C')
	body12MP := conversation(1, []string{tiny12MP})
	if got := tight.Process(context.Background(), body12MP); !bytes.Equal(got, body12MP) {
		t.Fatal("12 MP image should have been shed under 500 ms wait")
	}
	if shedCalls.Load() != 0 || tight.Stats()["shed"] != int64(1) {
		t.Fatalf("expected 1 shed and 0 transcode calls: calls=%d stats=%v", shedCalls.Load(), tight.Stats())
	}
}

func TestImageFailedTranscodeDoesNotInflateRate(t *testing.T) {
	var calls atomic.Int64
	s := webpStage(t, 1, 500*time.Millisecond, func(b64 []byte) ([]byte, error) {
		calls.Add(1)
		w, _, err := pngHeaderSize(b64)
		if err == nil && w > 16383 {
			return nil, errors.New("width exceeds webp limit")
		}
		return bytes.Clone(b64[:len(b64)/2]), nil
	})

	rateBefore := s.Stats()["rate_mpix_s"].(float64)
	for i := 0; i < 5; i++ {
		wide := sizedDimensionURL(20000, 200, 100<<10, byte('A'+i))
		body := conversation(1, []string{wide})
		if got := s.Process(context.Background(), body); !bytes.Equal(got, body) {
			t.Fatalf("iter %d: failed image should pass through unchanged", i)
		}
	}
	snap := s.Stats()
	if snap["failed"] != int64(5) {
		t.Fatalf("failed = %v, want 5", snap["failed"])
	}
	if rateAfter := snap["rate_mpix_s"].(float64); rateAfter != rateBefore {
		t.Fatalf("failed transcodes changed rate_mpix_s from %v to %v", rateBefore, rateAfter)
	}

	callsBefore := calls.Load()
	big12MP := sizedDimensionURL(4000, 3000, 100<<10, 'Z')
	body12MP := conversation(1, []string{big12MP})
	if got := s.Process(context.Background(), body12MP); !bytes.Equal(got, body12MP) {
		t.Fatal("12 MP image should still be shed after fast-failing wide images")
	}
	if calls.Load() != callsBefore || s.Stats()["shed"] != int64(1) {
		t.Fatalf("expected shed=1 without extra transcode call: calls=%d/%d snap=%v", calls.Load(), callsBefore, s.Stats())
	}
}
