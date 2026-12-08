package edge_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/zji996/edgefabric/internal/edge"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/internal/hotreload"
	"github.com/zji996/edgefabric/internal/lan"
	"github.com/zji996/edgefabric/pkg/webpstage"
)

const (
	e2eHelperEnvGen    = "EDGEFABRIC_E2E_SDNOTIFY_GEN"
	e2eHelperEnvFront  = "EDGEFABRIC_E2E_SDNOTIFY_FRONT"
	e2eHelperEnvTunnel = "EDGEFABRIC_E2E_SDNOTIFY_TUNNEL"
	e2eHelperEnvAdmin  = "EDGEFABRIC_E2E_SDNOTIFY_ADMIN"
)

func e2eKeyRing(t *testing.T, secret string) *edgeproto.KeyRing {
	t.Helper()
	kr, err := edgeproto.NewKeyRing([]byte(secret), nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	return kr
}

func waitEdgeHostReady(t *testing.T, eng *edge.Engine, host string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ready, _, _ := eng.IsReady(host); ready {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	ready, reason, hc := eng.IsReady(host)
	t.Fatalf("edge %s not ready for host=%q within %v: ready=%v reason=%q healthy_carriers=%d",
		eng.FrontAddr(), host, timeout, ready, reason, hc)
}

func fetchAdminStats(t *testing.T, adminSock string) edge.StatsSnapshot {
	t.Helper()
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", adminSock)
			},
		},
	}
	resp, err := client.Get("http://unix/stats")
	if err != nil {
		t.Fatalf("GET /stats via %s: %v", adminSock, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET /stats status=%d body=%q", resp.StatusCode, string(body))
	}
	var snap edge.StatsSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode /stats: %v", err)
	}
	return snap
}

// makeSyntheticPNGBase64 builds a deterministic, rich-gradient PNG whose base64
// exceeds webpstage.MinBase64Bytes (64 KiB) and compresses well with lossy WebP.
func makeSyntheticPNGBase64(t *testing.T, seed int, width, height int) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			// Smooth gradients + mild deterministic texture so PNG is large (>100 KiB)
			// while lossy WebP shrinks well below the 0.8 keep ratio.
			r := uint8((x*255/width + seed*37 + (x^y)&0x1f) & 0xff)
			g := uint8((y*255/height + seed*59 + ((x + y) & 0x1f)) & 0xff)
			b := uint8((((x + y) * 127 / (width + height)) + seed*83 + ((x * 3 ^ y * 5) & 0x0f)) & 0xff)
			img.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
		}
	}
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestSpeed}
	if err := enc.Encode(&buf, img); err != nil {
		t.Fatalf("encode synthetic png: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(buf.Bytes())
	if len(b64) <= webpstage.MinBase64Bytes {
		t.Fatalf("synthetic png base64 too small: %d <= %d", len(b64), webpstage.MinBase64Bytes)
	}
	return b64
}

// streamingPayloadPart describes one logical piece of a deterministic huge payload.
type streamingPayloadPart struct {
	data []byte
}

// buildLargeMultiPNGTemplate constructs an O(1)-memory template that yields
// exactly totalBytes bytes containing multiple real PNG data URLs interleaved
// with deterministic conversation turns. It also computes the exact expected
// post-WebP SHA-256 and byte length using a reference webpstage.Stage.
type largePayloadSpec struct {
	prefix       []byte
	imageBlocks  [][]byte // raw PNG data-URL JSON fragments
	webpBlocks   [][]byte // expected WebP-rewritten JSON fragments
	turnBlock    []byte   // repeated deterministic turn block
	suffix       []byte
	repeatCounts []int // how many turnBlocks before each imageBlock + tail
	totalRawLen  int64
	expectedSHA  string
	expectedLen  int64
	expectedWebP int
}

func newLargeMultiPNGSpec(t *testing.T, totalBytes int64, pngB64s []string, quality int) *largePayloadSpec {
	t.Helper()

	refStage, err := webpstage.New(webpstage.Config{
		Mode:    webpstage.ModeWebP,
		Quality: quality,
		Workers: 2,
		Wait:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("reference webpstage.New: %v", err)
	}
	defer refStage.Close()

	imageBlocks := make([][]byte, len(pngB64s))
	webpBlocks := make([][]byte, len(pngB64s))
	for i, b64 := range pngB64s {
		rawFrag := []byte(fmt.Sprintf(`{"role":"user","content":"data:image/png;base64,%s"},`, b64))
		imageBlocks[i] = rawFrag

		rewritten := refStage.Process(context.Background(), rawFrag)
		if !bytes.Contains(rewritten, []byte("data:image/webp;base64,")) {
			t.Fatalf("reference webpstage did not transcode png[%d] to webp (len=%d)", i, len(rawFrag))
		}
		webpBlocks[i] = rewritten
	}

	prefix := []byte(`{"model":"e2e-200m","messages":[`)
	// Build a 16 KiB deterministic turn block (varied enough for realistic FastCDC boundaries).
	var tb bytes.Buffer
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&tb, `{"role":"user","content":"conv-block-%03d-seq-%08x-edgefabric-o1-stream-guardrail-payload-data-0123456789abcdef-%03d"},`,
			i, (i*2654435761)&0xffffffff, i*17)
	}
	turnBlock := tb.Bytes()

	fixedBytes := int64(len(prefix))
	for _, ib := range imageBlocks {
		fixedBytes += int64(len(ib))
	}
	baseTail := `{"role":"user","content":"tail-`
	tailEnd := `"}]}`
	minSuffix := int64(len(baseTail) + len(tailEnd))
	if totalBytes < fixedBytes+minSuffix {
		t.Fatalf("totalBytes=%d too small for fixedBytes=%d", totalBytes, fixedBytes)
	}

	remaining := totalBytes - fixedBytes - minSuffix
	totalRepeats := int(remaining / int64(len(turnBlock)))
	padLen := int(remaining % int64(len(turnBlock)))

	var suffixBuf bytes.Buffer
	suffixBuf.WriteString(baseTail)
	for i := 0; i < padLen; i++ {
		suffixBuf.WriteByte(byte('a' + (i % 26)))
	}
	suffixBuf.WriteString(tailEnd)
	suffix := suffixBuf.Bytes()

	// Distribute repeats evenly across (len(imageBlocks) + 1) gaps.
	gaps := len(imageBlocks) + 1
	repeatCounts := make([]int, gaps)
	basePerGap := totalRepeats / gaps
	extra := totalRepeats % gaps
	for i := 0; i < gaps; i++ {
		repeatCounts[i] = basePerGap
		if i < extra {
			repeatCounts[i]++
		}
	}

	spec := &largePayloadSpec{
		prefix:       prefix,
		imageBlocks:  imageBlocks,
		webpBlocks:   webpBlocks,
		turnBlock:    turnBlock,
		suffix:       suffix,
		repeatCounts: repeatCounts,
		totalRawLen:  totalBytes,
		expectedWebP: len(pngB64s),
	}

	// Compute exact expected post-WebP SHA-256 and byte length in O(1) memory.
	h := sha256.New()
	var expLen int64
	writeExp := func(b []byte) {
		_, _ = h.Write(b)
		expLen += int64(len(b))
	}
	writeExp(spec.prefix)
	for i := 0; i < len(spec.imageBlocks); i++ {
		for r := 0; r < spec.repeatCounts[i]; r++ {
			writeExp(spec.turnBlock)
		}
		writeExp(spec.webpBlocks[i])
	}
	for r := 0; r < spec.repeatCounts[len(spec.imageBlocks)]; r++ {
		writeExp(spec.turnBlock)
	}
	writeExp(spec.suffix)
	spec.expectedSHA = hex.EncodeToString(h.Sum(nil))
	spec.expectedLen = expLen

	return spec
}

// newRawReader returns a fresh O(1)-memory io.Reader emitting the exact totalRawLen payload.
func (s *largePayloadSpec) newRawReader() io.Reader {
	return &specStreamReader{spec: s}
}

type specStreamReader struct {
	spec      *largePayloadSpec
	stage     int // 0=prefix, 1=gap/image loop, 2=suffix, 3=done
	gapIdx    int
	repIdx    int
	inImage   bool
	cur       []byte
	curOffset int
}

func (r *specStreamReader) nextSlice() []byte {
	for {
		switch r.stage {
		case 0:
			r.stage = 1
			return r.spec.prefix
		case 1:
			if r.inImage {
				r.inImage = false
				img := r.spec.imageBlocks[r.gapIdx]
				r.gapIdx++
				r.repIdx = 0
				return img
			}
			if r.gapIdx < len(r.spec.repeatCounts) {
				if r.repIdx < r.spec.repeatCounts[r.gapIdx] {
					r.repIdx++
					return r.spec.turnBlock
				}
				if r.gapIdx < len(r.spec.imageBlocks) {
					r.inImage = true
					continue
				}
			}
			r.stage = 2
			continue
		case 2:
			r.stage = 3
			return r.spec.suffix
		default:
			return nil
		}
	}
}

func (r *specStreamReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	total := 0
	for total < len(p) {
		if r.curOffset >= len(r.cur) {
			r.cur = r.nextSlice()
			r.curOffset = 0
			if r.cur == nil {
				if total > 0 {
					return total, nil
				}
				return 0, io.EOF
			}
		}
		n := copy(p[total:], r.cur[r.curOffset:])
		r.curOffset += n
		total += n
	}
	return total, nil
}

// deterministicPatternReader streams totalBytes of deterministic structured text in O(1) memory.
type deterministicPatternReader struct {
	block     []byte
	remaining int64
	offset    int
}

func newDeterministicPatternReader(seed string, totalBytes int64) (*deterministicPatternReader, string) {
	var b bytes.Buffer
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&b, `{"seed":"%s","idx":%04d,"hash":"%08x","body":"edgefabric-guardrail-deterministic-block-%04d-0123456789abcdef"}`+"\n",
			seed, i, (i*2654435761)^len(seed), i)
	}
	block := b.Bytes()

	// Compute expected SHA-256 in O(1) memory.
	h := sha256.New()
	rem := totalBytes
	for rem > 0 {
		n := int64(len(block))
		if n > rem {
			n = rem
		}
		_, _ = h.Write(block[:n])
		rem -= n
	}
	return &deterministicPatternReader{
		block:     block,
		remaining: totalBytes,
	}, hex.EncodeToString(h.Sum(nil))
}

func (r *deterministicPatternReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	total := 0
	for total < len(p) && r.remaining > 0 {
		avail := len(r.block) - r.offset
		if int64(avail) > r.remaining {
			avail = int(r.remaining)
		}
		n := copy(p[total:], r.block[r.offset:r.offset+avail])
		r.offset += n
		if r.offset >= len(r.block) {
			r.offset = 0
		}
		r.remaining -= int64(n)
		total += n
	}
	return total, nil
}

type upstreamStreamResult struct {
	SHA256          string `json:"sha256"`
	Bytes           int64  `json:"bytes"`
	WebPCount       int    `json:"webp_count"`
	ContentEncoding string `json:"content_encoding"`
}

// countSubstringStream counts occurrences of needle across chunked reads with O(len(needle)) memory.
type substringCounter struct {
	needle []byte
	tail   []byte
	count  int
}

func newSubstringCounter(needle string) *substringCounter {
	return &substringCounter{needle: []byte(needle)}
}

func (sc *substringCounter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	combined := append(sc.tail, p...)
	sc.count += bytes.Count(combined, sc.needle)
	keep := len(sc.needle) - 1
	if keep > len(combined) {
		keep = len(combined)
	}
	sc.tail = append(sc.tail[:0], combined[len(combined)-keep:]...)
	return len(p), nil
}

// TestE2E_200MiB_O1Memory_KnownChunkedZstd validates the end-to-end streaming
// EDG2_STREAM pipeline across a real edge.Engine + real lan.Engine + real HTTP
// upstream with 200 MiB multi-PNG payloads in three wire morphologies:
//   - Known Content-Length (cold + warm)
//   - Transfer-Encoding: chunked (warm)
//   - Content-Encoding: zstd (warm)
//
// Verifies 100% deterministic SHA-256 (including PNG->WebP transcoding),
// >100:1 warm dedup ratio (wire_bytes < 2 MiB), zero edg2_missing, zero
// plaintext bypass, and O(1) bounded HeapInuse growth.
func TestE2E_200MiB_O1Memory_KnownChunkedZstd(t *testing.T) {
	const payloadSize = int64(200 << 20) // 209,715,200 B
	const host = "big200m.example.test"
	const nodeID = "lan-200m-e2e"

	kr := e2eKeyRing(t, "11112222333344445555666677778888")

	// Streaming mock upstream: never buffers the 200 MiB body in memory.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bodyReader io.Reader = r.Body
		ce := r.Header.Get("Content-Encoding")
		if strings.EqualFold(ce, "zstd") {
			zr, err := zstd.NewReader(r.Body, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
			if err != nil {
				http.Error(w, "zstd init: "+err.Error(), http.StatusBadRequest)
				return
			}
			defer zr.Close()
			bodyReader = zr
		}

		h := sha256.New()
		webpCounter := newSubstringCounter("data:image/webp;base64,")
		mw := io.MultiWriter(h, webpCounter)
		buf := make([]byte, 64<<10)
		n, err := io.CopyBuffer(mw, bodyReader, buf)
		if err != nil {
			http.Error(w, "read body: "+err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(upstreamStreamResult{
			SHA256:          hex.EncodeToString(h.Sum(nil)),
			Bytes:           n,
			WebPCount:       webpCounter.count,
			ContentEncoding: ce,
		})
	}))
	defer upstream.Close()

	edgeEng := edge.New(edge.Config{
		FrontAddr:          "127.0.0.1:0",
		TunnelAddr:         "127.0.0.1:0",
		Keys:               kr,
		StrictDedup:        true,
		OnDedupBypass:      edgeproto.BypassReject503,
		InflightLimitBytes: 64 << 20,
		IndexBytes:         32 << 20,
		RecipeBytes:        8 << 20,
		HandshakeTimeout:   5 * time.Second,
		BodyReadTimeout:    120 * time.Second,
		EDG2AckTimeout:     45 * time.Second,
		DrainTimeout:       10 * time.Second,
		WebPConfig: webpstage.Config{
			Mode:    webpstage.ModeWebP,
			Quality: 80,
			Workers: 2,
			Wait:    5 * time.Second,
		},
	})
	if err := edgeEng.Start(context.Background()); err != nil {
		t.Fatalf("edge.Start: %v", err)
	}
	t.Cleanup(func() { _ = edgeEng.Close() })

	lanEng, err := lan.New(lan.Config{
		NodeID:              nodeID,
		TunnelURL:           "http://" + edgeEng.TunnelAddr() + edge.DefaultTunnelPath,
		KeyRing:             kr,
		CarrierCount:        2,
		StaggerMin:          5 * time.Millisecond,
		StaggerMax:          10 * time.Millisecond,
		TTLMin:              5 * time.Minute,
		TTLMax:              10 * time.Minute,
		CacheBytes:          256 << 20,
		InflightBudgetBytes: 64 << 20,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{
					Host:       host,
					Upstream:   upstream.URL,
					Dedup:      edgeproto.DedupEDG2,
					Images:     edgeproto.ImageWebP,
					ImagesWait: 5 * time.Second,
					MaxBodyMiB: 256,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("lan.New: %v", err)
	}
	t.Cleanup(func() { _ = lanEng.Close() })

	startCtx, startCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer startCancel()
	if err := lanEng.Start(context.Background()); err != nil {
		t.Fatalf("lan.Start: %v", err)
	}
	if err := lanEng.WaitReady(startCtx); err != nil {
		t.Fatalf("lan.WaitReady: %v", err)
	}
	waitEdgeHostReady(t, edgeEng, host, 5*time.Second)

	// Build 4 distinct synthetic PNGs (>64 KiB base64 each) and the 200 MiB spec.
	pngs := []string{
		makeSyntheticPNGBase64(t, 1, 384, 384),
		makeSyntheticPNGBase64(t, 2, 384, 384),
		makeSyntheticPNGBase64(t, 3, 384, 384),
		makeSyntheticPNGBase64(t, 4, 384, 384),
	}
	spec := newLargeMultiPNGSpec(t, payloadSize, pngs, 80)

	client := &http.Client{
		Timeout: 180 * time.Second,
		Transport: &http.Transport{
			DisableCompression: true,
			MaxIdleConns:       4,
		},
	}

	sendStream := func(name string, mode string) (upstreamStreamResult, uint64, uint64, uint64) {
		t.Helper()
		beforeSnap := edgeEng.Stats()
		beforeNode := beforeSnap.Nodes[nodeID]

		var body io.Reader
		var contentLen int64
		var ceHeader string

		switch mode {
		case "content-length":
			body = spec.newRawReader()
			contentLen = spec.totalRawLen
		case "chunked":
			body = spec.newRawReader()
			contentLen = -1
		case "zstd":
			pr, pw := io.Pipe()
			go func() {
				zw, zerr := zstd.NewWriter(pw,
					zstd.WithEncoderLevel(zstd.SpeedFastest),
					zstd.WithLowerEncoderMem(true),
					zstd.WithEncoderConcurrency(1),
				)
				if zerr != nil {
					_ = pw.CloseWithError(zerr)
					return
				}
				buf := make([]byte, 64<<10)
				_, cerr := io.CopyBuffer(zw, spec.newRawReader(), buf)
				if cerr != nil {
					_ = zw.Close()
					_ = pw.CloseWithError(cerr)
					return
				}
				if cerr := zw.Close(); cerr != nil {
					_ = pw.CloseWithError(cerr)
					return
				}
				_ = pw.Close()
			}()
			body = pr
			contentLen = -1
			ceHeader = "zstd"
		default:
			t.Fatalf("unknown mode %q", mode)
		}

		req, err := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/v1/chat/completions", body)
		if err != nil {
			t.Fatalf("%s NewRequest: %v", name, err)
		}
		req.Host = host
		req.ContentLength = contentLen
		req.Header.Set("Content-Type", "application/json")
		if ceHeader != "" {
			req.Header.Set("Content-Encoding", ceHeader)
		}

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s POST failed: %v", name, err)
		}
		defer resp.Body.Close()
		respBody, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("%s read resp: %v", name, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status=%d want 200, body=%q", name, resp.StatusCode, string(respBody))
		}
		var res upstreamStreamResult
		if err := json.Unmarshal(respBody, &res); err != nil {
			t.Fatalf("%s unmarshal upstream result: %v (body=%q)", name, err, string(respBody))
		}

		afterSnap := edgeEng.Stats()
		afterNode := afterSnap.Nodes[nodeID]
		wireDelta := afterNode.WireBytes - beforeNode.WireBytes
		origDelta := afterNode.OrigBytes - beforeNode.OrigBytes
		missingDelta := afterNode.EDG2Missing - beforeNode.EDG2Missing

		if res.SHA256 != spec.expectedSHA {
			t.Fatalf("%s upstream SHA256 mismatch: got %s want %s (bytes=%d want=%d webp=%d)",
				name, res.SHA256, spec.expectedSHA, res.Bytes, spec.expectedLen, res.WebPCount)
		}
		if res.Bytes != spec.expectedLen {
			t.Fatalf("%s upstream bytes=%d want %d", name, res.Bytes, spec.expectedLen)
		}
		if res.WebPCount != spec.expectedWebP {
			t.Fatalf("%s upstream webp_count=%d want %d", name, res.WebPCount, spec.expectedWebP)
		}
		if afterSnap.TotalPlainBypassBytes != 0 {
			t.Fatalf("%s TotalPlainBypassBytes=%d want 0", name, afterSnap.TotalPlainBypassBytes)
		}
		if afterSnap.InflightUsed != 0 {
			t.Fatalf("%s InflightUsed=%d want 0", name, afterSnap.InflightUsed)
		}
		return res, wireDelta, origDelta, missingDelta
	}

	// Round 1 (cold): warm up ChunkCache, IndexLRU, and WebP cache with 200 MiB Content-Length.
	_, coldWire, coldOrig, coldMissing := sendStream("round1-cold-CL-200MiB", "content-length")
	t.Logf("round1-cold-CL-200MiB: orig=%d wire=%d ratio=%.2fx missing=%d",
		coldOrig, coldWire, float64(coldOrig)/float64(max(coldWire, 1)), coldMissing)

	// Measure O(1) HeapInuse across all three warm 200 MiB morphologies (after fixed cache warm-up).
	runtime.GC()
	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)

	var peakHeapInuse atomic.Uint64
	peakHeapInuse.Store(memBefore.HeapInuse)
	stopSampler := make(chan struct{})
	samplerDone := make(chan struct{})
	go func() {
		defer close(samplerDone)
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		var ms runtime.MemStats
		for {
			select {
			case <-stopSampler:
				return
			case <-ticker.C:
				runtime.ReadMemStats(&ms)
				for {
					cur := peakHeapInuse.Load()
					if ms.HeapInuse <= cur || peakHeapInuse.CompareAndSwap(cur, ms.HeapInuse) {
						break
					}
				}
			}
		}
	}()

	// Round 2a: 200 MiB Content-Length (warm).
	_, warmCLWire, warmCLOrig, warmCLMissing := sendStream("round2-warm-CL-200MiB", "content-length")
	// Round 2b: 200 MiB Transfer-Encoding: chunked (warm).
	_, warmChunkedWire, warmChunkedOrig, warmChunkedMissing := sendStream("round2-warm-chunked-200MiB", "chunked")
	// Round 2c: 200 MiB Content-Encoding: zstd (warm).
	zstdRes, warmZstdWire, warmZstdOrig, warmZstdMissing := sendStream("round2-warm-zstd-200MiB", "zstd")
	if !strings.EqualFold(zstdRes.ContentEncoding, "zstd") {
		t.Fatalf("round2-warm-zstd upstream Content-Encoding=%q want zstd", zstdRes.ContentEncoding)
	}

	close(stopSampler)
	<-samplerDone

	runtime.GC()
	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)

	var peakDeltaBytes uint64
	if p := peakHeapInuse.Load(); p > memBefore.HeapInuse {
		peakDeltaBytes = p - memBefore.HeapInuse
	}
	var afterDeltaBytes int64
	if memAfter.HeapInuse >= memBefore.HeapInuse {
		afterDeltaBytes = int64(memAfter.HeapInuse - memBefore.HeapInuse)
	} else {
		afterDeltaBytes = -int64(memBefore.HeapInuse - memAfter.HeapInuse)
	}

	checks := []struct {
		name    string
		orig    uint64
		wire    uint64
		missing uint64
	}{
		{"warm-CL-200MiB", warmCLOrig, warmCLWire, warmCLMissing},
		{"warm-chunked-200MiB", warmChunkedOrig, warmChunkedWire, warmChunkedMissing},
		{"warm-zstd-200MiB", warmZstdOrig, warmZstdWire, warmZstdMissing},
	}
	for _, c := range checks {
		ratio := float64(c.orig) / float64(max(c.wire, 1))
		t.Logf("%s: orig=%d wire_bytes=%d dedup_ratio=%.2fx edg2_missing=%d peak_heap_delta_mib=%.2f after_heap_delta_mib=%.2f",
			c.name, c.orig, c.wire, ratio, c.missing,
			float64(peakDeltaBytes)/(1<<20), float64(afterDeltaBytes)/(1<<20))
		if c.wire >= 2<<20 {
			t.Fatalf("%s wire_bytes=%d >= 2 MiB (ratio=%.2fx)", c.name, c.wire, ratio)
		}
		if ratio <= 100.0 {
			t.Fatalf("%s dedup_ratio=%.2fx <= 100x", c.name, ratio)
		}
		if c.missing != 0 {
			t.Fatalf("%s edg2_missing=%d want 0", c.name, c.missing)
		}
	}

	// Hard O(1) memory bound: peak HeapInuse delta during three 200 MiB transfers
	// (600 MiB total) must stay far below a single 200 MiB payload (< 128 MiB even under -race).
	const maxPeakDelta = 128 << 20
	if peakDeltaBytes > maxPeakDelta {
		t.Fatalf("O(1) memory guardrail violated: peak HeapInuse delta = %.2f MiB > 128 MiB (before=%.2f MiB peak=%.2f MiB)",
			float64(peakDeltaBytes)/(1<<20), float64(memBefore.HeapInuse)/(1<<20), float64(peakHeapInuse.Load())/(1<<20))
	}
	if afterDeltaBytes > 64<<20 {
		t.Fatalf("post-GC HeapInuse delta = %.2f MiB > 64 MiB (possible leak)", float64(afterDeltaBytes)/(1<<20))
	}
}

// TestE2E_StrictDedup_ZeroPlainBypass reproduces high-concurrency burst and
// malformed/oversized/unsupported traffic under strict_dedup + reject_503 and
// asserts zero plaintext bypass bytes, zero passthrough requests, zero leaks,
// and exact /stats accounting closure.
func TestE2E_StrictDedup_ZeroPlainBypass(t *testing.T) {
	const host = "strict.example.test"
	const nodeID = "lan-strict-e2e"

	kr := e2eKeyRing(t, "aaaabbbbccccddddeeeeffff00001111")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bodyReader io.Reader = r.Body
		if strings.EqualFold(r.Header.Get("Content-Encoding"), "zstd") {
			zr, err := zstd.NewReader(r.Body, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
			if err != nil {
				http.Error(w, "bad zstd", http.StatusBadRequest)
				return
			}
			defer zr.Close()
			bodyReader = zr
		}

		// On /burst, briefly throttle after reading the first 3 MiB so concurrent
		// streams hold their O(1) edge budget long enough to deterministically
		// trigger 503 busy on excess burst requests.
		buf := make([]byte, 64<<10)
		var total int64
		throttled := false
		for {
			n, err := bodyReader.Read(buf)
			if n > 0 {
				total += int64(n)
				if !throttled && r.URL.Path == "/burst" && total >= 3<<20 {
					throttled = true
					time.Sleep(180 * time.Millisecond)
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				http.Error(w, "read err", http.StatusInternalServerError)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "ok:%d", total)
	}))
	defer upstream.Close()

	adminSock := filepath.Join(t.TempDir(), "edge-admin.sock")
	edgeEng := edge.New(edge.Config{
		FrontAddr:          "127.0.0.1:0",
		TunnelAddr:         "127.0.0.1:0",
		AdminSocket:        adminSock,
		Keys:               kr,
		StrictDedup:        true,
		OnDedupBypass:      edgeproto.BypassReject503,
		InflightLimitBytes: 32 << 20,
		InflightWait:       80 * time.Millisecond,
		IndexBytes:         16 << 20,
		RecipeBytes:        4 << 20,
		HandshakeTimeout:   5 * time.Second,
		BodyReadTimeout:    60 * time.Second,
		EDG2AckTimeout:     30 * time.Second,
		DrainTimeout:       10 * time.Second,
	})
	if err := edgeEng.Start(context.Background()); err != nil {
		t.Fatalf("edge.Start: %v", err)
	}
	t.Cleanup(func() { _ = edgeEng.Close() })

	lanEng, err := lan.New(lan.Config{
		NodeID:              nodeID,
		TunnelURL:           "http://" + edgeEng.TunnelAddr() + edge.DefaultTunnelPath,
		KeyRing:             kr,
		CarrierCount:        2,
		StaggerMin:          5 * time.Millisecond,
		StaggerMax:          10 * time.Millisecond,
		TTLMin:              5 * time.Minute,
		TTLMax:              10 * time.Minute,
		CacheBytes:          64 << 20,
		InflightBudgetBytes: 64 << 20,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{
					Host:         host,
					Upstream:     upstream.URL,
					Dedup:        edgeproto.DedupEDG2,
					MaxBodyMiB:   48,
					AllowUpgrade: boolPtr(false),
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("lan.New: %v", err)
	}
	t.Cleanup(func() { _ = lanEng.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := lanEng.Start(context.Background()); err != nil {
		t.Fatalf("lan.Start: %v", err)
	}
	if err := lanEng.WaitReady(ctx); err != nil {
		t.Fatalf("lan.WaitReady: %v", err)
	}
	waitEdgeHostReady(t, edgeEng, host, 5*time.Second)

	client := &http.Client{
		Timeout: 90 * time.Second,
		Transport: &http.Transport{
			DisableCompression:  true,
			MaxIdleConns:        32,
			MaxIdleConnsPerHost: 32,
		},
	}

	var wg sync.WaitGroup
	var burst10OK, burst10Busy, burst40OK, burst40Busy atomic.Int64
	var errMu sync.Mutex
	var errs []string
	recordErr := func(format string, args ...any) {
		errMu.Lock()
		errs = append(errs, fmt.Sprintf(format, args...))
		errMu.Unlock()
	}

	// 1. Concurrent 16 x 10 MiB burst (saturates 32 MiB inflight limit -> mix of 200 and 503 busy).
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, _ := newDeterministicPatternReader(fmt.Sprintf("burst10-%d", idx), 10<<20)
			req, err := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/burst", r)
			if err != nil {
				recordErr("burst10[%d] NewRequest: %v", idx, err)
				return
			}
			req.Host = host
			req.ContentLength = 10 << 20
			resp, err := client.Do(req)
			if err != nil {
				recordErr("burst10[%d] Do: %v", idx, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusOK:
				burst10OK.Add(1)
			case http.StatusServiceUnavailable:
				burst10Busy.Add(1)
			default:
				recordErr("burst10[%d] unexpected status %d", idx, resp.StatusCode)
			}
		}(i)
	}
	wg.Wait()

	// 2. Concurrent 8 x 40 MiB burst (<= 48 MiB max_body_mib; O(1) memory, 200 or 503 busy).
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, _ := newDeterministicPatternReader(fmt.Sprintf("burst40-%d", idx), 40<<20)
			req, err := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/v1/large", r)
			if err != nil {
				recordErr("burst40[%d] NewRequest: %v", idx, err)
				return
			}
			req.Host = host
			req.ContentLength = 40 << 20
			resp, err := client.Do(req)
			if err != nil {
				recordErr("burst40[%d] Do: %v", idx, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusOK:
				burst40OK.Add(1)
			case http.StatusServiceUnavailable:
				burst40Busy.Add(1)
			default:
				recordErr("burst40[%d] unexpected status %d", idx, resp.StatusCode)
			}
		}(i)
	}

	// 3. Valid Transfer-Encoding: chunked (6 MiB -> 200 via EDG2_STREAM).
	wg.Add(1)
	go func() {
		defer wg.Done()
		r, _ := newDeterministicPatternReader("chunked-6m", 6<<20)
		req, err := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/v1/chunked", r)
		if err != nil {
			recordErr("chunked NewRequest: %v", err)
			return
		}
		req.Host = host
		req.ContentLength = -1
		resp, err := client.Do(req)
		if err != nil {
			recordErr("chunked Do: %v", err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusServiceUnavailable {
			recordErr("chunked unexpected status %d", resp.StatusCode)
		}
	}()

	// 4. Oversized 50 MiB body (> 48 MiB max_body_mib -> 413).
	wg.Add(1)
	go func() {
		defer wg.Done()
		r, _ := newDeterministicPatternReader("over-50m", 50<<20)
		req, err := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/v1/over", r)
		if err != nil {
			recordErr("over50m NewRequest: %v", err)
			return
		}
		req.Host = host
		req.ContentLength = 50 << 20
		resp, err := client.Do(req)
		if err != nil {
			recordErr("over50m Do: %v", err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			recordErr("over50m status=%d want 413", resp.StatusCode)
		}
	}()

	// 5. Corrupt Content-Encoding: zstd -> 400.
	wg.Add(1)
	go func() {
		defer wg.Done()
		corrupt := []byte("this-is-not-a-valid-zstd-frame-at-all-0123456789")
		req, err := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/v1/corrupt", bytes.NewReader(corrupt))
		if err != nil {
			recordErr("corrupt-zstd NewRequest: %v", err)
			return
		}
		req.Host = host
		req.ContentLength = int64(len(corrupt))
		req.Header.Set("Content-Encoding", "zstd")
		resp, err := client.Do(req)
		if err != nil {
			recordErr("corrupt-zstd Do: %v", err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusServiceUnavailable {
			recordErr("corrupt-zstd status=%d want 400 (or 503 under burst)", resp.StatusCode)
		}
	}()

	// 6. Zstd compression bomb (56 MiB zeros compressed to a few KiB -> expands > 48 MiB -> 413).
	var bombBuf bytes.Buffer
	zw, err := zstd.NewWriter(&bombBuf, zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		t.Fatalf("zstd bomb writer: %v", err)
	}
	zeros := make([]byte, 1<<20)
	for i := 0; i < 56; i++ {
		if _, err := zw.Write(zeros); err != nil {
			t.Fatalf("zstd bomb write: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zstd bomb close: %v", err)
	}
	bombBytes := bombBuf.Bytes()

	// 7. Unsupported Content-Encoding: br -> 503 (ce_other).
	wg.Add(1)
	go func() {
		defer wg.Done()
		body := bytes.Repeat([]byte("brotli-payload-"), 1024)
		req, err := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/v1/br", bytes.NewReader(body))
		if err != nil {
			recordErr("ce-br NewRequest: %v", err)
			return
		}
		req.Host = host
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Encoding", "br")
		resp, err := client.Do(req)
		if err != nil {
			recordErr("ce-br Do: %v", err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			recordErr("ce-br status=%d want 503", resp.StatusCode)
		}
	}()

	// 8. Disallowed Upgrade: websocket -> 403 (upgrade_disallowed).
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, err := http.NewRequest(http.MethodGet, "http://"+edgeEng.FrontAddr()+"/v1/ws", nil)
		if err != nil {
			recordErr("ws-upgrade NewRequest: %v", err)
			return
		}
		req.Host = host
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		resp, err := client.Do(req)
		if err != nil {
			recordErr("ws-upgrade Do: %v", err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			recordErr("ws-upgrade status=%d want 403", resp.StatusCode)
		}
	}()

	wg.Wait()

	// Send deterministic post-burst checks for corrupt zstd (400) and zstd bomb (413)
	// so they are guaranteed not to be shadowed by 503 busy during the 8x40 MiB burst.
	{
		corrupt := []byte("corrupt-zstd-frame-post-burst")
		req, _ := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/v1/corrupt2", bytes.NewReader(corrupt))
		req.Host = host
		req.ContentLength = int64(len(corrupt))
		req.Header.Set("Content-Encoding", "zstd")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("corrupt-zstd deterministic Do: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("corrupt-zstd status=%d want 400", resp.StatusCode)
		}
	}
	{
		req, _ := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/v1/bomb", bytes.NewReader(bombBytes))
		req.Host = host
		req.ContentLength = int64(len(bombBytes))
		req.Header.Set("Content-Encoding", "zstd")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("zstd-bomb Do: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("zstd-bomb status=%d want 413", resp.StatusCode)
		}
	}

	if len(errs) > 0 {
		t.Fatalf("strict_dedup burst errors: %v", errs)
	}

	// Verify via both Engine.Stats() and real HTTP GET /stats on admin.sock.
	snap := fetchAdminStats(t, adminSock)
	ns, ok := snap.Nodes[nodeID]
	if !ok {
		t.Fatalf("/stats missing node %q: %+v", nodeID, snap.Nodes)
	}

	t.Logf("strict_dedup summary: burst10=(ok=%d,busy=%d) burst40=(ok=%d,busy=%d) plain_bypass=%d passthrough=%d inflight=%d 413_req=%d 413_bytes=%d 400_corrupt=%d 503_by_reason=%v",
		burst10OK.Load(), burst10Busy.Load(), burst40OK.Load(), burst40Busy.Load(),
		snap.TotalPlainBypassBytes, ns.PassthroughRequests, snap.InflightUsed,
		ns.Rejected413Requests, ns.Rejected413Bytes, ns.Rejected400CorruptEncoding, ns.Rejected503ByReason)

	if snap.TotalPlainBypassBytes != 0 {
		t.Fatalf("TotalPlainBypassBytes = %d, want 0", snap.TotalPlainBypassBytes)
	}
	if ns.PassthroughRequests != 0 {
		t.Fatalf("passthrough_requests = %d, want 0", ns.PassthroughRequests)
	}
	if snap.InflightUsed != 0 {
		t.Fatalf("inflight_used = %d, want 0", snap.InflightUsed)
	}
	if ns.Rejected413Requests < 2 {
		t.Fatalf("rejected_413_requests = %d, want >= 2 (50 MiB + zstd bomb)", ns.Rejected413Requests)
	}
	if ns.Rejected413Bytes < 50<<20 {
		t.Fatalf("rejected_413_bytes = %d, want >= 50 MiB", ns.Rejected413Bytes)
	}
	if ns.Rejected400CorruptEncoding < 1 {
		t.Fatalf("rejected_400_corrupt_encoding = %d, want >= 1", ns.Rejected400CorruptEncoding)
	}
	if ns.Rejected503ByReason["busy"] < 1 {
		t.Fatalf("rejected_503_by_reason[busy] = %d, want >= 1", ns.Rejected503ByReason["busy"])
	}
	if ns.Rejected503ByReason["ce_other"] < 1 {
		t.Fatalf("rejected_503_by_reason[ce_other] = %d, want >= 1", ns.Rejected503ByReason["ce_other"])
	}
	if ns.Rejected503ByReason["upgrade_disallowed"] < 1 {
		t.Fatalf("rejected_503_by_reason[upgrade_disallowed] = %d, want >= 1", ns.Rejected503ByReason["upgrade_disallowed"])
	}
}

// TestE2E_MidStreamCacheWipe_ZeroFailureRecovery sends a 64 MiB (32-segment)
// payload and wipes lanEng.DecoderState().ReleaseAll() mid-flight around
// segment 15. Verifies 0 request errors, 200 OK, exact SHA-256 integrity,
// SEG_RETRY recovery (>0 retries), and zero plaintext bypass.
func TestE2E_MidStreamCacheWipe_ZeroFailureRecovery(t *testing.T) {
	const payloadSize = int64(64 << 20) // 64 MiB (~32 segments)
	const host = "wipe.example.test"
	const nodeID = "lan-wipe-e2e"

	kr := e2eKeyRing(t, "99998888777766665555444433332222")

	var lanEng *lan.Engine
	var armWipe atomic.Bool
	var wipeTriggered atomic.Bool

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		buf := make([]byte, 64<<10)
		var received int64
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				_, _ = h.Write(buf[:n])
				received += int64(n)
				// Around segment 15 (~30 MiB), wipe the LAN decoder cache mid-stream.
				if armWipe.Load() && received >= 30<<20 && wipeTriggered.CompareAndSwap(false, true) {
					go lanEng.DecoderState().ReleaseAll()
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				http.Error(w, "read err: "+err.Error(), http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(upstreamStreamResult{
			SHA256: hex.EncodeToString(h.Sum(nil)),
			Bytes:  received,
		})
	}))
	defer upstream.Close()

	edgeEng := edge.New(edge.Config{
		FrontAddr:          "127.0.0.1:0",
		TunnelAddr:         "127.0.0.1:0",
		Keys:               kr,
		StrictDedup:        true,
		OnDedupBypass:      edgeproto.BypassReject503,
		InflightLimitBytes: 64 << 20,
		IndexBytes:         32 << 20,
		RecipeBytes:        8 << 20,
		HandshakeTimeout:   5 * time.Second,
		BodyReadTimeout:    90 * time.Second,
		EDG2AckTimeout:     30 * time.Second,
		DrainTimeout:       10 * time.Second,
	})
	if err := edgeEng.Start(context.Background()); err != nil {
		t.Fatalf("edge.Start: %v", err)
	}
	t.Cleanup(func() { _ = edgeEng.Close() })

	var err error
	lanEng, err = lan.New(lan.Config{
		NodeID:              nodeID,
		TunnelURL:           "http://" + edgeEng.TunnelAddr() + edge.DefaultTunnelPath,
		KeyRing:             kr,
		CarrierCount:        2,
		StaggerMin:          5 * time.Millisecond,
		StaggerMax:          10 * time.Millisecond,
		TTLMin:              5 * time.Minute,
		TTLMax:              10 * time.Minute,
		CacheBytes:          128 << 20,
		InflightBudgetBytes: 64 << 20,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{
					Host:       host,
					Upstream:   upstream.URL,
					Dedup:      edgeproto.DedupEDG2,
					MaxBodyMiB: 128,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("lan.New: %v", err)
	}
	t.Cleanup(func() { _ = lanEng.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := lanEng.Start(context.Background()); err != nil {
		t.Fatalf("lan.Start: %v", err)
	}
	if err := lanEng.WaitReady(ctx); err != nil {
		t.Fatalf("lan.WaitReady: %v", err)
	}
	waitEdgeHostReady(t, edgeEng, host, 5*time.Second)

	client := &http.Client{Timeout: 120 * time.Second}
	send64MiB := func(tag string) upstreamStreamResult {
		t.Helper()
		r, wantSHA := newDeterministicPatternReader("wipe-64m", payloadSize)
		req, err := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/v1/wipe", r)
		if err != nil {
			t.Fatalf("%s NewRequest: %v", tag, err)
		}
		req.Host = host
		req.ContentLength = payloadSize
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s Do: %v", tag, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("%s read resp: %v", tag, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status=%d want 200, body=%q", tag, resp.StatusCode, string(body))
		}
		var res upstreamStreamResult
		if err := json.Unmarshal(body, &res); err != nil {
			t.Fatalf("%s unmarshal: %v (body=%q)", tag, err, string(body))
		}
		if res.SHA256 != wantSHA || res.Bytes != payloadSize {
			t.Fatalf("%s integrity mismatch: got (sha=%s, bytes=%d) want (sha=%s, bytes=%d)",
				tag, res.SHA256, res.Bytes, wantSHA, payloadSize)
		}
		return res
	}

	// Round 1: warm up both edge Known index and lan ChunkCache.
	send64MiB("round1-warm")

	// Round 2: arm mid-stream ReleaseAll() at ~30 MiB (around segment 15).
	beforeRetries := edgeEng.Stats().Nodes[nodeID].EDG2StreamSegmentRetries
	armWipe.Store(true)
	send64MiB("round2-midstream-wipe")

	if !wipeTriggered.Load() {
		t.Fatal("mid-stream ReleaseAll() was never triggered")
	}

	snap := edgeEng.Stats()
	ns := snap.Nodes[nodeID]
	retryDelta := ns.EDG2StreamSegmentRetries - beforeRetries
	t.Logf("midstream-wipe summary: segments=%d seg_retries_delta=%d edg2_missing=%d plain_bypass=%d inflight=%d",
		ns.EDG2StreamSegments, retryDelta, ns.EDG2Missing, snap.TotalPlainBypassBytes, snap.InflightUsed)

	if retryDelta == 0 {
		t.Fatalf("expected SEG_RETRY to trigger after mid-stream ReleaseAll(), got retryDelta=0")
	}
	if snap.TotalPlainBypassBytes != 0 {
		t.Fatalf("TotalPlainBypassBytes=%d want 0", snap.TotalPlainBypassBytes)
	}
	if snap.InflightUsed != 0 {
		t.Fatalf("InflightUsed=%d want 0", snap.InflightUsed)
	}
}

// TestE2E_MultiEgressTagIsolation_And_SDNotify verifies:
//  1. Multi-egress tag isolation: audio.example.test (egress_tags: ["hk"]) is
//     100% rejected with 404 on egress-rainyun and served 200 on egress-hk;
//     llm.example.test (egress_tags: ["rainyun"]) is served 200 on egress-rainyun
//     and 404 on egress-hk.
//  2. Real three-generation SIGUSR2 + sd_notify lifecycle across Gen1 -> Gen2 -> Gen3
//     against a local unixgram NOTIFY_SOCKET, including failed-upgrade recovery
//     (RELOADING=1 -> READY=1), successful handovers (RELOADING=1 -> MAINPID+READY=1),
//     and graceful shutdown (STOPPING=1).
func TestE2E_MultiEgressTagIsolation_And_SDNotify(t *testing.T) {
	t.Run("MultiEgressTagIsolation", func(t *testing.T) {
		kr := e2eKeyRing(t, "1234567890abcdef1234567890abcdef")

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read err", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(r.Host + ":" + edgeproto.ComputePreEncodeSHA256(body)))
		}))
		defer upstream.Close()

		startEgress := func(strict bool) *edge.Engine {
			eng := edge.New(edge.Config{
				FrontAddr:          "127.0.0.1:0",
				TunnelAddr:         "127.0.0.1:0",
				Keys:               kr,
				StrictDedup:        strict,
				OnDedupBypass:      edgeproto.BypassReject503,
				IndexBytes:         16 << 20,
				RecipeBytes:        4 << 20,
				InflightLimitBytes: 32 << 20,
				HandshakeTimeout:   5 * time.Second,
				EDG2AckTimeout:     10 * time.Second,
				DrainTimeout:       5 * time.Second,
			})
			if err := eng.Start(context.Background()); err != nil {
				t.Fatalf("edge.Start: %v", err)
			}
			t.Cleanup(func() { _ = eng.Close() })
			return eng
		}

		edgeRainyun := startEgress(true)
		edgeHK := startEgress(false)

		lanEng, err := lan.New(lan.Config{
			NodeID:     "lan-multi-egress-e2e",
			KeyRing:    kr,
			StaggerMin: 5 * time.Millisecond,
			StaggerMax: 10 * time.Millisecond,
			TTLMin:     5 * time.Minute,
			TTLMax:     10 * time.Minute,
			CacheBytes: 16 << 20,
			Egresses: []lan.EgressConfig{
				{
					Name:         "egress-rainyun",
					TunnelURL:    "http://" + edgeRainyun.TunnelAddr() + edge.DefaultTunnelPath,
					CarrierCount: 1,
					Tags:         []string{"rainyun"},
				},
				{
					Name:         "egress-hk",
					TunnelURL:    "http://" + edgeHK.TunnelAddr() + edge.DefaultTunnelPath,
					CarrierCount: 1,
					Tags:         []string{"hk"},
				},
			},
			InitialRoutes: &edgeproto.RoutesConfig{
				Routes: []edgeproto.Route{
					{
						Host:       "audio.example.test",
						Upstream:   upstream.URL,
						Dedup:      edgeproto.DedupZstd,
						MaxBodyMiB: 16,
						EgressTags: []string{"hk"},
					},
					{
						Host:       "llm.example.test",
						Upstream:   upstream.URL,
						Dedup:      edgeproto.DedupEDG2,
						MaxBodyMiB: 16,
						EgressTags: []string{"rainyun"},
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("lan.New: %v", err)
		}
		t.Cleanup(func() { _ = lanEng.Close() })

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := lanEng.Start(context.Background()); err != nil {
			t.Fatalf("lan.Start: %v", err)
		}
		if err := lanEng.WaitAllReady(ctx); err != nil {
			t.Fatalf("lan.WaitAllReady: %v", err)
		}

		waitEdgeHostReady(t, edgeRainyun, "llm.example.test", 5*time.Second)
		waitEdgeHostReady(t, edgeHK, "audio.example.test", 5*time.Second)

		if ready, reason, _ := edgeRainyun.IsReady("audio.example.test"); ready || reason != "route_not_found" {
			t.Fatalf("edgeRainyun should isolate audio.example.test, got ready=%v reason=%q", ready, reason)
		}
		if ready, reason, _ := edgeHK.IsReady("llm.example.test"); ready || reason != "route_not_found" {
			t.Fatalf("edgeHK should isolate llm.example.test, got ready=%v reason=%q", ready, reason)
		}

		client := &http.Client{Timeout: 10 * time.Second}
		doPost := func(frontAddr, host string, payload []byte) (int, string) {
			t.Helper()
			req, err := http.NewRequest(http.MethodPost, "http://"+frontAddr+"/v1/test", bytes.NewReader(payload))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Host = host
			req.ContentLength = int64(len(payload))
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("POST %s (%s): %v", frontAddr, host, err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read resp: %v", err)
			}
			return resp.StatusCode, string(b)
		}

		audioPayload := []byte(`{"audio":"low-dedup-binary-sample-payload"}`)
		audioHash := edgeproto.ComputePreEncodeSHA256(audioPayload)
		llmPayload := []byte(`{"model":"llm-test","messages":[{"role":"user","content":"hello rainyun"}]}`)
		llmHash := edgeproto.ComputePreEncodeSHA256(llmPayload)

		// audio.example.test hitting rainyun must 100% return 404.
		for i := 0; i < 5; i++ {
			if code, _ := doPost(edgeRainyun.FrontAddr(), "audio.example.test", audioPayload); code != http.StatusNotFound {
				t.Fatalf("audio.example.test -> rainyun iter %d: status=%d want 404", i, code)
			}
		}
		// audio.example.test hitting hk must return 200.
		if code, body := doPost(edgeHK.FrontAddr(), "audio.example.test", audioPayload); code != http.StatusOK || body != "audio.example.test:"+audioHash {
			t.Fatalf("audio.example.test -> hk: status=%d body=%q", code, body)
		}
		// llm.example.test hitting rainyun must return 200.
		if code, body := doPost(edgeRainyun.FrontAddr(), "llm.example.test", llmPayload); code != http.StatusOK || body != "llm.example.test:"+llmHash {
			t.Fatalf("llm.example.test -> rainyun: status=%d body=%q", code, body)
		}
		// llm.example.test hitting hk must return 404.
		if code, _ := doPost(edgeHK.FrontAddr(), "llm.example.test", llmPayload); code != http.StatusNotFound {
			t.Fatalf("llm.example.test -> hk: status=%d want 404", code)
		}
	})

	t.Run("ThreeGenSIGUSR2_SDNotify", func(t *testing.T) {
		tmpDir := t.TempDir()
		notifySock := filepath.Join(tmpDir, "notify.sock")
		frontSock := filepath.Join(tmpDir, "front.sock")
		tunnelSock := filepath.Join(tmpDir, "tunnel.sock")
		adminSock := filepath.Join(tmpDir, "admin.sock")

		conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notifySock, Net: "unixgram"})
		if err != nil {
			t.Fatalf("listen unixgram: %v", err)
		}
		defer conn.Close()

		msgsCh := make(chan string, 32)
		go func() {
			buf := make([]byte, 4096)
			for {
				n, rerr := conn.Read(buf)
				if rerr != nil {
					return
				}
				msgsCh <- string(buf[:n])
			}
		}()

		readNotify := func(wantSubstrs ...string) string {
			t.Helper()
			select {
			case msg := <-msgsCh:
				for _, sub := range wantSubstrs {
					if !strings.Contains(msg, sub) {
						t.Fatalf("sd_notify msg = %q, want substring %q", msg, sub)
					}
				}
				return msg
			case <-time.After(10 * time.Second):
				t.Fatalf("timed out waiting for sd_notify containing %v", wantSubstrs)
				return ""
			}
		}

		t.Setenv(hotreload.EnvNotifySocket, notifySock)
		kr := e2eKeyRing(t, "abcdef0123456789abcdef0123456789")

		gen1 := edge.New(edge.Config{
			FrontNetwork:  "unix",
			FrontAddr:     frontSock,
			TunnelNetwork: "unix",
			TunnelAddr:    tunnelSock,
			AdminSocket:   adminSock,
			Keys:          kr,
			DrainTimeout:  3 * time.Second,
		})
		if err := gen1.Start(context.Background()); err != nil {
			t.Fatalf("gen1.Start: %v", err)
		}
		t.Cleanup(func() { _ = gen1.Close() })

		// 1. Cold start -> READY=1.
		readNotify("READY=1")

		// 2. Failed upgrade -> RELOADING=1 followed by recovery READY=1.
		{
			badBin := filepath.Join(tmpDir, "missing-edgefabric-bin")
			uCtx, uCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, upErr := gen1.TriggerUpgrade(uCtx, hotreload.WithBinaryPath(badBin))
			uCancel()
			if upErr == nil {
				t.Fatal("expected failed upgrade for missing binary")
			}
			readNotify("RELOADING=1")
			readNotify("READY=1")
		}

		// 3. Real Gen1 -> Gen2 upgrade via TriggerUpgrade.
		var childPIDs []int
		t.Cleanup(func() {
			for _, pid := range childPIDs {
				if pid > 0 {
					_ = syscall.Kill(pid, syscall.SIGKILL)
				}
			}
		})

		uCtx, uCancel := context.WithTimeout(context.Background(), 15*time.Second)
		gen2PID, err := gen1.TriggerUpgrade(
			uCtx,
			hotreload.WithArgs("-test.run=^TestE2E_EdgeSDNotifyHelper$"),
			hotreload.WithExtraEnv(
				e2eHelperEnvGen+"=2",
				e2eHelperEnvFront+"="+frontSock,
				e2eHelperEnvTunnel+"="+tunnelSock,
				e2eHelperEnvAdmin+"="+adminSock,
			),
			hotreload.WithStderr(io.Discard),
		)
		uCancel()
		if err != nil {
			t.Fatalf("Gen1->Gen2 TriggerUpgrade: %v", err)
		}
		childPIDs = append(childPIDs, gen2PID)

		readNotify("RELOADING=1", "MONOTONIC_USEC=")
		// Both child (self-report on ready) and parent (handover) emit MAINPID=<gen2>\nREADY=1.
		readNotify(fmt.Sprintf("MAINPID=%d", gen2PID), "READY=1")
		readNotify(fmt.Sprintf("MAINPID=%d", gen2PID), "READY=1")

		// Verify Gen2 owns admin.sock and responds to /stats.
		_ = fetchAdminStats(t, adminSock)

		// 4. Real Gen2 -> Gen3 upgrade triggered by SIGUSR2 to Gen2.
		if err := syscall.Kill(gen2PID, syscall.SIGUSR2); err != nil {
			t.Fatalf("kill(gen2=%d, SIGUSR2): %v", gen2PID, err)
		}
		readNotify("RELOADING=1", "MONOTONIC_USEC=")
		gen3Msg := readNotify("MAINPID=", "READY=1")
		gen3PID := parseMainPID(t, gen3Msg)
		if gen3PID <= 0 || gen3PID == gen2PID {
			t.Fatalf("invalid gen3 MAINPID=%d (gen2=%d) from msg %q", gen3PID, gen2PID, gen3Msg)
		}
		readNotify(fmt.Sprintf("MAINPID=%d", gen3PID), "READY=1")
		childPIDs = append(childPIDs, gen3PID)

		// Verify Gen3 owns admin.sock and responds to /stats.
		_ = fetchAdminStats(t, adminSock)

		// 5. Graceful shutdown of Gen3 via SIGTERM -> STOPPING=1.
		if err := syscall.Kill(gen3PID, syscall.SIGTERM); err != nil {
			t.Fatalf("kill(gen3=%d, SIGTERM): %v", gen3PID, err)
		}
		readNotify("STOPPING=1")
	})
}

func parseMainPID(t *testing.T, msg string) int {
	t.Helper()
	for _, line := range strings.Split(msg, "\n") {
		if strings.HasPrefix(line, "MAINPID=") {
			pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "MAINPID=")))
			if err != nil {
				t.Fatalf("parse MAINPID from %q: %v", msg, err)
			}
			return pid
		}
	}
	t.Fatalf("MAINPID= not found in %q", msg)
	return 0
}

// TestE2E_EdgeSDNotifyHelper is self-executed by ThreeGenSIGUSR2_SDNotify to run
// real Gen2 and Gen3 edge.Engine instances inheriting UDS listeners and NOTIFY_SOCKET.
func TestE2E_EdgeSDNotifyHelper(t *testing.T) {
	gen := os.Getenv(e2eHelperEnvGen)
	if gen == "" {
		return
	}

	// Safety watchdog so an orphaned helper never lingers.
	go func() {
		time.Sleep(30 * time.Second)
		os.Exit(2)
	}()

	frontSock := os.Getenv(e2eHelperEnvFront)
	tunnelSock := os.Getenv(e2eHelperEnvTunnel)
	adminSock := os.Getenv(e2eHelperEnvAdmin)

	kr, err := edgeproto.NewKeyRing([]byte("abcdef0123456789abcdef0123456789"), nil)
	if err != nil {
		_ = hotreload.NotifyReady(err)
		os.Exit(1)
	}

	eng := edge.New(edge.Config{
		FrontNetwork:  "unix",
		FrontAddr:     frontSock,
		TunnelNetwork: "unix",
		TunnelAddr:    tunnelSock,
		AdminSocket:   adminSock,
		Keys:          kr,
		DrainTimeout:  3 * time.Second,
	})
	if err := eng.Start(context.Background()); err != nil {
		_ = hotreload.NotifyReady(err)
		os.Exit(1)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGUSR2, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	for sig := range sigCh {
		switch sig {
		case syscall.SIGUSR2:
			nextGen := "3"
			if gen == "3" {
				nextGen = "4"
			}
			uCtx, uCancel := context.WithTimeout(context.Background(), 15*time.Second)
			_, upErr := eng.TriggerUpgrade(
				uCtx,
				hotreload.WithArgs("-test.run=^TestE2E_EdgeSDNotifyHelper$"),
				hotreload.WithExtraEnv(
					e2eHelperEnvGen+"="+nextGen,
					e2eHelperEnvFront+"="+frontSock,
					e2eHelperEnvTunnel+"="+tunnelSock,
					e2eHelperEnvAdmin+"="+adminSock,
				),
				hotreload.WithStderr(io.Discard),
			)
			uCancel()
			if upErr != nil && !errors.Is(upErr, context.Canceled) {
				os.Exit(1)
			}
			// Wait briefly for Drain triggered by TriggerUpgrade to finish cleanly.
			dCtx, dCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = eng.Drain(dCtx)
			dCancel()
			os.Exit(0)

		case syscall.SIGTERM, syscall.SIGINT:
			dCtx, dCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = eng.Drain(dCtx)
			dCancel()
			os.Exit(0)
		}
	}
}
