package webpstage

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// ModeOff disables image transcoding.
	ModeOff = "off"
	// ModeShadow measures transcoding savings without modifying request bodies.
	ModeShadow = "shadow"
	// ModeWebP rewrites eligible PNG data URLs to WebP with first-turn format pinning.
	ModeWebP = "webp"

	// DefaultQuality is the default lossy WebP quality (1..100).
	DefaultQuality = 85

	// DefaultQueueBytes bounds the copies of new images waiting for a worker.
	DefaultQueueBytes = 64 << 20

	// MinBase64Bytes skips icons and thumbnails: transcoding them saves too little.
	MinBase64Bytes = 64 << 10

	// DefaultCacheBytes holds the WebPs of recent images in webp mode (~2000 screenshots).
	DefaultCacheBytes = 128 << 20

	// MaxSnapshotBytes bounds the L3a hot-handover snapshot payload (<= 128 MiB).
	MaxSnapshotBytes = 128 << 20

	// imageEntryBytes is what a cache entry costs besides its WebP. In shadow
	// mode, which keeps no WebP, it bounds the cache to 64Ki entries.
	imageEntryBytes = 160

	// imageStartPixelRate is the transcode speed assumed until one is measured, in
	// pixels a second a worker: about 0.2 s for a 1080p screenshot.
	imageStartPixelRate = 10e6

	// imageKeepRatio is how small the WebP must be, relative to the PNG, to be
	// worth swapping in: a lossy copy of an image that barely shrinks is no gain.
	imageKeepRatio = 0.8
)

// TranscodeFunc turns the base64 payload of a PNG data URL into the base64 of
// its WebP, or fails. It must be deterministic: the same input always gives
// the same output, on every host, so that a resent image dedups and an
// upstream prompt cache keeps matching.
type TranscodeFunc func(b64 []byte) ([]byte, error)

// DataImage is one data URL inside a JSON body: Mime is e.g. "png", and
// [Start:End] spans the base64 payload.
type DataImage struct {
	Mime       string
	Start, End int
}

var dataImagePrefix = []byte(`"data:image/`)

// FindDataImages lists the base64 image data URLs in a JSON body. A payload
// holding a JSON escape (such as \/) is left out: rewriting it would need
// unescaping. Any other stray byte fails base64 decoding later, as "failed".
func FindDataImages(body []byte) []DataImage {
	var out []DataImage
	for i := 0; ; {
		at := bytes.Index(body[i:], dataImagePrefix)
		if at < 0 {
			return out
		}
		at += i + len(dataImagePrefix)
		i = at
		semi := bytes.IndexByte(body[at:min(len(body), at+32)], ';')
		if semi <= 0 || !bytes.HasPrefix(body[at+semi:], []byte(";base64,")) {
			continue
		}
		mime := string(body[at : at+semi])
		start := at + semi + len(";base64,")
		end := bytes.IndexByte(body[start:], '"')
		if end < 0 {
			return out
		}
		end += start
		i = end
		if end > start && bytes.IndexByte(body[start:end], '\\') < 0 {
			out = append(out, DataImage{Mime: mime, Start: start, End: end})
		}
	}
}

type imageCounters struct {
	// Every image occurrence the request path saw, and of those, the ones
	// whose result was already known (the rest were queued or dropped).
	seen, seenBytes, known, knownBytes, knownWebp atomic.Int64
	// Small images and formats other than PNG, left alone.
	small, otherFormat, otherBytes atomic.Int64
	// Each distinct image the pool transcoded.
	distinct, distinctBytes, distinctWebp atomic.Int64
	kept, failed, busy, tooLarge          atomic.Int64
	nanos                                 atomic.Int64
	// Bytes of the bodies that were looked at, images or not.
	bodies, bodyBytes atomic.Int64
	// webp: occurrences sent as WebP and their PNG and WebP bytes; images
	// left PNG because they were not ready in time (late) or would not have
	// been (shed); requests that waited for new images, and for how long.
	replaced, replacedBytes, replacedWebp atomic.Int64
	late, shed                            atomic.Int64
	waits, waitNanos, waitMaxNanos        atomic.Int64
}

// ImageResult is what the cache stores for one image hash.
// When WebP is nil, the image is pinned as passthrough (original PNG).
type ImageResult struct {
	Size int    // base64 bytes: the WebP's, or the PNG's
	WebP []byte // base64 WebP to send instead; nil pins the PNG
}

type imageJob struct {
	key    [32]byte
	b64    []byte
	pixels int64
	// done is closed once the result is in the cache, or the job is called
	// off. Under mu: started once a worker took it, cancelled once called off.
	done               chan struct{}
	started, cancelled bool
}

// Config configures a Stage.
type Config struct {
	Mode       string        // ModeOff, ModeShadow, or ModeWebP
	Quality    int           // 1..100 (defaults to DefaultQuality if 0)
	Workers    int           // 1..64
	Wait       time.Duration // ModeWebP: max wait per request for new images, (0, 1m]
	QueueBytes int           // defaults to DefaultQueueBytes
	CacheBytes int           // defaults to DefaultCacheBytes (webp) or 64Ki*160 (shadow)
	Transcode  TranscodeFunc // optional override; nil uses native libwebp (or stub when !cgo)
}

// Stage measures (ModeShadow) or applies (ModeWebP) WebP re-encoding with
// pixel-rate budget scheduling and first-turn format pinning.
type Stage struct {
	mode             string
	stub             bool
	quality, workers int
	wait             time.Duration
	transcode        TranscodeFunc
	jobs             chan *imageJob
	stats            imageCounters
	decodeBudget     imageDecodeBudget

	mu           sync.Mutex
	cache        *ImageCache // sha256 of the payload -> pinned result
	pending      map[[32]byte]*imageJob
	queued       int   // bytes of the payloads in jobs not yet started
	queuedPixels int64 // pixels of the payloads in jobs not yet started
	queueLimit   int
	rate         float64 // pixels a second a worker, smoothed
	closed       bool
	wg           sync.WaitGroup
}

// New validates cfg and starts the worker pool, or returns (nil, nil) when
// Mode is ModeOff or empty.
//
// When cfg.Transcode is nil and the binary was built with CGO_ENABLED=0,
// New degrades gracefully to a stub stage that skips transcoding without error.
func New(cfg Config) (*Stage, error) {
	cacheBytes := cfg.CacheBytes
	switch cfg.Mode {
	case ModeOff, "":
		return nil, nil
	case ModeShadow:
		if cacheBytes <= 0 {
			cacheBytes = (1 << 16) * imageEntryBytes
		}
	case ModeWebP:
		if cfg.Wait <= 0 || cfg.Wait > time.Minute {
			return nil, fmt.Errorf("webpstage: bad wait %v: want (0, 1m]", cfg.Wait)
		}
		if cacheBytes <= 0 {
			cacheBytes = DefaultCacheBytes
		}
	default:
		return nil, fmt.Errorf("webpstage: bad mode %q: want off, shadow or webp", cfg.Mode)
	}
	if cfg.Quality < 1 || cfg.Quality > 100 {
		return nil, fmt.Errorf("webpstage: bad quality %d: want 1..100", cfg.Quality)
	}
	if cfg.Workers < 1 || cfg.Workers > 64 {
		return nil, fmt.Errorf("webpstage: bad workers %d: want 1..64", cfg.Workers)
	}
	queueBytes := cfg.QueueBytes
	if queueBytes <= 0 {
		queueBytes = DefaultQueueBytes
	}

	transcode := cfg.Transcode
	if transcode == nil {
		var ok bool
		transcode, ok = defaultTranscoder(cfg.Quality)
		if !ok {
			// CGO_ENABLED=0 graceful stub: skips transcoding without error.
			return &Stage{
				mode:         cfg.Mode,
				stub:         true,
				quality:      cfg.Quality,
				workers:      cfg.Workers,
				wait:         cfg.Wait,
				cache:        NewImageCache(cacheBytes),
				pending:      make(map[[32]byte]*imageJob),
				queueLimit:   queueBytes,
				rate:         imageStartPixelRate,
				decodeBudget: imageDecodeBudget{limit: DecodeBudgetMiB << 20},
			}, nil
		}
	}

	return newStage(cfg.Mode, cfg.Quality, cfg.Workers, cfg.Wait, queueBytes, cacheBytes, transcode), nil
}

func newStage(mode string, quality, workers int, wait time.Duration, queueBytes, cacheBytes int, transcode TranscodeFunc) *Stage {
	s := &Stage{
		mode:         mode,
		quality:      quality,
		workers:      workers,
		wait:         wait,
		transcode:    transcode,
		jobs:         make(chan *imageJob, queueBytes/MinBase64Bytes+1),
		cache:        NewImageCache(cacheBytes),
		pending:      make(map[[32]byte]*imageJob),
		queueLimit:   queueBytes,
		rate:         imageStartPixelRate,
		decodeBudget: imageDecodeBudget{limit: DecodeBudgetMiB << 20},
	}
	for range workers {
		s.wg.Add(1)
		go s.work()
	}
	return s
}

// Mode returns the stage's configured mode, or ModeOff if s is nil.
func (s *Stage) Mode() string {
	if s == nil || s.mode == "" {
		return ModeOff
	}
	return s.mode
}

// IsStub reports whether this stage degraded to a no-op stub (CGO_ENABLED=0
// without a custom TranscodeFunc).
func (s *Stage) IsStub() bool {
	if s == nil {
		return true
	}
	return s.stub
}

// Cache returns the underlying LRU cache.
func (s *Stage) Cache() *ImageCache {
	if s == nil {
		return nil
	}
	return s.cache
}

// Close cancels pending jobs and waits for all worker goroutines to exit.
// It is safe to call multiple times or on a nil Stage.
func (s *Stage) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	for _, job := range s.pending {
		if !job.cancelled {
			s.cancelLocked(job)
		}
	}
	if s.jobs != nil {
		close(s.jobs)
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// Process is the request-path hook: it returns the body to send without
// mutating the input slice.
func (s *Stage) Process(ctx context.Context, body []byte) []byte {
	if s == nil || s.stub {
		return body
	}
	if s.mode == ModeWebP {
		return s.rewrite(ctx, body)
	}
	s.Observe(body)
	return body
}

// pngImages lists the PNGs in body worth transcoding, counting the rest.
func (s *Stage) pngImages(body []byte) []DataImage {
	s.stats.bodies.Add(1)
	s.stats.bodyBytes.Add(int64(len(body)))
	var out []DataImage
	for _, img := range FindDataImages(body) {
		b64 := body[img.Start:img.End]
		switch {
		case img.Mime != "png":
			s.stats.otherFormat.Add(1)
			s.stats.otherBytes.Add(int64(len(b64)))
		case len(b64) < MinBase64Bytes:
			s.stats.small.Add(1)
		default:
			s.stats.seen.Add(1)
			s.stats.seenBytes.Add(int64(len(b64)))
			out = append(out, img)
		}
	}
	return out
}

func (s *Stage) countKnown(b64 []byte, r ImageResult) {
	s.stats.known.Add(1)
	s.stats.knownBytes.Add(int64(len(b64)))
	s.stats.knownWebp.Add(int64(r.Size))
}

// enqueueLocked queues a transcode of b64, or returns nil when closed or full.
func (s *Stage) enqueueLocked(key [32]byte, b64 []byte, pixels int64) *imageJob {
	if s.closed || s.queued+len(b64) > s.queueLimit {
		return nil
	}
	job := &imageJob{key: key, b64: bytes.Clone(b64), pixels: pixels, done: make(chan struct{})}
	select {
	case s.jobs <- job:
	default:
		return nil
	}
	s.pending[key] = job
	s.queued += len(b64)
	s.queuedPixels += pixels
	return job
}

// Observe accounts for the images in body (shadow mode). It neither changes
// nor keeps body.
func (s *Stage) Observe(body []byte) {
	if s == nil || s.stub {
		return
	}
	for _, img := range s.pngImages(body) {
		b64 := body[img.Start:img.End]
		key := sha256.Sum256(b64)
		s.mu.Lock()
		r, ok := s.cache.Get(key)
		if !ok && s.pending[key] == nil && !s.settleTooLargeLocked(key, b64) && s.enqueueLocked(key, b64, imagePixels(b64)) == nil {
			s.stats.busy.Add(1)
		}
		s.mu.Unlock()
		if ok {
			s.countKnown(b64, r)
		}
	}
}

// finishesInTimeLocked reports whether a new job of pixels would be done within
// left: the queue ahead is shared among the workers, the job itself is not.
// The measured per-worker rate includes budget waits and CPU contention, so
// oversubscribing cores does not multiply a fixed single-core throughput.
func (s *Stage) finishesInTimeLocked(pixels int64, left time.Duration) bool {
	if left <= 0 {
		return false
	}
	ahead := float64(s.queuedPixels) / (s.rate * float64(s.workers))
	own := float64(pixels) / s.rate
	return ahead+own <= left.Seconds()
}

// settleTooLargeLocked sheds images that cannot fit even with no other jobs.
func (s *Stage) settleTooLargeLocked(key [32]byte, b64 []byte) bool {
	if imageDecodeEstimate(b64) <= s.decodeBudget.limit {
		return false
	}
	s.stats.tooLarge.Add(1)
	s.settlePNGLocked(key, len(b64))
	return true
}

// settlePNGLocked pins key as passthrough (original PNG).
func (s *Stage) settlePNGLocked(key [32]byte, n int) {
	s.cache.Put(key, ImageResult{Size: n})
}

// rewrite returns body with each PNG whose WebP is ready by the deadline
// swapped for that WebP. It never changes body itself.
func (s *Stage) rewrite(ctx context.Context, body []byte) []byte {
	imgs := s.pngImages(body)
	if len(imgs) == 0 {
		return body
	}
	start := time.Now()
	deadline := start.Add(s.wait)
	keys := make([][32]byte, len(imgs))
	results := make(map[[32]byte]ImageResult, len(imgs))
	waiting := make(map[[32]byte]*imageJob)
	s.mu.Lock()
	for i, img := range imgs {
		b64 := body[img.Start:img.End]
		key := sha256.Sum256(b64)
		keys[i] = key
		if _, ok := results[key]; ok {
			continue
		}
		if waiting[key] != nil {
			continue
		}
		if r, ok := s.cache.Get(key); ok {
			results[key] = r
			continue
		}
		if job := s.pending[key]; job != nil {
			waiting[key] = job
			continue
		}
		if s.settleTooLargeLocked(key, b64) {
			results[key] = ImageResult{Size: len(b64)}
			continue
		}
		pixels := imagePixels(b64)
		var job *imageJob
		if s.finishesInTimeLocked(pixels, time.Until(deadline)) {
			job = s.enqueueLocked(key, b64, pixels)
		}
		if job == nil {
			// Waiting would not get it in time: back-pressure sends it
			// as it came, now and from now on.
			s.stats.shed.Add(1)
			s.settlePNGLocked(key, len(b64))
			results[key] = ImageResult{Size: len(b64)}
			continue
		}
		waiting[key] = job
	}
	s.mu.Unlock()

	if len(waiting) > 0 {
		s.awaitJobs(ctx, waiting, deadline)
		waited := int64(time.Since(start))
		s.stats.waits.Add(1)
		s.stats.waitNanos.Add(waited)
		for {
			prev := s.stats.waitMaxNanos.Load()
			if waited <= prev || s.stats.waitMaxNanos.CompareAndSwap(prev, waited) {
				break
			}
		}
		s.mu.Lock()
		for key, job := range waiting {
			if r, ok := s.cache.Get(key); ok {
				results[key] = r
				continue
			}
			if ctx.Err() != nil {
				// The client left: decide nothing on its account.
				continue
			}
			if !job.cancelled {
				// Late: call it off and send the PNG, now and from now on.
				s.cancelLocked(job)
				s.stats.late.Add(1)
				s.settlePNGLocked(key, len(job.b64))
			}
		}
		s.mu.Unlock()
	}
	return s.splice(body, imgs, keys, results)
}

// awaitJobs waits until every job is done, the deadline passes or ctx ends.
func (s *Stage) awaitJobs(ctx context.Context, jobs map[[32]byte]*imageJob, deadline time.Time) {
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for _, job := range jobs {
		select {
		case <-job.done:
		case <-timer.C:
			return
		case <-ctx.Done():
			return
		}
	}
}

// cancelLocked takes job out of the queue, or, if a worker already has it,
// makes the worker drop its result.
func (s *Stage) cancelLocked(job *imageJob) {
	job.cancelled = true
	if !job.started {
		s.queued -= len(job.b64)
		s.queuedPixels -= job.pixels
	}
	delete(s.pending, job.key)
	close(job.done)
}

// splice builds the body to send: each image with a WebP result becomes a
// WebP data URL, the rest stays as it was.
func (s *Stage) splice(body []byte, imgs []DataImage, keys [][32]byte, results map[[32]byte]ImageResult) []byte {
	const (
		oldMimeTail = "png;base64,"
		newMimeTail = "webp;base64,"
		mimeDelta   = len(newMimeTail) - len(oldMimeTail)
	)
	outLen := len(body)
	replaced := false
	for i, img := range imgs {
		if r, ok := results[keys[i]]; ok {
			s.countKnown(body[img.Start:img.End], r)
			if r.WebP != nil {
				replaced = true
				outLen += mimeDelta + len(r.WebP) - (img.End - img.Start)
			}
		}
	}
	if !replaced {
		return body
	}
	out := make([]byte, 0, outLen)
	last := 0
	for i, img := range imgs {
		r := results[keys[i]]
		if r.WebP == nil {
			continue
		}
		out = append(out, body[last:img.Start-len(oldMimeTail)]...)
		out = append(out, newMimeTail...)
		out = append(out, r.WebP...)
		last = img.End
		s.stats.replaced.Add(1)
		s.stats.replacedBytes.Add(int64(img.End - img.Start))
		s.stats.replacedWebp.Add(int64(len(r.WebP)))
	}
	return append(out, body[last:]...)
}

// work runs on a thread of its own at a lower CPU priority, so that the
// request path on the same cores comes first.
func (s *Stage) work() {
	defer s.wg.Done()
	runtime.LockOSThread()
	lowerThreadPriority()
	for job := range s.jobs {
		s.mu.Lock()
		if job.cancelled {
			s.mu.Unlock()
			continue
		}
		job.started = true
		s.queued -= len(job.b64)
		s.queuedPixels -= job.pixels
		s.mu.Unlock()
		began := time.Now()
		estimate := imageDecodeEstimate(job.b64)
		if !s.decodeBudget.acquire(estimate, job.done) {
			continue
		}
		r, ok := s.measure(job.b64)
		s.decodeBudget.release(estimate)
		took := time.Since(began)
		s.mu.Lock()
		if ok && took > 0 {
			const weight = 0.2
			s.rate = (1-weight)*s.rate + weight*float64(job.pixels)/took.Seconds()
		}
		if !job.cancelled {
			s.cache.Put(job.key, r)
			delete(s.pending, job.key)
			close(job.done)
		}
		s.mu.Unlock()
	}
}

// measure transcodes one payload and returns what a request carries for it:
// the WebP, or the original when that is not worth it, and whether transcoding
// succeeded.
func (s *Stage) measure(b64 []byte) (ImageResult, bool) {
	start := time.Now()
	out, err := s.transcode(b64)
	s.stats.nanos.Add(int64(time.Since(start)))
	r := ImageResult{Size: len(b64)}
	switch {
	case err != nil:
		s.stats.failed.Add(1)
	case float64(len(out)) > imageKeepRatio*float64(len(b64)):
		s.stats.kept.Add(1)
	default:
		r.Size = len(out)
		if s.mode == ModeWebP {
			r.WebP = out
		}
	}
	s.stats.distinct.Add(1)
	s.stats.distinctBytes.Add(int64(len(b64)))
	s.stats.distinctWebp.Add(int64(r.Size))
	return r, err == nil
}

// Stats returns a point-in-time metrics map for observability.
func (s *Stage) Stats() map[string]any {
	st := &s.stats
	ratio := func(a, b int64) float64 {
		if b == 0 {
			return 0
		}
		return float64(a) / float64(b)
	}
	perMs := func(nanos, n int64) float64 {
		if n == 0 {
			return 0
		}
		return float64(nanos) / float64(n) / 1e6
	}
	s.mu.Lock()
	cached, cacheBytes := s.cache.Len(), s.cache.Used()
	rate := s.rate
	queued := 0
	if s.jobs != nil {
		queued = len(s.jobs)
	}
	s.mu.Unlock()
	snap := map[string]any{
		"mode": s.mode, "stub": s.stub, "quality": s.quality, "workers": s.workers,
		"decode_budget_mib": DecodeBudgetMiB, "too_large": st.tooLarge.Load(),
		"bodies": st.bodies.Load(), "body_bytes": st.bodyBytes.Load(),
		"seen": st.seen.Load(), "seen_bytes": st.seenBytes.Load(),
		"known": st.known.Load(), "known_bytes": st.knownBytes.Load(), "known_webp_bytes": st.knownWebp.Load(),
		// Of every occurrence: what the origin (and the uplink to it) would save.
		"known_ratio": ratio(st.knownBytes.Load(), st.knownWebp.Load()),
		"distinct":    st.distinct.Load(), "distinct_bytes": st.distinctBytes.Load(), "distinct_webp_bytes": st.distinctWebp.Load(),
		// Of first sightings: about what the tunnel would save, since repeats
		// already cross it as references.
		"distinct_ratio": ratio(st.distinctBytes.Load(), st.distinctWebp.Load()),
		"kept":           st.kept.Load(), "failed": st.failed.Load(), "busy": st.busy.Load(),
		"small": st.small.Load(), "other_format": st.otherFormat.Load(), "other_format_bytes": st.otherBytes.Load(),
		"transcode_ms_avg": perMs(st.nanos.Load(), st.distinct.Load()), "queued": queued,
		"rate_mpix_s": rate / 1e6, "rate_kib_s": rate / FallbackPixelsPerByte / 1024,
		"cached": cached, "cache_bytes": cacheBytes,
	}
	if s.mode == ModeWebP {
		snap["wait_ms"] = s.wait.Milliseconds()
		snap["replaced"] = st.replaced.Load()
		snap["replaced_bytes"] = st.replacedBytes.Load()
		snap["replaced_webp_bytes"] = st.replacedWebp.Load()
		snap["late"] = st.late.Load()
		snap["shed"] = st.shed.Load()
		snap["waits"] = st.waits.Load()
		snap["wait_ms_avg"] = perMs(st.waitNanos.Load(), st.waits.Load())
		snap["wait_ms_max"] = float64(st.waitMaxNanos.Load()) / 1e6
	}
	return snap
}

// ImageCache is a byte-bounded LRU cache mapping original PNG base64 SHA-256
// hashes to their pinned format result (WebP bytes or passthrough PNG marker).
// It is safe for concurrent use.
type ImageCache struct {
	mu          sync.Mutex
	limit, used int
	order       *list.List
	items       map[[32]byte]*list.Element
}

type imageEntry struct {
	key [32]byte
	r   ImageResult
}

// NewImageCache creates an LRU cache bounded to limitBytes.
func NewImageCache(limitBytes int) *ImageCache {
	if limitBytes < imageEntryBytes {
		limitBytes = imageEntryBytes
	}
	return &ImageCache{
		limit: limitBytes,
		order: list.New(),
		items: make(map[[32]byte]*list.Element),
	}
}

func entryCost(r ImageResult) int { return imageEntryBytes + len(r.WebP) }

// Len returns the number of entries in the cache.
func (c *ImageCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// Used returns the approximate byte usage of entries in the cache.
func (c *ImageCache) Used() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used
}

// Limit returns the byte budget of the cache.
func (c *ImageCache) Limit() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.limit
}

// Get looks up key, promoting it to most-recently-used if present.
func (c *ImageCache) Get(key [32]byte) (ImageResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return ImageResult{}, false
	}
	c.order.MoveToFront(el)
	return el.Value.(*imageEntry).r, true
}

// Put inserts or updates key and evicts least-recently-used entries until
// the cache is within its byte limit.
func (c *ImageCache) Put(key [32]byte, r ImageResult) {
	c.mu.Lock()
	c.putLocked(key, r)
	c.mu.Unlock()
}

func (c *ImageCache) putLocked(key [32]byte, r ImageResult) {
	if el, ok := c.items[key]; ok {
		e := el.Value.(*imageEntry)
		c.used += entryCost(r) - entryCost(e.r)
		e.r = r
		c.order.MoveToFront(el)
	} else {
		c.items[key] = c.order.PushFront(&imageEntry{key: key, r: r})
		c.used += entryCost(r)
	}
	for c.used > c.limit && c.order.Len() > 1 {
		last := c.order.Back()
		e := last.Value.(*imageEntry)
		c.order.Remove(last)
		delete(c.items, e.key)
		c.used -= entryCost(e.r)
	}
}
