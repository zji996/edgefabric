package edg2

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/klauspost/compress/zstd"
)

// EDG1 frame: "EDG1" + deflate stream of records, then 'E'.
//
//	'L' uvarint(len) bytes   literal chunk; the decoder caches it
//	'R' 32-byte sha256       chunk the decoder already holds
//
// EDG2 frame: "EDG2" + 1-byte compression flag (0=raw, 1=zstd) + record stream, then 'E'.
//
//	'L' uvarint(len) bytes           literal chunk; decoder caches sha256(bytes)[:16]
//	'R' 16-byte Key16                single cached chunk reference
//	'D' uvarint(k) <k*16B Key16>     define recipe (1<=k<=MaxRecipeChunks) and expand
//	'M' 16-byte rid                  macro reference to a previously defined recipe
const (
	FrameMagic1 = "EDG1"
	FrameMagic2 = "EDG2"

	EDG2CompRaw  byte = 0
	EDG2CompZstd byte = 1

	MinRecipeChunks = 8
	MaxRecipeChunks = 128
	recipeCutMask   = 0x1F // 1/32 cut probability -> avg ~32 chunks (~300 KiB)

	FrontEDG2Window   = 512 << 10
	DefaultEDG2Window = 1 << 20
	EncodeEDG2Window  = 2 << 20
	MaxEDG2Window     = 4 << 20
)

var (
	// ErrFrame indicates a syntactically or structurally invalid dedup frame.
	ErrFrame = errors.New("edg2: malformed dedup frame")
	// ErrUnknownVersion indicates a frame header carrying an unsupported EDG version.
	ErrUnknownVersion = errors.New("edg2: unknown frame version")
)

// Compression controls how much CPU a frame's new literal content gets.
// References to cached chunks cost the same in every mode.
type Compression int

const (
	CompressAuto    Compression = iota // EDG1: BestSpeed (+HuffmanOnly fallback); EDG2: zstd (SpeedDefault unless overridden)
	CompressHuffman                    // EDG1: HuffmanOnly; EDG2: zstd SpeedFastest
	CompressOff                        // EDG1: stored deflate; EDG2: raw uncompressed
)

// ParseCompression parses "auto", "huffman", or "off".
func ParseCompression(s string) (Compression, error) {
	switch s {
	case "auto":
		return CompressAuto, nil
	case "huffman":
		return CompressHuffman, nil
	case "off":
		return CompressOff, nil
	}
	return 0, fmt.Errorf("edg2: unknown compression %q, want auto, huffman or off", s)
}

// Options configures zstd compression for EDG2 encoding. Zero values use safe
// defaults (DefaultEDG2Window, zstd.SpeedDefault for CompressAuto).
type Options struct {
	ZstdWindow int
	ZstdLevel  zstd.EncoderLevel
}

// ValidWindow reports whether w is a valid power-of-two zstd window size for EDG2.
func ValidWindow(w int) bool {
	return w >= zstd.MinWindowSize && w <= MaxEDG2Window && w&(w-1) == 0
}

// MissingKind distinguishes a missing chunk ('C') from a missing recipe ('M').
type MissingKind byte

const (
	MissingChunk  MissingKind = 'C'
	MissingRecipe MissingKind = 'M'
)

// MissingKey identifies a single chunk or recipe absent from the decoder cache.
type MissingKey struct {
	Kind MissingKind
	Key  Key16
}

// EncodeMissingKeys serializes missing keys into the compact 17-byte-per-entry
// EDG2_MISSING wire payload (('C'|'M') || 16-byte Key16).
func EncodeMissingKeys(missing []MissingKey) []byte {
	if len(missing) == 0 {
		return nil
	}
	const entrySize = 1 + len(Key16{})
	out := make([]byte, 0, len(missing)*entrySize)
	for _, m := range missing {
		out = append(out, byte(m.Kind))
		out = append(out, m.Key[:]...)
	}
	return out
}

// DecodeMissingKeys parses an EDG2_MISSING wire payload back into MissingKey entries.
func DecodeMissingKeys(payload []byte) ([]MissingKey, error) {
	const entrySize = 1 + len(Key16{})
	if len(payload)%entrySize != 0 {
		return nil, fmt.Errorf("%w: missing payload length %d", ErrFrame, len(payload))
	}
	out := make([]MissingKey, 0, len(payload)/entrySize)
	for i := 0; i < len(payload); i += entrySize {
		kind := MissingKind(payload[i])
		if kind != MissingChunk && kind != MissingRecipe {
			return nil, fmt.Errorf("%w: unknown missing key kind %q", ErrFrame, payload[i])
		}
		var k Key16
		copy(k[:], payload[i+1:i+entrySize])
		out = append(out, MissingKey{Kind: kind, Key: k})
	}
	return out, nil
}

// EncodeResult is returned by EncodeFrame2 / EncodeFrame1 / Reframe2.
// Callers MUST invoke Settle(ok) once the decoder confirms receipt (e.g. EDG2_OK
// in 1 RTT) or when the frame fails/is abandoned.
type EncodeResult struct {
	Frame          []byte
	RefBytes       int
	LitBytes       int
	Refs           int
	Literals       int
	RecipesDefined int
	RecipesUsed    int
	// LitHashes are the chunks this frame claimed in known.
	LitHashes []Key16
	// RecipeHashes are the recipes ('D') this frame claimed in recipes.
	RecipeHashes []Key16

	known      *IndexLRU
	recipes    *IndexLRU
	mu         sync.Mutex
	onSettle   func(ok bool)
	settled    bool
	settleOnce sync.Once
}

// OnSettle registers a callback invoked once when Settle(ok) runs (for example,
// to immediately release the uncompressed request body and InflightBudget share
// upon receiving EDG2_OK in 1 RTT). If Settle has already been called, fn is
// ignored.
func (r *EncodeResult) OnSettle(fn func(ok bool)) {
	if r == nil || fn == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.settled {
		return
	}
	prev := r.onSettle
	if prev == nil {
		r.onSettle = fn
		return
	}
	r.onSettle = func(ok bool) {
		prev(ok)
		fn(ok)
	}
}

// Settle finalizes the frame's claims on known and recipes exactly once.
// When ok is true, claimed chunks and recipes become held for future frames;
// when ok is false, unheld claims are dropped. Any registered OnSettle callback
// is also invoked once. Safe to call multiple times or concurrently.
func (r *EncodeResult) Settle(ok bool) {
	if r == nil {
		return
	}
	r.settleOnce.Do(func() {
		if r.known != nil {
			r.known.Settle(r.LitHashes, ok)
		}
		if r.recipes != nil {
			r.recipes.Settle(r.RecipeHashes, ok)
		}
		r.mu.Lock()
		r.settled = true
		fn := r.onSettle
		r.onSettle = nil
		r.mu.Unlock()
		if fn != nil {
			fn(ok)
		}
	})
}

// DecodeResult is the structured output of DecodeFrame2.
type DecodeResult struct {
	Body           []byte
	MissingChunks  []Key16
	MissingRecipes []Key16
	MissingKeys    []MissingKey
}

// HasMissing reports whether any referenced chunk or recipe was absent from the decoder cache.
func (r *DecodeResult) HasMissing() bool {
	return r != nil && (len(r.MissingChunks) > 0 || len(r.MissingRecipes) > 0)
}

// ---- hot-path pools (flate, bufio, zstd) ---------------------------------

var (
	bufioWriterPool = sync.Pool{
		New: func() any { return bufio.NewWriterSize(nil, 64<<10) },
	}
	bufioReaderPool = sync.Pool{
		New: func() any { return bufio.NewReaderSize(nil, 64<<10) },
	}
	flateBestSpeedPool   sync.Pool
	flateHuffmanOnlyPool sync.Pool
	flateNoCompPool      sync.Pool
	flateReaderPool      sync.Pool
)

func getBufioWriter(w io.Writer) *bufio.Writer {
	bw := bufioWriterPool.Get().(*bufio.Writer)
	bw.Reset(w)
	return bw
}

func putBufioWriter(bw *bufio.Writer) {
	bw.Reset(nil)
	bufioWriterPool.Put(bw)
}

func getBufioReader(r io.Reader) *bufio.Reader {
	br := bufioReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func putBufioReader(br *bufio.Reader) {
	br.Reset(nil)
	bufioReaderPool.Put(br)
}

func flateWriterPoolFor(level int) *sync.Pool {
	switch level {
	case flate.BestSpeed:
		return &flateBestSpeedPool
	case flate.HuffmanOnly:
		return &flateHuffmanOnlyPool
	case flate.NoCompression:
		return &flateNoCompPool
	default:
		return nil
	}
}

func getFlateWriter(dst io.Writer, level int) (*flate.Writer, error) {
	if pool := flateWriterPoolFor(level); pool != nil {
		if v := pool.Get(); v != nil {
			zw := v.(*flate.Writer)
			zw.Reset(dst)
			return zw, nil
		}
	}
	return flate.NewWriter(dst, level)
}

func putFlateWriter(level int, zw *flate.Writer) {
	zw.Reset(nil)
	if pool := flateWriterPoolFor(level); pool != nil {
		pool.Put(zw)
	}
}

type emptyFlateReader struct{}

func (emptyFlateReader) Read([]byte) (int, error) { return 0, io.EOF }
func (emptyFlateReader) ReadByte() (byte, error)  { return 0, io.EOF }

func getFlateReader(src io.Reader) io.ReadCloser {
	if v := flateReaderPool.Get(); v != nil {
		fr := v.(io.ReadCloser)
		fr.(flate.Resetter).Reset(src, nil)
		return fr
	}
	return flate.NewReader(src)
}

func putFlateReader(fr io.ReadCloser) {
	fr.(flate.Resetter).Reset(emptyFlateReader{}, nil)
	flateReaderPool.Put(fr)
}

// zstdEncPool is a strictly bounded channel pool of single-threaded *zstd.Encoder
// instances, preventing unbounded window-memory growth.
type zstdEncKey struct {
	level  zstd.EncoderLevel
	window int
}

type zstdEncPool struct {
	ch      chan *zstd.Encoder
	created atomic.Int32
	cap     int32
	level   zstd.EncoderLevel
	window  int
}

var zstdEncPools sync.Map // zstdEncKey -> *zstdEncPool

func frameZstdPoolCap() int {
	return max(2, min(4, runtime.GOMAXPROCS(0)))
}

func getZstdEncPool(level zstd.EncoderLevel, window int) *zstdEncPool {
	key := zstdEncKey{level: level, window: window}
	if v, ok := zstdEncPools.Load(key); ok {
		return v.(*zstdEncPool)
	}
	n := frameZstdPoolCap()
	p := &zstdEncPool{
		ch:     make(chan *zstd.Encoder, n),
		cap:    int32(n),
		level:  level,
		window: window,
	}
	actual, _ := zstdEncPools.LoadOrStore(key, p)
	return actual.(*zstdEncPool)
}

func (p *zstdEncPool) get() (*zstd.Encoder, error) {
	select {
	case enc := <-p.ch:
		return enc, nil
	default:
	}
	for {
		n := p.created.Load()
		if n >= p.cap {
			return <-p.ch, nil
		}
		if p.created.CompareAndSwap(n, n+1) {
			enc, err := zstd.NewWriter(nil,
				zstd.WithEncoderLevel(p.level),
				zstd.WithWindowSize(p.window),
				zstd.WithEncoderConcurrency(1),
				zstd.WithLowerEncoderMem(true),
				zstd.WithEncoderCRC(false),
				zstd.WithAllLitEntropyCompression(true),
			)
			if err != nil {
				p.created.Add(-1)
				return nil, err
			}
			return enc, nil
		}
	}
}

func (p *zstdEncPool) put(enc *zstd.Encoder) {
	enc.Reset(nil)
	p.ch <- enc
}

// zstdDecPool is a bounded channel pool of single-threaded streaming *zstd.Decoder
// instances for EDG2 decoding.
type zstdDecPool struct {
	ch      chan *zstd.Decoder
	created atomic.Int32
	cap     int32
}

var frameZstdDecPool = sync.OnceValue(func() *zstdDecPool {
	n := frameZstdPoolCap()
	return &zstdDecPool{
		ch:  make(chan *zstd.Decoder, n),
		cap: int32(n),
	}
})

func (p *zstdDecPool) get() (*zstd.Decoder, error) {
	select {
	case dec := <-p.ch:
		return dec, nil
	default:
	}
	for {
		n := p.created.Load()
		if n >= p.cap {
			return <-p.ch, nil
		}
		if p.created.CompareAndSwap(n, n+1) {
			dec, err := zstd.NewReader(nil,
				zstd.WithDecoderConcurrency(1),
				zstd.WithDecoderLowmem(true),
				zstd.WithDecoderMaxWindow(MaxEDG2Window),
			)
			if err != nil {
				p.created.Add(-1)
				return nil, err
			}
			return dec, nil
		}
	}
}

func (p *zstdDecPool) put(dec *zstd.Decoder) {
	dec.Reset(nil)
	p.ch <- dec
}

// ---- EDG1 ----------------------------------------------------------------

// EncodeFrame1 replaces chunks the peer is believed to hold with 32-byte EDG1
// references. Records are streamed into the deflater from body, keeping peak
// allocation within ~1x the body size.
func EncodeFrame1(body []byte, known *IndexLRU, mode Compression) (*EncodeResult, error) {
	res := &EncodeResult{known: known}
	pieces := Chunk(body)
	n := len(pieces)
	sums := make([]Hash32, n)
	keys := make([]Key16, n)
	sizes := make([]int, n)
	states := make([]uint8, n)
	for i, piece := range pieces {
		sum := sha256.Sum256(piece)
		sums[i] = sum
		keys[i] = Key16FromHash32(sum)
		sizes[i] = len(piece)
	}
	res.LitHashes = known.ClaimBatch(keys, sizes, states)
	size := 1 // closing 'E'
	for i, piece := range pieces {
		if states[i] != ChunkLiteral {
			size += 1 + len(Hash32{})
			res.Refs++
			res.RefBytes += len(piece)
			continue
		}
		size += 1 + uvarintLen(uint64(len(piece))) + len(piece)
		res.Literals++
		res.LitBytes += len(piece)
	}
	writeRecords := func(w io.Writer) error {
		bw := getBufioWriter(w)
		defer putBufioWriter(bw)
		var tmp [binary.MaxVarintLen64]byte
		for i, piece := range pieces {
			if states[i] != ChunkLiteral {
				bw.WriteByte('R')
				bw.Write(sums[i][:])
				continue
			}
			bw.WriteByte('L')
			bw.Write(tmp[:binary.PutUvarint(tmp[:], uint64(len(piece)))])
			bw.Write(piece)
		}
		bw.WriteByte('E')
		return bw.Flush()
	}
	level := flate.BestSpeed
	switch mode {
	case CompressHuffman:
		level = flate.HuffmanOnly
	case CompressOff:
		level = flate.NoCompression
	}
	buf := bytes.NewBuffer(make([]byte, 0, len(FrameMagic1)+size+size/64+64))
	if err := deflateFrame(buf, writeRecords, level); err != nil {
		res.Settle(false)
		return nil, err
	}
	if mode == CompressAuto && buf.Len()*10 > size*9 {
		buf.Reset()
		if err := deflateFrame(buf, writeRecords, flate.HuffmanOnly); err != nil {
			res.Settle(false)
			return nil, err
		}
	}
	res.Frame = buf.Bytes()
	return res, nil
}

func uvarintLen(x uint64) int {
	var tmp [binary.MaxVarintLen64]byte
	return binary.PutUvarint(tmp[:], x)
}

func deflateFrame(buf *bytes.Buffer, writeRecords func(io.Writer) error, level int) error {
	buf.WriteString(FrameMagic1)
	zw, err := getFlateWriter(buf, level)
	if err != nil {
		return err
	}
	defer putFlateWriter(level, zw)
	if err := writeRecords(zw); err != nil {
		return err
	}
	return zw.Close()
}

// DecodeFrame1 rebuilds an EDG1 body. Literals are cached even when some
// references are missing, so missing 32-byte hashes can be returned to the encoder.
func DecodeFrame1(frame []byte, want int, cache *ChunkCache) (body []byte, missing []Hash32, err error) {
	if want < 0 || len(frame) < len(FrameMagic1) {
		return nil, nil, ErrFrame
	}
	if string(frame[:len(FrameMagic1)]) != FrameMagic1 {
		if string(frame[:3]) == "EDG" {
			return nil, nil, fmt.Errorf("%w: %w: %q", ErrFrame, ErrUnknownVersion, string(frame[:4]))
		}
		return nil, nil, ErrFrame
	}
	maxChunks := want/MinChunk + 2
	maxStream := int64(want) + int64(maxChunks)*int64(1+binary.MaxVarintLen64+len(Hash32{})) + 64
	fr := getFlateReader(bytes.NewReader(frame[len(FrameMagic1):]))
	defer putFlateReader(fr)
	r := getBufioReader(io.LimitReader(fr, maxStream))
	defer putBufioReader(r)

	out := make([]byte, 0, want)
	var knownBytes, chunksSeen int
	for {
		tag, err := r.ReadByte()
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrFrame, err)
		}
		switch tag {
		case 'E':
			if len(missing) == 0 && len(out) != want {
				return nil, nil, fmt.Errorf("%w: length %d, want %d", ErrFrame, len(out), want)
			}
			if len(missing) > 0 {
				return nil, missing, nil
			}
			return out, nil, nil
		case 'L':
			chunksSeen++
			if chunksSeen > maxChunks {
				return nil, nil, fmt.Errorf("%w: too many chunks", ErrFrame)
			}
			n, err := binary.ReadUvarint(r)
			if err != nil || n == 0 || n > MaxChunk {
				return nil, nil, fmt.Errorf("%w: literal length", ErrFrame)
			}
			knownBytes += int(n)
			if knownBytes > want {
				return nil, nil, fmt.Errorf("%w: overrun", ErrFrame)
			}
			piece := make([]byte, n)
			if _, err := io.ReadFull(r, piece); err != nil {
				return nil, nil, fmt.Errorf("%w: literal body", ErrFrame)
			}
			cache.Put(Hash16(piece), len(piece), piece)
			if len(missing) == 0 {
				out = append(out, piece...)
			}
		case 'R':
			chunksSeen++
			if chunksSeen > maxChunks {
				return nil, nil, fmt.Errorf("%w: too many chunks", ErrFrame)
			}
			var sum Hash32
			if _, err := io.ReadFull(r, sum[:]); err != nil {
				return nil, nil, fmt.Errorf("%w: reference", ErrFrame)
			}
			piece, ok := cache.Get(Key16FromHash32(sum))
			if !ok {
				missing = append(missing, sum)
				continue
			}
			knownBytes += len(piece)
			if knownBytes > want {
				return nil, nil, fmt.Errorf("%w: overrun", ErrFrame)
			}
			if len(missing) == 0 {
				out = append(out, piece...)
			}
		default:
			return nil, nil, fmt.Errorf("%w: tag %q", ErrFrame, tag)
		}
	}
}

// ---- EDG2 ----------------------------------------------------------------

type edg2Rec struct {
	tag   byte // 'L', 'R', 'D', 'M'
	start int  // piece index for 'L', 'R', 'D'
	count int  // chunk count for 'D'
	rid   Key16
}

type pendingRecipe struct {
	slot  int
	start int
	count int
}

// EncodeFrame2 builds an EDG2 frame with 16-byte chunk references, two-level
// recipes ('D'/'M') over contiguous confirmed-held chunk runs, and streaming
// zstd compression (with AllLitEntropyCompression enabled).
func EncodeFrame2(body []byte, known, recipes *IndexLRU, mode Compression, opts Options) (*EncodeResult, error) {
	pieces := Chunk(body)
	n := len(pieces)
	keys := make([]Key16, n)
	sizes := make([]int, n)
	for i, piece := range pieces {
		keys[i] = Hash16(piece)
		sizes[i] = len(piece)
	}
	return encodePieces2(pieces, keys, sizes, known, recipes, nil, mode, opts)
}

// EncodeSegment2 encodes a pre-chunked SegmentView into dst[:0] using this
// state's Known and Recipes indexes without re-chunking or re-hashing pieces.
// Callers must invoke res.Settle(true) once the decoder acknowledges the segment
// so subsequent segments can reference its chunks immediately.
func (s *EncoderState) EncodeSegment2(seg SegmentView, dst []byte, mode Compression, opts Options) (*EncodeResult, error) {
	if s == nil || s.Known == nil {
		return nil, fmt.Errorf("%w: nil encoder state", ErrFrame)
	}
	if len(seg.Pieces) != len(seg.Keys) || len(seg.Pieces) != len(seg.Sizes) {
		return nil, fmt.Errorf("%w: segment metadata length mismatch", ErrFrame)
	}
	return encodePieces2(seg.Pieces, seg.Keys, seg.Sizes, s.Known, s.Recipes, dst, mode, opts)
}

// EncodeLiteralSegment2 encodes all chunks in seg as literal ('L') records with
// zero chunk/recipe references ('R'/'D'/'M'), compressed into a standard EDG2
// frame written into dst[:0]. Used as the guaranteed-convergent fallback frame
// on extreme retries so the decoder caches every chunk without sending raw plaintext.
func EncodeLiteralSegment2(seg SegmentView, dst []byte, mode Compression, opts Options) ([]byte, error) {
	pieces := seg.Pieces
	if len(pieces) == 0 && len(seg.Plain) > 0 {
		pieces = Chunk(seg.Plain)
	}
	estSize := 1 // closing 'E'
	for _, piece := range pieces {
		estSize += 1 + uvarintLen(uint64(len(piece))) + len(piece)
	}
	writeRecords := func(bw *bufio.Writer) error {
		var tmp [binary.MaxVarintLen64]byte
		for _, piece := range pieces {
			bw.WriteByte('L')
			bw.Write(tmp[:binary.PutUvarint(tmp[:], uint64(len(piece)))])
			bw.Write(piece)
		}
		bw.WriteByte('E')
		return bw.Flush()
	}
	return writeEDG2Frame(dst, estSize, writeRecords, mode, opts)
}

func encodePieces2(pieces [][]byte, keys []Key16, sizes []int, known, recipes *IndexLRU, dst []byte, mode Compression, opts Options) (*EncodeResult, error) {
	res := &EncodeResult{known: known, recipes: recipes}
	n := len(pieces)
	states := make([]uint8, n)
	res.LitHashes = known.ClaimBatch(keys, sizes, states)

	// Plan records from body pieces without copying any payload bytes.
	recs := make([]edg2Rec, 0, n/4+16)
	var candMeta []pendingRecipe
	var candKeys []Key16
	var candSizes []int

	size := 1 // closing 'E'
	i := 0
	for i < n {
		switch states[i] {
		case ChunkLiteral:
			recs = append(recs, edg2Rec{tag: 'L', start: i})
			size += 1 + uvarintLen(uint64(len(pieces[i]))) + len(pieces[i])
			res.Literals++
			res.LitBytes += len(pieces[i])
			i++
		case ChunkInFrame:
			// Repeat of a literal earlier in this frame: emit 'R' only, never a recipe.
			recs = append(recs, edg2Rec{tag: 'R', start: i})
			size += 1 + len(Key16{})
			res.Refs++
			res.RefBytes += len(pieces[i])
			i++
		case ChunkHeld:
			runStart := i
			for i < n && states[i] == ChunkHeld {
				res.Refs++
				res.RefBytes += len(pieces[i])
				i++
			}
			runEnd := i
			if recipes == nil {
				for j := runStart; j < runEnd; j++ {
					recs = append(recs, edg2Rec{tag: 'R', start: j})
					size += 1 + len(Key16{})
				}
				continue
			}
			// Content-defined recipe boundaries over the contiguous held run.
			segStart := runStart
			for j := runStart; j < runEnd; j++ {
				segLen := j - segStart + 1
				if segLen >= MinRecipeChunks && (segLen == MaxRecipeChunks || binary.LittleEndian.Uint16(keys[j][:2])&recipeCutMask == 0) {
					slot := len(recs)
					recs = append(recs, edg2Rec{})
					candMeta = append(candMeta, pendingRecipe{slot: slot, start: segStart, count: segLen})
					candKeys = append(candKeys, RecipeID(keys[segStart:j+1]))
					candSizes = append(candSizes, RecipeEntryBytes+segLen*len(Key16{}))
					segStart = j + 1
				}
			}
			tailLen := runEnd - segStart
			if tailLen >= MinRecipeChunks {
				slot := len(recs)
				recs = append(recs, edg2Rec{})
				candMeta = append(candMeta, pendingRecipe{slot: slot, start: segStart, count: tailLen})
				candKeys = append(candKeys, RecipeID(keys[segStart:runEnd]))
				candSizes = append(candSizes, RecipeEntryBytes+tailLen*len(Key16{}))
			} else {
				for j := segStart; j < runEnd; j++ {
					recs = append(recs, edg2Rec{tag: 'R', start: j})
					size += 1 + len(Key16{})
				}
			}
		}
	}

	if len(candKeys) > 0 {
		rStates := make([]uint8, len(candKeys))
		res.RecipeHashes = recipes.ClaimBatch(candKeys, candSizes, rStates)
		for j, meta := range candMeta {
			if rStates[j] == ChunkLiteral {
				recs[meta.slot] = edg2Rec{tag: 'D', start: meta.start, count: meta.count}
				size += 1 + uvarintLen(uint64(meta.count)) + meta.count*len(Key16{})
				res.RecipesDefined++
			} else {
				recs[meta.slot] = edg2Rec{tag: 'M', rid: candKeys[j]}
				size += 1 + len(Key16{})
				res.RecipesUsed++
			}
		}
	}

	writeRecords := func(bw *bufio.Writer) error {
		var tmp [binary.MaxVarintLen64]byte
		for _, rec := range recs {
			switch rec.tag {
			case 'L':
				piece := pieces[rec.start]
				bw.WriteByte('L')
				bw.Write(tmp[:binary.PutUvarint(tmp[:], uint64(len(piece)))])
				bw.Write(piece)
			case 'R':
				bw.WriteByte('R')
				bw.Write(keys[rec.start][:])
			case 'D':
				bw.WriteByte('D')
				bw.Write(tmp[:binary.PutUvarint(tmp[:], uint64(rec.count))])
				for k := 0; k < rec.count; k++ {
					bw.Write(keys[rec.start+k][:])
				}
			case 'M':
				bw.WriteByte('M')
				bw.Write(rec.rid[:])
			}
		}
		bw.WriteByte('E')
		return bw.Flush()
	}

	frame, err := writeEDG2Frame(dst, size, writeRecords, mode, opts)
	if err != nil {
		res.Settle(false)
		return nil, err
	}
	res.Frame = frame
	return res, nil
}

func writeEDG2Frame(dst []byte, estSize int, writeRecords func(*bufio.Writer) error, mode Compression, opts Options) ([]byte, error) {
	if mode == CompressOff {
		var out []byte
		if dst != nil {
			out = dst[:0]
		} else {
			out = make([]byte, 0, len(FrameMagic2)+1+estSize)
		}
		buf := bytes.NewBuffer(out)
		buf.WriteString(FrameMagic2)
		buf.WriteByte(EDG2CompRaw)
		bw := getBufioWriter(buf)
		err := writeRecords(bw)
		putBufioWriter(bw)
		if err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}

	level := opts.ZstdLevel
	if mode == CompressHuffman {
		level = zstd.SpeedFastest
	} else if level == 0 {
		level = zstd.SpeedDefault
	}
	window := opts.ZstdWindow
	if !ValidWindow(window) {
		window = DefaultEDG2Window
	}

	pool := getZstdEncPool(level, window)
	enc, err := pool.get()
	if err != nil {
		return nil, err
	}
	defer pool.put(enc)

	var out []byte
	if dst != nil {
		out = dst[:0]
	} else {
		out = make([]byte, 0, len(FrameMagic2)+1+estSize+estSize/64+64)
	}
	buf := bytes.NewBuffer(out)
	buf.WriteString(FrameMagic2)
	buf.WriteByte(EDG2CompZstd)
	enc.Reset(buf)

	bw := getBufioWriter(enc)
	werr := writeRecords(bw)
	putBufioWriter(bw)
	cerr := enc.Close()
	if werr != nil {
		return nil, werr
	}
	if cerr != nil {
		return nil, cerr
	}
	return buf.Bytes(), nil
}

// ApplyMissing evicts the chunk and recipe keys reported in an EDG2_MISSING
// response from the encoder's known and recipes indexes.
func ApplyMissing(known, recipes *IndexLRU, missing []MissingKey) {
	for _, m := range missing {
		switch m.Kind {
		case MissingChunk:
			if known != nil {
				known.Remove(m.Key)
			}
		case MissingRecipe:
			if recipes != nil {
				recipes.Remove(m.Key)
			}
		}
	}
}

// Reframe2 applies missing chunk/recipe notifications from EDG2_MISSING and
// re-encodes body into a fresh EDG2 frame so only absent chunks or recipe
// definitions travel again.
func Reframe2(body []byte, known, recipes *IndexLRU, missing []MissingKey, mode Compression, opts Options) (*EncodeResult, error) {
	ApplyMissing(known, recipes, missing)
	return EncodeFrame2(body, known, recipes, mode, opts)
}

// DecodeFrame2 rebuilds an EDG2 body. Literals and defined recipes are cached
// even when some references are missing, and every hit on 'M' refreshes the
// underlying chunk LRU. If any chunk inside 'M' is missing, both the missing
// chunk(s) and the recipe ID are reported and the recipe is evicted so a single
// EDG2_MISSING reframe converges cleanly.
func DecodeFrame2(frame []byte, want int, cache *ChunkCache, recipes *RecipeLRU) (*DecodeResult, error) {
	return decodeFrame2(frame, want, cache, recipes, nil)
}

// DecodeSegment2 decodes a single-segment EDG2 frame into dst[:0], reusing the
// caller's backing slice when cap(dst) >= want to avoid per-segment heap allocations.
func (d *DecoderState) DecodeSegment2(frame []byte, want int, dst []byte) (*DecodeResult, error) {
	if d == nil || d.Cache == nil {
		return nil, fmt.Errorf("%w: nil decoder state", ErrFrame)
	}
	return decodeFrame2(frame, want, d.Cache, d.Recipes, dst)
}

func decodeFrame2(frame []byte, want int, cache *ChunkCache, recipes *RecipeLRU, dst []byte) (*DecodeResult, error) {
	if want < 0 || len(frame) < len(FrameMagic2)+1 {
		if len(frame) >= 4 && string(frame[:3]) == "EDG" && string(frame[:4]) != FrameMagic2 {
			return nil, fmt.Errorf("%w: %w: %q", ErrFrame, ErrUnknownVersion, string(frame[:4]))
		}
		return nil, ErrFrame
	}
	if string(frame[:len(FrameMagic2)]) != FrameMagic2 {
		if string(frame[:3]) == "EDG" {
			return nil, fmt.Errorf("%w: %w: %q", ErrFrame, ErrUnknownVersion, string(frame[:4]))
		}
		return nil, ErrFrame
	}
	maxChunks := want/MinChunk + 2
	maxStream := int64(want) + int64(maxChunks)*int64(1+binary.MaxVarintLen64+len(Hash32{})) + 64
	payload := frame[len(FrameMagic2)+1:]
	var src io.Reader
	switch frame[len(FrameMagic2)] {
	case EDG2CompRaw:
		src = bytes.NewReader(payload)
	case EDG2CompZstd:
		pool := frameZstdDecPool()
		dec, err := pool.get()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrFrame, err)
		}
		defer pool.put(dec)
		if err := dec.Reset(bytes.NewReader(payload)); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrFrame, err)
		}
		src = dec
	default:
		return nil, fmt.Errorf("%w: compression %d", ErrFrame, frame[len(FrameMagic2)])
	}

	r := getBufioReader(io.LimitReader(src, maxStream))
	defer putBufioReader(r)

	res := &DecodeResult{}
	var seenMissingChunks map[Key16]struct{}
	var seenMissingRecipes map[Key16]struct{}
	addMissingChunk := func(h Key16) {
		if seenMissingChunks == nil {
			seenMissingChunks = make(map[Key16]struct{})
		}
		if _, dup := seenMissingChunks[h]; !dup {
			seenMissingChunks[h] = struct{}{}
			res.MissingChunks = append(res.MissingChunks, h)
			res.MissingKeys = append(res.MissingKeys, MissingKey{Kind: MissingChunk, Key: h})
		}
	}
	addMissingRecipe := func(rid Key16) {
		if seenMissingRecipes == nil {
			seenMissingRecipes = make(map[Key16]struct{})
		}
		if _, dup := seenMissingRecipes[rid]; !dup {
			seenMissingRecipes[rid] = struct{}{}
			res.MissingRecipes = append(res.MissingRecipes, rid)
			res.MissingKeys = append(res.MissingKeys, MissingKey{Kind: MissingRecipe, Key: rid})
		}
	}

	var out []byte
	if dst != nil && cap(dst) >= want {
		out = dst[:0]
	} else {
		out = make([]byte, 0, want)
	}
	var knownBytes, chunksSeen int
	var rawHashes [MaxRecipeChunks * 16]byte
	for {
		tag, err := r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrFrame, err)
		}
		switch tag {
		case 'E':
			if !res.HasMissing() {
				if len(out) != want {
					return nil, fmt.Errorf("%w: length %d, want %d", ErrFrame, len(out), want)
				}
				res.Body = out
			}
			return res, nil
		case 'L':
			chunksSeen++
			if chunksSeen > maxChunks {
				return nil, fmt.Errorf("%w: too many chunks", ErrFrame)
			}
			n, err := binary.ReadUvarint(r)
			if err != nil || n == 0 || n > MaxChunk {
				return nil, fmt.Errorf("%w: literal length", ErrFrame)
			}
			knownBytes += int(n)
			if knownBytes > want {
				return nil, fmt.Errorf("%w: overrun", ErrFrame)
			}
			piece := make([]byte, n)
			if _, err := io.ReadFull(r, piece); err != nil {
				return nil, fmt.Errorf("%w: literal body", ErrFrame)
			}
			cache.Put(Hash16(piece), len(piece), piece)
			if !res.HasMissing() {
				out = append(out, piece...)
			}
		case 'R':
			chunksSeen++
			if chunksSeen > maxChunks {
				return nil, fmt.Errorf("%w: too many chunks", ErrFrame)
			}
			var key Key16
			if _, err := io.ReadFull(r, key[:]); err != nil {
				return nil, fmt.Errorf("%w: reference", ErrFrame)
			}
			piece, ok := cache.Get(key)
			if !ok {
				addMissingChunk(key)
				continue
			}
			knownBytes += len(piece)
			if knownBytes > want {
				return nil, fmt.Errorf("%w: overrun", ErrFrame)
			}
			if !res.HasMissing() {
				out = append(out, piece...)
			}
		case 'D':
			k, err := binary.ReadUvarint(r)
			if err != nil || k == 0 || k > MaxRecipeChunks {
				return nil, fmt.Errorf("%w: recipe count", ErrFrame)
			}
			chunksSeen += int(k)
			if chunksSeen > maxChunks {
				return nil, fmt.Errorf("%w: too many chunks", ErrFrame)
			}
			need := int(k) * len(Key16{})
			if _, err := io.ReadFull(r, rawHashes[:need]); err != nil {
				return nil, fmt.Errorf("%w: recipe body", ErrFrame)
			}
			hashes := make([]Key16, k)
			for i := 0; i < int(k); i++ {
				copy(hashes[i][:], rawHashes[i*len(Key16{}):])
			}
			rid := RecipeID(hashes)
			if recipes != nil {
				recipes.Put(rid, hashes)
			}
			for _, h := range hashes {
				piece, ok := cache.Get(h)
				if !ok {
					addMissingChunk(h)
					continue
				}
				knownBytes += len(piece)
				if knownBytes > want {
					return nil, fmt.Errorf("%w: overrun", ErrFrame)
				}
				if !res.HasMissing() {
					out = append(out, piece...)
				}
			}
		case 'M':
			var rid Key16
			if _, err := io.ReadFull(r, rid[:]); err != nil {
				return nil, fmt.Errorf("%w: recipe reference", ErrFrame)
			}
			var hashes []Key16
			var ok bool
			if recipes != nil {
				hashes, ok = recipes.Get(rid)
			}
			if !ok {
				chunksSeen++
				if chunksSeen > maxChunks {
					return nil, fmt.Errorf("%w: too many chunks", ErrFrame)
				}
				addMissingRecipe(rid)
				continue
			}
			chunksSeen += len(hashes)
			if chunksSeen > maxChunks {
				return nil, fmt.Errorf("%w: too many chunks", ErrFrame)
			}
			chunkMissing := false
			for _, h := range hashes {
				piece, hit := cache.Get(h)
				if !hit {
					chunkMissing = true
					addMissingChunk(h)
					continue
				}
				knownBytes += len(piece)
				if knownBytes > want {
					return nil, fmt.Errorf("%w: overrun", ErrFrame)
				}
				if !res.HasMissing() {
					out = append(out, piece...)
				}
			}
			if chunkMissing {
				addMissingRecipe(rid)
				recipes.Remove(rid)
			}
		default:
			return nil, fmt.Errorf("%w: tag %q", ErrFrame, tag)
		}
	}
}
