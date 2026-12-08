package edg2

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	// CodingZstd is the Content-Encoding token for zstd-compressed request bodies.
	CodingZstd = "zstd"

	// ZstdMaxRatio bounds what a body may decode to relative to its compressed
	// size, preventing a crafted header from reserving unbounded memory.
	ZstdMaxRatio = 64

	// ZstdGuessRatio sizes the first decode attempt for streaming zstd bodies
	// that do not declare a FrameContentSize in their header.
	ZstdGuessRatio = 4
)

// ParseContentEncoding inspects raw Content-Encoding header values and returns
// CodingZstd when the body carries a single zstd coding that can be undone,
// "" for no coding, and "other" for any unsupported or stacked coding.
func ParseContentEncoding(values []string) string {
	switch {
	case len(values) == 0:
		return ""
	case len(values) == 1 && strings.EqualFold(strings.TrimSpace(values[0]), CodingZstd):
		return CodingZstd
	case len(values) == 1 && strings.TrimSpace(values[0]) == "":
		return ""
	}
	return "other"
}

// OffersCoding reports whether a comma-separated codings list includes coding.
func OffersCoding(list, coding string) bool {
	for _, c := range strings.Split(list, ",") {
		if strings.EqualFold(strings.TrimSpace(c), coding) {
			return true
		}
	}
	return false
}

var (
	zstdDecoders sync.Map // max decoded bytes (int64) -> *zstd.Decoder
	zstdEncoder  = sync.OnceValue(func() *zstd.Encoder {
		// SpeedFastest with AllLitEntropyCompression compresses random base64
		// to ~75% while keeping CPU overhead low on LAN/re-encode paths.
		enc, err := zstd.NewWriter(nil,
			zstd.WithEncoderLevel(zstd.SpeedFastest),
			zstd.WithEncoderConcurrency(max(1, min(4, runtime.GOMAXPROCS(0)))),
			zstd.WithLowerEncoderMem(true),
			zstd.WithAllLitEntropyCompression(true),
		)
		if err != nil {
			panic(err)
		}
		return enc
	})
)

// ZstdDecoder returns a pooled decoder whose DecodeAll fails past limit bytes
// or past the capacity of the destination buffer.
func ZstdDecoder(limit int64) *zstd.Decoder {
	if d, ok := zstdDecoders.Load(limit); ok {
		return d.(*zstd.Decoder)
	}
	d, err := zstd.NewReader(nil,
		zstd.WithDecoderMaxMemory(uint64(limit)),
		zstd.WithDecodeAllCapLimit(true),
		zstd.WithDecoderConcurrency(2),
		zstd.WithDecoderLowmem(true),
	)
	if err != nil {
		panic(err)
	}
	actual, loaded := zstdDecoders.LoadOrStore(limit, d)
	if loaded {
		d.Close()
	}
	return actual.(*zstd.Decoder)
}

// ZstdDeclaredSize returns the decoded size declared by a zstd frame header,
// or -1 if the header does not declare a usable non-zero size.
func ZstdDeclaredSize(raw []byte) int64 {
	var h zstd.Header
	if h.Decode(raw) != nil || !h.HasFCS || h.FrameContentSize > 1<<40 {
		return -1
	}
	// A body of several frames is larger than its first declares.
	if h.FrameContentSize == 0 {
		return -1
	}
	return int64(h.FrameContentSize)
}

// EncodeZstd compresses body using the shared low-memory zstd encoder with
// AllLitEntropyCompression enabled.
func EncodeZstd(body []byte) []byte {
	return zstdEncoder().EncodeAll(body, make([]byte, 0, len(body)/4+64))
}

// DecodeZstdBudgeted decompresses raw within maxBody using only memory covered
// by held. held is expected to already cover at least 2*len(raw) + RequestOverhead;
// it grows before each attempt and shrinks to the exact needed size on success.
// Returns (nil, false) when raw cannot be decoded, decodes empty, exceeds limits,
// or cannot acquire inflight budget within wait.
func DecodeZstdBudgeted(ctx context.Context, raw []byte, held *BudgetShare, maxBody int64, wait time.Duration) (body []byte, ok bool) {
	if len(raw) == 0 || maxBody <= 0 {
		return nil, false
	}
	bound := min(maxBody, ZstdMaxRatio*int64(len(raw)))
	size := ZstdDeclaredSize(raw)
	switch {
	case size > bound:
		return nil, false
	case size < 0:
		size = min(bound, ZstdGuessRatio*int64(len(raw)))
	}
	// A plain body of c bytes holds it, a frame about as large, and raw kept
	// for a resend: 2c + len(raw). held came with twice raw.
	covered := int64(len(raw)) / 2
	dec := ZstdDecoder(maxBody)
	for {
		if size > covered && held != nil {
			if !held.Grow(ctx, 2*(size-covered), wait) {
				return nil, false
			}
			covered = size
		}
		out, err := dec.DecodeAll(raw, make([]byte, 0, size))
		if err == nil {
			if len(out) == 0 {
				return nil, false
			}
			if held != nil {
				held.Shrink(2*int64(len(out)) + int64(len(raw)) + RequestOverhead)
			}
			return out, true
		}
		// Out of room shows as more than one error, always with the output
		// filled to its capacity; one that stopped short of half of it is a
		// body that does not decode at any size.
		if size >= bound || len(out) < int(size)/2 {
			return nil, false
		}
		size = min(bound, 2*size)
	}
}

type limitedStreamReader struct {
	r        io.Reader
	closeFn  func() error
	maxBytes int64
	total    int64
	exceeded bool
	closed   bool
}

func (l *limitedStreamReader) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, ErrBodyTooLarge
	}
	if len(p) == 0 {
		return 0, nil
	}
	buf := p
	if l.maxBytes > 0 {
		rem := l.maxBytes - l.total
		if rem < 0 {
			l.exceeded = true
			return 0, ErrBodyTooLarge
		}
		if int64(len(buf)) > rem+1 {
			buf = buf[:rem+1]
		}
	}
	n, err := l.r.Read(buf)
	if l.maxBytes > 0 && l.total+int64(n) > l.maxBytes {
		l.exceeded = true
		return 0, ErrBodyTooLarge
	}
	l.total += int64(n)
	if err != nil {
		if err == io.EOF {
			return n, io.EOF
		}
		return n, fmt.Errorf("%w: %w", ErrCorruptEncoding, err)
	}
	return n, nil
}

func (l *limitedStreamReader) Close() error {
	if l.closed {
		return nil
	}
	l.closed = true
	if l.closeFn != nil {
		return l.closeFn()
	}
	return nil
}

// NewZstdStreamReader returns a single-threaded, low-memory streaming zstd
// decompressor over src. When maxDecodedBytes > 0, reading past maxDecodedBytes
// immediately fails with ErrBodyTooLarge; corrupt input fails with an error
// wrapping ErrCorruptEncoding.
func NewZstdStreamReader(src io.Reader, maxDecodedBytes int64) (io.ReadCloser, error) {
	if src == nil {
		return nil, fmt.Errorf("%w: nil zstd reader", ErrCorruptEncoding)
	}
	dec, err := zstd.NewReader(src,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorruptEncoding, err)
	}
	return &limitedStreamReader{
		r: dec,
		closeFn: func() error {
			dec.Close()
			return nil
		},
		maxBytes: maxDecodedBytes,
	}, nil
}

// NewGzipStreamReader returns a streaming gzip decompressor over src. When
// maxDecodedBytes > 0, reading past maxDecodedBytes immediately fails with
// ErrBodyTooLarge; corrupt input fails with an error wrapping ErrCorruptEncoding.
func NewGzipStreamReader(src io.Reader, maxDecodedBytes int64) (io.ReadCloser, error) {
	if src == nil {
		return nil, fmt.Errorf("%w: nil gzip reader", ErrCorruptEncoding)
	}
	gz, err := gzip.NewReader(src)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorruptEncoding, err)
	}
	return &limitedStreamReader{
		r:        gz,
		closeFn:  gz.Close,
		maxBytes: maxDecodedBytes,
	}, nil
}
