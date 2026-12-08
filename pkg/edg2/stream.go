package edg2

import (
	"errors"
	"io"
)

const (
	// DefaultStreamSegmentBytes is the default 2 MiB target segment size for
	// streaming EDG2 deduplication. With MinChunk=2 KiB and MinRecipeChunks=8,
	// a 2 MiB segment holds at most 1024 chunks + 128 recipes = 1152 missing
	// keys, strictly below MaxEDG2MissingKeys (1800).
	DefaultStreamSegmentBytes = 2 << 20

	// MaxStreamSegmentBytes is the hard upper bound (3 MiB) on a single stream
	// segment target size.
	MaxStreamSegmentBytes = 3 << 20
)

var (
	// ErrBodyTooLarge indicates a streaming decompressor exceeded its configured
	// maximum decoded byte limit.
	ErrBodyTooLarge = errors.New("edg2: body exceeds max decoded size")

	// ErrCorruptEncoding indicates a malformed or corrupted compressed input stream.
	ErrCorruptEncoding = errors.New("edg2: corrupt content encoding")
)

// SegmentView describes one FastCDC-aligned segment produced by StreamChunker.
// Plain and Pieces alias StreamChunker's internal reusable buffer and must be
// consumed before the next call to NextSegment.
type SegmentView struct {
	Index  uint32
	Plain  []byte
	Pieces [][]byte
	Keys   []Key16
	Sizes  []int
}

// StreamChunker splits an io.Reader into bounded, FastCDC-aligned segments using
// a single fixed reusable buffer. The concatenation of Pieces across all
// segments has byte-for-byte identical chunk boundaries to Chunk(fullBody).
type StreamChunker struct {
	src            io.Reader
	targetSegBytes int

	buf       []byte
	tailStart int
	tailEnd   int

	pieces [][]byte
	keys   []Key16
	sizes  []int

	nextIndex uint32
	eof       bool
	done      bool
}

// NewStreamChunker creates a StreamChunker reading from src with the given
// target segment size. Non-positive values default to DefaultStreamSegmentBytes;
// values above MaxStreamSegmentBytes are clamped to MaxStreamSegmentBytes.
func NewStreamChunker(src io.Reader, targetSegBytes int) *StreamChunker {
	if targetSegBytes <= 0 {
		targetSegBytes = DefaultStreamSegmentBytes
	} else if targetSegBytes > MaxStreamSegmentBytes {
		targetSegBytes = MaxStreamSegmentBytes
	}
	initChunks := targetSegBytes/AvgChunk + 32
	return &StreamChunker{
		src:            src,
		targetSegBytes: targetSegBytes,
		buf:            make([]byte, targetSegBytes+MaxChunk),
		pieces:         make([][]byte, 0, initChunks),
		keys:           make([]Key16, 0, initChunks),
		sizes:          make([]int, 0, initChunks),
		eof:            src == nil,
	}
}

// NextSegment reads and chunks the next FastCDC-aligned segment from the stream.
// For an empty (0-byte) stream, the first call returns an empty SegmentView with
// isFinal=true and err=nil. Calling NextSegment after isFinal=true returns io.EOF.
func (c *StreamChunker) NextSegment() (seg SegmentView, isFinal bool, err error) {
	if c.done {
		return SegmentView{}, true, io.EOF
	}

	if c.tailStart > 0 {
		n := copy(c.buf, c.buf[c.tailStart:c.tailEnd])
		c.tailStart = 0
		c.tailEnd = n
	}

	if !c.eof {
		zeroReads := 0
		for c.tailEnd < len(c.buf) {
			n, rerr := c.src.Read(c.buf[c.tailEnd:])
			if n > 0 {
				c.tailEnd += n
				zeroReads = 0
			}
			if rerr != nil {
				if rerr == io.EOF {
					c.eof = true
					break
				}
				return SegmentView{}, false, rerr
			}
			if n == 0 {
				zeroReads++
				if zeroReads >= 100 {
					return SegmentView{}, false, io.ErrNoProgress
				}
			}
		}
	}

	if c.tailEnd == 0 {
		c.done = true
		idx := c.nextIndex
		c.nextIndex++
		return SegmentView{Index: idx}, true, nil
	}

	c.pieces = c.pieces[:0]
	c.keys = c.keys[:0]
	c.sizes = c.sizes[:0]

	pos := 0
	for pos < c.tailEnd {
		rem := c.tailEnd - pos
		if !c.eof && rem < MaxChunk {
			// Retain any < MaxChunk tail for the next segment so Cut always
			// inspects at least MaxChunk bytes unless at true EOF.
			break
		}
		n := Cut(c.buf[pos:c.tailEnd])
		if pos > 0 && pos+n > c.targetSegBytes {
			break
		}
		piece := c.buf[pos : pos+n : pos+n]
		c.pieces = append(c.pieces, piece)
		c.keys = append(c.keys, Hash16(piece))
		c.sizes = append(c.sizes, n)
		pos += n
		if pos >= c.targetSegBytes {
			break
		}
	}

	idx := c.nextIndex
	c.nextIndex++

	isFinal = c.eof && pos == c.tailEnd
	if isFinal {
		c.tailStart = 0
		c.tailEnd = 0
		c.done = true
	} else {
		c.tailStart = pos
	}

	seg = SegmentView{
		Index:  idx,
		Plain:  c.buf[:pos:pos],
		Pieces: c.pieces,
		Keys:   c.keys,
		Sizes:  c.sizes,
	}
	return seg, isFinal, nil
}
