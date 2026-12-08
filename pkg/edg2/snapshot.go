package edg2

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"runtime/debug"
)

const (
	indexSnapMagic   = "E2IX"
	indexSnapVersion = byte(1)

	cacheStreamMagic   = "E2CS"
	cacheStreamVersion = byte(1)

	snapHeaderSize = 4 + 1 + 1 + 4 + 4 // magic(4) + ver(1) + flags(1) + countA(4) + countB(4)

	// maxSnapshotChunkBytes bounds a single chunk payload in ImportCacheStream to
	// guard against OOM from a corrupted length prefix while allowing any valid chunk.
	maxSnapshotChunkBytes = 16 << 20

	snapshotIOBufSize = 256 << 10
)

// ErrCorruptSnapshot indicates a malformed, truncated, incompatible, or
// checksum-failed L3a/L3b hot-handoff stream.
var ErrCorruptSnapshot = errors.New("edg2: corrupt snapshot")

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

// EncoderState groups the egress encoder's per-node chunk index and recipe index
// so they can be encoded, settled, reset, and handed off atomically across L3a
// SIGUSR2 upgrades via an anonymous os.Pipe().
type EncoderState struct {
	Known   *IndexLRU
	Recipes *IndexLRU
}

// NewEncoderState creates an EncoderState with the given byte budgets.
func NewEncoderState(indexBytes, recipeBytes int64) *EncoderState {
	if recipeBytes <= 0 {
		recipeBytes = DefaultRecipeBytes
	}
	return &EncoderState{
		Known:   NewIndexLRU(indexBytes),
		Recipes: NewIndexLRU(recipeBytes),
	}
}

// Reset clears both Known and Recipes indexes.
func (s *EncoderState) Reset() {
	if s.Known != nil {
		s.Known.Reset()
	}
	if s.Recipes != nil {
		s.Recipes.Reset()
	}
}

// EncodeFrame2 encodes body using this state's Known and Recipes indexes.
func (s *EncoderState) EncodeFrame2(body []byte, mode Compression, opts Options) (*EncodeResult, error) {
	return EncodeFrame2(body, s.Known, s.Recipes, mode, opts)
}

// Reframe2 applies missing keys and re-encodes body using this state.
func (s *EncoderState) Reframe2(body []byte, missing []MissingKey, mode Compression, opts Options) (*EncodeResult, error) {
	return Reframe2(body, s.Known, s.Recipes, missing, mode, opts)
}

// ExportIndexSnapshot streams the confirmed-held entries of Known and Recipes
// in LRU-to-MRU order to w in a compact binary format with magic, version, and
// CRC32C checksum. No disk I/O is performed; suitable for <100ms os.Pipe handoff.
func (s *EncoderState) ExportIndexSnapshot(w io.Writer) error {
	var knownSnap, recipeSnap []indexSnapshotEntry
	if s.Known != nil {
		knownSnap = s.Known.snapshotIndex()
	}
	if s.Recipes != nil {
		recipeSnap = s.Recipes.snapshotIndex()
	}

	bw := bufio.NewWriterSize(w, snapshotIOBufSize)
	h := crc32.New(crc32cTable)
	mw := io.MultiWriter(bw, h)

	var hdr [snapHeaderSize]byte
	copy(hdr[0:4], indexSnapMagic)
	hdr[4] = indexSnapVersion
	hdr[5] = 0 // reserved flags
	binary.LittleEndian.PutUint32(hdr[6:10], uint32(len(knownSnap)))
	binary.LittleEndian.PutUint32(hdr[10:14], uint32(len(recipeSnap)))
	if _, err := mw.Write(hdr[:]); err != nil {
		return err
	}

	var rec [len(Key16{}) + 4]byte
	for _, e := range knownSnap {
		copy(rec[:16], e.key[:])
		binary.LittleEndian.PutUint32(rec[16:20], e.size)
		if _, err := mw.Write(rec[:]); err != nil {
			return err
		}
	}
	for _, e := range recipeSnap {
		copy(rec[:16], e.key[:])
		binary.LittleEndian.PutUint32(rec[16:20], e.size)
		if _, err := mw.Write(rec[:]); err != nil {
			return err
		}
	}

	var trailer [4]byte
	binary.LittleEndian.PutUint32(trailer[:], h.Sum32())
	if _, err := bw.Write(trailer[:]); err != nil {
		return err
	}
	return bw.Flush()
}

// ImportIndexSnapshot reads an L3a index snapshot from r, restoring Known and
// Recipes in their exact LRU order. On any format or checksum error, the state
// is reset and an error wrapping ErrCorruptSnapshot is returned.
func (s *EncoderState) ImportIndexSnapshot(r io.Reader) error {
	s.Reset()
	br := bufio.NewReaderSize(r, snapshotIOBufSize)
	h := crc32.New(crc32cTable)
	tr := io.TeeReader(br, h)

	var hdr [snapHeaderSize]byte
	if _, err := io.ReadFull(tr, hdr[:]); err != nil {
		return fmt.Errorf("%w: read header: %v", ErrCorruptSnapshot, err)
	}
	if string(hdr[0:4]) != indexSnapMagic {
		return fmt.Errorf("%w: bad magic %q", ErrCorruptSnapshot, string(hdr[0:4]))
	}
	if hdr[4] != indexSnapVersion {
		return fmt.Errorf("%w: unsupported version %d", ErrCorruptSnapshot, hdr[4])
	}
	if hdr[5] != 0 {
		return fmt.Errorf("%w: unknown flags %d", ErrCorruptSnapshot, hdr[5])
	}

	knownCount := binary.LittleEndian.Uint32(hdr[6:10])
	recipeCount := binary.LittleEndian.Uint32(hdr[10:14])

	var rec [len(Key16{}) + 4]byte
	for i := uint32(0); i < knownCount; i++ {
		if _, err := io.ReadFull(tr, rec[:]); err != nil {
			s.Reset()
			return fmt.Errorf("%w: read known entry %d: %v", ErrCorruptSnapshot, i, err)
		}
		sz := binary.LittleEndian.Uint32(rec[16:20])
		if sz == 0 {
			s.Reset()
			return fmt.Errorf("%w: zero size at known entry %d", ErrCorruptSnapshot, i)
		}
		if s.Known != nil {
			var k Key16
			copy(k[:], rec[:16])
			s.Known.Put(k, int(sz), nil)
		}
	}
	for i := uint32(0); i < recipeCount; i++ {
		if _, err := io.ReadFull(tr, rec[:]); err != nil {
			s.Reset()
			return fmt.Errorf("%w: read recipe entry %d: %v", ErrCorruptSnapshot, i, err)
		}
		sz := binary.LittleEndian.Uint32(rec[16:20])
		if sz == 0 {
			s.Reset()
			return fmt.Errorf("%w: zero size at recipe entry %d", ErrCorruptSnapshot, i)
		}
		if s.Recipes != nil {
			var k Key16
			copy(k[:], rec[:16])
			s.Recipes.Put(k, int(sz), nil)
		}
	}

	var trailer [4]byte
	if _, err := io.ReadFull(br, trailer[:]); err != nil {
		s.Reset()
		return fmt.Errorf("%w: read checksum: %v", ErrCorruptSnapshot, err)
	}
	wantCRC := binary.LittleEndian.Uint32(trailer[:])
	if gotCRC := h.Sum32(); gotCRC != wantCRC {
		s.Reset()
		return fmt.Errorf("%w: checksum mismatch (got %#08x, want %#08x)", ErrCorruptSnapshot, gotCRC, wantCRC)
	}
	return nil
}

// DecoderState groups the LAN decoder's chunk cache and recipe cache so they
// can be streamed zero-disk over a local Unix socket during L3b Make-Before-Break
// upgrades and immediately released upon entering DRAIN.
type DecoderState struct {
	Cache   *ChunkCache
	Recipes *RecipeLRU
}

// NewDecoderState creates a DecoderState with the given byte budgets.
func NewDecoderState(cacheBytes, recipeBytes int64) *DecoderState {
	if recipeBytes <= 0 {
		recipeBytes = DefaultRecipeBytes
	}
	return &DecoderState{
		Cache:   NewChunkCache(cacheBytes),
		Recipes: NewRecipeLRU(recipeBytes),
	}
}

// DecodeFrame2 decodes an EDG2 frame against this state's Cache and Recipes.
func (d *DecoderState) DecodeFrame2(frame []byte, want int) (*DecodeResult, error) {
	return DecodeFrame2(frame, want, d.Cache, d.Recipes)
}

// ReleaseAll drops all cached chunks and recipes and immediately returns freed
// heap memory to the OS (used by the draining old process after L3b handoff).
func (d *DecoderState) ReleaseAll() {
	if d.Cache != nil {
		d.Cache.Reset()
	}
	if d.Recipes != nil {
		d.Recipes.Reset()
	}
	debug.FreeOSMemory()
}

// ExportCacheStream snapshots immutable chunk and recipe slice headers under a
// short lock (<5ms even for 4 GiB) and streams them lock-free to w in LRU-to-MRU
// order with magic, version, and CRC32C checksum. Returns the number of chunks
// written and total chunk payload bytes transferred.
func (d *DecoderState) ExportCacheStream(w io.Writer) (count int, bytes int64, err error) {
	var chunkSnap []cacheSnapshotEntry
	var recipeSnap []recipeSnapshotEntry
	if d.Cache != nil {
		chunkSnap = d.Cache.snapshotCache()
	}
	if d.Recipes != nil {
		recipeSnap = d.Recipes.snapshotRecipes()
	}

	bw := bufio.NewWriterSize(w, snapshotIOBufSize)
	h := crc32.New(crc32cTable)
	mw := io.MultiWriter(bw, h)

	var hdr [snapHeaderSize]byte
	copy(hdr[0:4], cacheStreamMagic)
	hdr[4] = cacheStreamVersion
	hdr[5] = 0 // reserved flags
	binary.LittleEndian.PutUint32(hdr[6:10], uint32(len(chunkSnap)))
	binary.LittleEndian.PutUint32(hdr[10:14], uint32(len(recipeSnap)))
	if _, err := mw.Write(hdr[:]); err != nil {
		return 0, 0, err
	}

	var recHdr [len(Key16{}) + 4]byte
	for _, e := range chunkSnap {
		copy(recHdr[:16], e.key[:])
		binary.LittleEndian.PutUint32(recHdr[16:20], uint32(len(e.value)))
		if _, err := mw.Write(recHdr[:]); err != nil {
			return count, bytes, err
		}
		if _, err := mw.Write(e.value); err != nil {
			return count, bytes, err
		}
		count++
		bytes += int64(len(e.value))
	}

	for _, r := range recipeSnap {
		copy(recHdr[:16], r.key[:])
		binary.LittleEndian.PutUint32(recHdr[16:20], uint32(len(r.hashes)))
		if _, err := mw.Write(recHdr[:]); err != nil {
			return count, bytes, err
		}
		for i := range r.hashes {
			if _, err := mw.Write(r.hashes[i][:]); err != nil {
				return count, bytes, err
			}
		}
	}

	var trailer [4]byte
	binary.LittleEndian.PutUint32(trailer[:], h.Sum32())
	if _, err := bw.Write(trailer[:]); err != nil {
		return count, bytes, err
	}
	if err := bw.Flush(); err != nil {
		return count, bytes, err
	}
	return count, bytes, nil
}

// ImportCacheStream reads an L3b cache stream from r into Cache and Recipes,
// preserving LRU order without touching disk. On any format or checksum error,
// Cache and Recipes are reset and an error wrapping ErrCorruptSnapshot is returned.
func (d *DecoderState) ImportCacheStream(r io.Reader) (count int, bytes int64, err error) {
	if d.Cache != nil {
		d.Cache.Reset()
	}
	if d.Recipes != nil {
		d.Recipes.Reset()
	}
	resetOnErr := func() {
		if d.Cache != nil {
			d.Cache.Reset()
		}
		if d.Recipes != nil {
			d.Recipes.Reset()
		}
	}

	br := bufio.NewReaderSize(r, snapshotIOBufSize)
	h := crc32.New(crc32cTable)
	tr := io.TeeReader(br, h)

	var hdr [snapHeaderSize]byte
	if _, err := io.ReadFull(tr, hdr[:]); err != nil {
		return 0, 0, fmt.Errorf("%w: read header: %v", ErrCorruptSnapshot, err)
	}
	if string(hdr[0:4]) != cacheStreamMagic {
		return 0, 0, fmt.Errorf("%w: bad magic %q", ErrCorruptSnapshot, string(hdr[0:4]))
	}
	if hdr[4] != cacheStreamVersion {
		return 0, 0, fmt.Errorf("%w: unsupported version %d", ErrCorruptSnapshot, hdr[4])
	}
	if hdr[5] != 0 {
		return 0, 0, fmt.Errorf("%w: unknown flags %d", ErrCorruptSnapshot, hdr[5])
	}

	chunkCount := binary.LittleEndian.Uint32(hdr[6:10])
	recipeCount := binary.LittleEndian.Uint32(hdr[10:14])

	var recHdr [len(Key16{}) + 4]byte
	for i := uint32(0); i < chunkCount; i++ {
		if _, err := io.ReadFull(tr, recHdr[:]); err != nil {
			resetOnErr()
			return 0, 0, fmt.Errorf("%w: read chunk header %d: %v", ErrCorruptSnapshot, i, err)
		}
		valLen := binary.LittleEndian.Uint32(recHdr[16:20])
		if valLen == 0 || valLen > maxSnapshotChunkBytes {
			resetOnErr()
			return 0, 0, fmt.Errorf("%w: invalid chunk length %d at entry %d", ErrCorruptSnapshot, valLen, i)
		}
		val := make([]byte, valLen)
		if _, err := io.ReadFull(tr, val); err != nil {
			resetOnErr()
			return 0, 0, fmt.Errorf("%w: read chunk payload %d: %v", ErrCorruptSnapshot, i, err)
		}
		if d.Cache != nil {
			var k Key16
			copy(k[:], recHdr[:16])
			d.Cache.Put(k, len(val), val)
		}
		count++
		bytes += int64(valLen)
	}

	for i := uint32(0); i < recipeCount; i++ {
		if _, err := io.ReadFull(tr, recHdr[:]); err != nil {
			resetOnErr()
			return 0, 0, fmt.Errorf("%w: read recipe header %d: %v", ErrCorruptSnapshot, i, err)
		}
		kCount := binary.LittleEndian.Uint32(recHdr[16:20])
		if kCount == 0 || kCount > MaxRecipeChunks {
			resetOnErr()
			return 0, 0, fmt.Errorf("%w: invalid recipe chunk count %d at entry %d", ErrCorruptSnapshot, kCount, i)
		}
		hashes := make([]Key16, kCount)
		for j := uint32(0); j < kCount; j++ {
			if _, err := io.ReadFull(tr, hashes[j][:]); err != nil {
				resetOnErr()
				return 0, 0, fmt.Errorf("%w: read recipe hash %d[%d]: %v", ErrCorruptSnapshot, i, j, err)
			}
		}
		if d.Recipes != nil {
			var rid Key16
			copy(rid[:], recHdr[:16])
			d.Recipes.Put(rid, hashes)
		}
	}

	var trailer [4]byte
	if _, err := io.ReadFull(br, trailer[:]); err != nil {
		resetOnErr()
		return 0, 0, fmt.Errorf("%w: read checksum: %v", ErrCorruptSnapshot, err)
	}
	wantCRC := binary.LittleEndian.Uint32(trailer[:])
	if gotCRC := h.Sum32(); gotCRC != wantCRC {
		resetOnErr()
		return 0, 0, fmt.Errorf("%w: checksum mismatch (got %#08x, want %#08x)", ErrCorruptSnapshot, gotCRC, wantCRC)
	}
	return count, bytes, nil
}
