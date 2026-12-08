package webpstage

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
)

const (
	snapshotMagic      = "EFWS" // EdgeFabric WebP Snapshot
	snapshotVersion    = uint32(1)
	snapshotHeaderSize = 24 // 4 magic + 4 version + 4 flags + 4 count + 8 rateBits
	snapshotRecordHead = 41 // 32 key + 1 kind + 4 size + 4 webpLen

	snapshotKindPassthrough uint8 = 0
	snapshotKindWebP        uint8 = 1
)

var (
	// ErrInvalidSnapshot indicates a malformed or corrupt snapshot stream.
	ErrInvalidSnapshot = errors.New("webpstage: invalid snapshot")
	// ErrSnapshotChecksum indicates a CRC32 mismatch on the snapshot stream.
	ErrSnapshotChecksum = errors.New("webpstage: snapshot checksum mismatch")
	// ErrSnapshotTooLarge indicates the snapshot exceeds MaxSnapshotBytes.
	ErrSnapshotTooLarge = errors.New("webpstage: snapshot exceeds max byte budget")
)

// ExportSnapshot streams the stage's pinned image mappings (both transcoded
// WebP bytes and passthrough PNG pin markers) and measured pixel rate to w in
// LRU order (oldest first, newest last), bounded by MaxSnapshotBytes (128 MiB).
//
// Because cached WebP byte slices are immutable, the lock is only held briefly
// to capture entry references; streaming I/O happens outside the lock, making
// it suitable for SIGUSR2 handover over an anonymous os.Pipe.
func (s *Stage) ExportSnapshot(w io.Writer) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	rate := s.rate
	entries := s.cache.snapshotEntries(MaxSnapshotBytes)
	s.mu.Unlock()
	return writeSnapshot(w, entries, rate)
}

// ImportSnapshot reads a snapshot stream produced by ExportSnapshot, verifies
// its magic, version, byte budget, and CRC32 checksum, and atomically restores
// the pinned mappings (preserving exact LRU order) and pixel rate into s.
//
// If verification fails, s is left unmodified.
func (s *Stage) ImportSnapshot(r io.Reader) error {
	if s == nil {
		return nil
	}
	entries, rate, err := readSnapshot(r, MaxSnapshotBytes)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cache.importEntries(entries)
	if rate > 0 && !math.IsNaN(rate) && !math.IsInf(rate, 0) {
		s.rate = rate
	}
	s.mu.Unlock()
	return nil
}

// ExportSnapshot streams the cache's pinned entries to w in LRU order (oldest
// first, newest last), bounded by MaxSnapshotBytes (128 MiB).
func (c *ImageCache) ExportSnapshot(w io.Writer) error {
	if c == nil {
		return nil
	}
	entries := c.snapshotEntries(MaxSnapshotBytes)
	return writeSnapshot(w, entries, 0)
}

// ImportSnapshot reads a snapshot stream produced by ExportSnapshot, verifies
// its magic, version, byte budget, and CRC32 checksum, and restores the entries
// in LRU order into c. If verification fails, c is left unmodified.
func (c *ImageCache) ImportSnapshot(r io.Reader) error {
	if c == nil {
		return nil
	}
	entries, _, err := readSnapshot(r, MaxSnapshotBytes)
	if err != nil {
		return err
	}
	c.importEntries(entries)
	return nil
}

// snapshotEntries captures entries from MRU to LRU within maxBytes, then
// reverses the slice so callers stream oldest-first (LRU -> MRU).
func (c *ImageCache) snapshotEntries(maxBytes int) []imageEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.order.Len() == 0 || maxBytes <= 0 {
		return nil
	}
	out := make([]imageEntry, 0, c.order.Len())
	budget := 0
	for el := c.order.Front(); el != nil; el = el.Next() {
		e := el.Value.(*imageEntry)
		cost := entryCost(e.r)
		if budget+cost > maxBytes {
			break
		}
		budget += cost
		out = append(out, imageEntry{key: e.key, r: e.r})
	}
	// Reverse to LRU -> MRU order so sequential Put on import preserves recency.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (c *ImageCache) importEntries(entries []imageEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range entries {
		c.putLocked(e.key, e.r)
	}
}

func writeSnapshot(w io.Writer, entries []imageEntry, rate float64) error {
	bw := bufio.NewWriterSize(w, 64<<10)
	hasher := crc32.NewIEEE()
	mw := io.MultiWriter(bw, hasher)

	var hdr [snapshotHeaderSize]byte
	copy(hdr[0:4], snapshotMagic)
	binary.BigEndian.PutUint32(hdr[4:8], snapshotVersion)
	binary.BigEndian.PutUint32(hdr[8:12], 0) // flags
	binary.BigEndian.PutUint32(hdr[12:16], uint32(len(entries)))
	binary.BigEndian.PutUint64(hdr[16:24], math.Float64bits(rate))
	if _, err := mw.Write(hdr[:]); err != nil {
		return err
	}

	var rec [snapshotRecordHead]byte
	for _, e := range entries {
		copy(rec[0:32], e.key[:])
		if e.r.WebP != nil {
			rec[32] = snapshotKindWebP
			binary.BigEndian.PutUint32(rec[33:37], uint32(e.r.Size))
			binary.BigEndian.PutUint32(rec[37:41], uint32(len(e.r.WebP)))
		} else {
			rec[32] = snapshotKindPassthrough
			binary.BigEndian.PutUint32(rec[33:37], uint32(e.r.Size))
			binary.BigEndian.PutUint32(rec[37:41], 0)
		}
		if _, err := mw.Write(rec[:]); err != nil {
			return err
		}
		if len(e.r.WebP) > 0 {
			if _, err := mw.Write(e.r.WebP); err != nil {
				return err
			}
		}
	}

	var trailer [4]byte
	binary.BigEndian.PutUint32(trailer[:], hasher.Sum32())
	if _, err := bw.Write(trailer[:]); err != nil {
		return err
	}
	return bw.Flush()
}

func readSnapshot(r io.Reader, maxBytes int) ([]imageEntry, float64, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	hasher := crc32.NewIEEE()
	tr := io.TeeReader(br, hasher)

	var hdr [snapshotHeaderSize]byte
	if _, err := io.ReadFull(tr, hdr[:]); err != nil {
		return nil, 0, fmt.Errorf("%w: read header: %v", ErrInvalidSnapshot, err)
	}
	if string(hdr[0:4]) != snapshotMagic {
		return nil, 0, fmt.Errorf("%w: bad magic %q", ErrInvalidSnapshot, hdr[0:4])
	}
	ver := binary.BigEndian.Uint32(hdr[4:8])
	if ver != snapshotVersion {
		return nil, 0, fmt.Errorf("%w: unsupported version %d", ErrInvalidSnapshot, ver)
	}
	flags := binary.BigEndian.Uint32(hdr[8:12])
	if flags != 0 {
		return nil, 0, fmt.Errorf("%w: unsupported flags %#x", ErrInvalidSnapshot, flags)
	}
	count := binary.BigEndian.Uint32(hdr[12:16])
	rate := math.Float64frombits(binary.BigEndian.Uint64(hdr[16:24]))

	// Guard against absurd entry counts before allocating slice.
	maxEntries := uint64(maxBytes)/uint64(imageEntryBytes) + 1
	if uint64(count) > maxEntries {
		return nil, 0, fmt.Errorf("%w: %d entries exceed budget", ErrSnapshotTooLarge, count)
	}

	entries := make([]imageEntry, 0, count)
	var rec [snapshotRecordHead]byte
	var totalBytes int64

	for i := uint32(0); i < count; i++ {
		if _, err := io.ReadFull(tr, rec[:]); err != nil {
			return nil, 0, fmt.Errorf("%w: read record %d: %v", ErrInvalidSnapshot, i, err)
		}
		var key [32]byte
		copy(key[:], rec[0:32])
		kind := rec[32]
		size := int(binary.BigEndian.Uint32(rec[33:37]))
		webpLen := int(binary.BigEndian.Uint32(rec[37:41]))

		switch kind {
		case snapshotKindPassthrough:
			if webpLen != 0 {
				return nil, 0, fmt.Errorf("%w: record %d passthrough has non-zero webp length %d", ErrInvalidSnapshot, i, webpLen)
			}
		case snapshotKindWebP:
			if webpLen <= 0 {
				return nil, 0, fmt.Errorf("%w: record %d webp has zero length", ErrInvalidSnapshot, i)
			}
		default:
			return nil, 0, fmt.Errorf("%w: record %d unknown kind %d", ErrInvalidSnapshot, i, kind)
		}

		cost := int64(imageEntryBytes) + int64(webpLen)
		if totalBytes+cost > int64(maxBytes) {
			return nil, 0, fmt.Errorf("%w: %d > %d bytes", ErrSnapshotTooLarge, totalBytes+cost, maxBytes)
		}
		totalBytes += cost

		var webpData []byte
		if webpLen > 0 {
			webpData = make([]byte, webpLen)
			if _, err := io.ReadFull(tr, webpData); err != nil {
				return nil, 0, fmt.Errorf("%w: read webp payload %d: %v", ErrInvalidSnapshot, i, err)
			}
		}

		entries = append(entries, imageEntry{
			key: key,
			r: ImageResult{
				Size: size,
				WebP: webpData,
			},
		})
	}

	var trailer [4]byte
	if _, err := io.ReadFull(br, trailer[:]); err != nil {
		return nil, 0, fmt.Errorf("%w: read checksum: %v", ErrInvalidSnapshot, err)
	}
	wantCRC := binary.BigEndian.Uint32(trailer[:])
	gotCRC := hasher.Sum32()
	if gotCRC != wantCRC {
		return nil, 0, fmt.Errorf("%w: got %#08x, want %#08x", ErrSnapshotChecksum, gotCRC, wantCRC)
	}
	return entries, rate, nil
}
