package edg2

import "crypto/sha256"

// Content-defined chunking with a gear rolling hash (FastCDC style).
// Boundaries depend on the last 64 bytes only, so an insertion near the start
// of a body moves the chunks around it and leaves the rest identical.
const (
	MinChunk = 2 << 10
	AvgChunk = 8 << 10
	MaxChunk = 64 << 10

	// The mask tests the high bits: bit 63 of the gear hash covers the last 64 bytes.
	maskStrict = uint64(0xFFFE000000000000) // 15 bits before AvgChunk
	maskLoose  = uint64(0xFFE0000000000000) // 11 bits after AvgChunk
)

// Hash32 is a full 256-bit SHA-256 digest (used by EDG1 references).
type Hash32 = [sha256.Size]byte

// Key16 is a 128-bit truncated SHA-256 digest (used by EDG2 chunk and recipe references).
type Key16 = [16]byte

// Key16FromHash32 truncates a 32-byte SHA-256 digest to a 16-byte EDG2 key.
func Key16FromHash32(d Hash32) Key16 {
	var k Key16
	copy(k[:], d[:])
	return k
}

// Sum32 computes the 32-byte SHA-256 digest of b.
func Sum32(b []byte) Hash32 { return sha256.Sum256(b) }

// Hash16 computes the 16-byte EDG2 fingerprint of b.
func Hash16(b []byte) Key16 { return Key16FromHash32(sha256.Sum256(b)) }

// RecipeID computes sha256("R1" || h_0 || ... || h_{k-1})[:16] without heap
// allocation for any valid recipe length (1 <= len(hashes) <= MaxRecipeChunks).
func RecipeID(hashes []Key16) Key16 {
	if len(hashes) <= MaxRecipeChunks {
		var buf [2 + MaxRecipeChunks*16]byte
		buf[0], buf[1] = 'R', '1'
		off := 2
		for i := range hashes {
			copy(buf[off:], hashes[i][:])
			off += len(Key16{})
		}
		return Key16FromHash32(sha256.Sum256(buf[:off]))
	}
	h := sha256.New()
	h.Write([]byte{'R', '1'})
	for i := range hashes {
		h.Write(hashes[i][:])
	}
	var sum Hash32
	h.Sum(sum[:0])
	return Key16FromHash32(sum)
}

var gear [256]uint64

func init() {
	// Deterministic table; only the encoder chunks, so it never has to match a peer.
	x := uint64(0x9E3779B97F4A7C15)
	for i := range gear {
		x += 0x9E3779B97F4A7C15
		z := x
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		gear[i] = z ^ (z >> 31)
	}
}

// Cut returns the length of the next content-defined chunk at the start of data.
func Cut(data []byte) int {
	n := len(data)
	if n <= MinChunk {
		return n
	}
	if n > MaxChunk {
		n = MaxChunk
	}
	normal := AvgChunk
	if normal > n {
		normal = n
	}
	var h uint64
	i := MinChunk
	for ; i < normal; i++ {
		h = (h << 1) + gear[data[i]]
		if h&maskStrict == 0 {
			return i + 1
		}
	}
	for ; i < n; i++ {
		h = (h << 1) + gear[data[i]]
		if h&maskLoose == 0 {
			return i + 1
		}
	}
	return n
}

// Chunk splits data into content-defined pieces that share its backing array.
func Chunk(data []byte) [][]byte {
	if len(data) == 0 {
		return nil
	}
	out := make([][]byte, 0, len(data)/AvgChunk+1)
	for len(data) > 0 {
		n := Cut(data)
		out = append(out, data[:n])
		data = data[n:]
	}
	return out
}
