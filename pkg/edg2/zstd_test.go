package edg2

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func zstdBody(t *testing.T, plain []byte) []byte {
	t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	return enc.EncodeAll(plain, nil)
}

func unzstd(t *testing.T, b []byte) []byte {
	t.Helper()
	dec, err := zstd.NewReader(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	out, err := dec.DecodeAll(b, nil)
	if err != nil {
		t.Fatalf("not zstd: %v", err)
	}
	return out
}

func repetitive(n int) []byte {
	var b bytes.Buffer
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "{\"turn\":%d,\"text\":\"all work and no play makes jack a dull boy\"}\n", i)
	}
	return b.Bytes()
}

func zstdStream(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plain)
	w.Close()
	if ZstdDeclaredSize(buf.Bytes()) >= 0 {
		t.Fatal("the stream declares its size")
	}
	return buf.Bytes()
}

func TestParseContentEncoding(t *testing.T) {
	for in, want := range map[string]string{
		"":           "",
		"zstd":       CodingZstd,
		" ZSTD ":     CodingZstd,
		"gzip":       "other",
		"zstd, gzip": "other",
	} {
		var vals []string
		if in != "" {
			vals = []string{in}
		}
		if got := ParseContentEncoding(vals); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	if ParseContentEncoding([]string{"zstd", "zstd"}) != "other" {
		t.Error("two codings must not be undone as one")
	}
}

func TestOffersCoding(t *testing.T) {
	for list, want := range map[string]bool{
		"zstd":      true,
		" br, ZSTD ": true,
		"zstd ":     true,
		"":          false,
		"br":        false,
		"zstdx":     false,
	} {
		if OffersCoding(list, CodingZstd) != want {
			t.Errorf("%q: want %v", list, want)
		}
	}
}

func TestZstdEncoderCompressesBase64(t *testing.T) {
	plain := []byte(image(256 << 10))
	encoded := EncodeZstd(plain)
	if len(encoded) >= len(plain)*85/100 {
		t.Fatalf("EncodeZstd compressed %d base64 bytes to %d (%.1f%%), expected <85%%",
			len(plain), len(encoded), 100*float64(len(encoded))/float64(len(plain)))
	}
	if !bytes.Equal(unzstd(t, encoded), plain) {
		t.Fatal("decoded base64 does not match input")
	}
}

func BenchmarkZstd(b *testing.B) {
	images := make([]string, 24)
	for i := range images {
		images[i] = image(400 << 10)
	}
	plain := append(conversation(len(images), images), prose(10<<20)...)
	raw := EncodeZstd(plain)
	b.Run("decode", func(b *testing.B) {
		b.SetBytes(int64(len(plain)))
		for b.Loop() {
			if _, err := ZstdDecoder(64<<20).DecodeAll(raw, make([]byte, 0, len(plain))); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("encode", func(b *testing.B) {
		b.SetBytes(int64(len(plain)))
		for b.Loop() {
			EncodeZstd(plain)
		}
	})
}

func TestZstdWithoutDeclaredSizeDecodesWithinBudget(t *testing.T) {
	b := NewInflightBudget(1 << 30)
	plain := append(repetitive(1<<20), prose(128<<10)...)
	raw := zstdStream(t, plain)
	if len(plain) < 16*len(raw) {
		t.Fatalf("ratio %d: body must outgrow first guess", len(plain)/len(raw))
	}
	held := b.Take(2*int64(len(raw)) + RequestOverhead)
	got, ok := DecodeZstdBudgeted(context.Background(), raw, held, 64<<20, time.Second)
	if !ok || !bytes.Equal(got, plain) {
		t.Fatal("a body larger than guessed must still be decoded")
	}
	held.Free()
	if used := b.Used(); used != 0 {
		t.Fatalf("%d inflight bytes left held", used)
	}
}

func TestZstdWithoutRoomInBudgetReturnsFalse(t *testing.T) {
	plain := append(repetitive(1<<20), prose(128<<10)...)
	raw := zstdStream(t, plain)
	b := NewInflightBudget(2*int64(len(raw)) + RequestOverhead + 1<<20)
	held := b.Take(2*int64(len(raw)) + RequestOverhead)
	if _, ok := DecodeZstdBudgeted(context.Background(), raw, held, 64<<20, 10*time.Millisecond); ok {
		t.Fatal("without memory to decode, must return ok=false")
	}
	held.Free()
	if used := b.Used(); used != 0 {
		t.Fatalf("%d inflight bytes left held", used)
	}
}

func TestZstdThatDecodesEmptyReturnsFalse(t *testing.T) {
	b := NewInflightBudget(64 << 20)
	skip := append([]byte{0x50, 0x2a, 0x4d, 0x18}, binary.LittleEndian.AppendUint32(nil, 8<<10)...)
	raw := append(append(skip, make([]byte, 8<<10)...), zstdBody(t, nil)...)
	held := b.Take(2*int64(len(raw)) + RequestOverhead)
	if _, ok := DecodeZstdBudgeted(context.Background(), raw, held, 64<<20, time.Second); ok {
		t.Fatal("an empty decode must return ok=false")
	}
	held.Free()
}

func TestZstdDeclaredSizeBuysNoMoreThanRatioBound(t *testing.T) {
	b := NewInflightBudget(256 << 20)
	raw := []byte{0x28, 0xb5, 0x2f, 0xfd, 0xe0}
	raw = binary.LittleEndian.AppendUint64(raw, 60<<20)
	raw = append(raw, 0x01, 0x00, 0x00)
	held := b.Take(2*int64(len(raw)) + RequestOverhead)
	before := b.Used()
	if _, ok := DecodeZstdBudgeted(context.Background(), raw, held, 64<<20, time.Second); ok {
		t.Fatal("a claim beyond the ratio bound must fail")
	}
	if grown := b.Used() - before; grown != 0 {
		t.Fatalf("a %d-byte body reserved %d more bytes", len(raw), grown)
	}
	held.Free()
}

func TestZstdStreamsDecodeAtEverySize(t *testing.T) {
	b := NewInflightBudget(0)
	for n := 512 << 10; n <= 8<<20; n = n*5/4 + 4093 {
		plain := repetitive(n)
		var buf bytes.Buffer
		w, _ := zstd.NewWriter(&buf)
		for i := 0; i < len(plain); i += 1024 {
			w.Write(plain[i:min(len(plain), i+1024)])
			w.Flush()
		}
		w.Close()
		held := b.Take(2 * int64(buf.Len()))
		got, ok := DecodeZstdBudgeted(context.Background(), buf.Bytes(), held, 64<<20, time.Second)
		if !ok || !bytes.Equal(got, plain) {
			t.Fatalf("%d bytes (%d compressed): decoded %v", len(plain), buf.Len(), ok)
		}
		held.Free()
	}
}

func TestZstdGarbageCostsNoMoreThanFirstGuess(t *testing.T) {
	b := NewInflightBudget(1 << 30)
	for _, n := range []int{4 << 10, 32 << 10, 1 << 20} {
		raw := bytes.Repeat([]byte("not zstd at all "), n/16)
		held := b.Take(2*int64(len(raw)) + RequestOverhead)
		before := b.Used()
		if _, ok := DecodeZstdBudgeted(context.Background(), raw, held, 64<<20, time.Second); ok {
			t.Fatal("garbage must not decode")
		}
		if grown, limit := b.Used()-before, int64(7*len(raw)); grown > limit {
			t.Fatalf("%d bytes of garbage grew the budget by %d, want at most %d", len(raw), grown, limit)
		}
		held.Free()
	}
}

func TestZstdKeepsOnlyWhatBodyNeeds(t *testing.T) {
	b := NewInflightBudget(1 << 30)
	plain := conversation(4, []string{image(400 << 10), image(400 << 10), image(400 << 10), image(400 << 10)})
	raw := zstdStream(t, plain)
	held := b.Take(2*int64(len(raw)) + RequestOverhead)
	body, ok := DecodeZstdBudgeted(context.Background(), raw, held, 64<<20, time.Second)
	if !ok || !bytes.Equal(body, plain) {
		t.Fatal("decode failed")
	}
	if got, want := b.Used(), 2*int64(len(body))+int64(len(raw))+RequestOverhead; got != want {
		t.Fatalf("holding %d bytes after decoding, want %d", got, want)
	}
	held.Free()
}
