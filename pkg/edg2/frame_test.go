package edg2

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"runtime"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func image(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(b)
}

func conversation(turns int, images []string) []byte {
	var sb strings.Builder
	sb.WriteString(`{"model":"gpt-5","input":[`)
	for i := 0; i < turns; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"role":"user","content":[{"type":"input_text","text":"turn %d please look at this"},{"type":"input_image","image_url":%q}]}`, i, images[i])
	}
	sb.WriteString(`]}`)
	return []byte(sb.String())
}

// prose is compressible text standing in for tool output and messages.
func prose(n int) []byte {
	words := strings.Fields("the model returned a diff for main.go with tests and a summary of the failing check " +
		"func return err nil if for range string int byte context request response stream token")
	r := mrand.New(mrand.NewPCG(1, 2))
	var b bytes.Buffer
	for b.Len() < n {
		b.WriteString(words[r.IntN(len(words))])
		b.WriteByte(' ')
	}
	return b.Bytes()[:n]
}

// mixedTextBase64 builds a realistic mixed JSON + random base64 screenshot payload.
func mixedTextBase64(textBytes, rawImgBytes int) []byte {
	var b bytes.Buffer
	b.Grow(textBytes + rawImgBytes*4/3 + 256)
	b.WriteString(`{"model":"claude-sonnet","messages":[{"role":"user","content":[{"type":"text","text":"`)
	b.Write(prose(textBytes))
	b.WriteString(`"},{"type":"image","data":"`)
	b.WriteString(image(rawImgBytes))
	b.WriteString(`"}]}]}`)
	return b.Bytes()
}

var modes = []struct {
	name string
	mode Compression
}{{"auto", CompressAuto}, {"huffman", CompressHuffman}, {"off", CompressOff}}

type edg2TagCounts struct {
	L, R, D, M, E int
}

// inspectEDG2Tags decompresses an EDG2 frame and counts each record tag.
func inspectEDG2Tags(t *testing.T, frame []byte) edg2TagCounts {
	t.Helper()
	if len(frame) < len(FrameMagic2)+1 || string(frame[:len(FrameMagic2)]) != FrameMagic2 {
		t.Fatalf("not an EDG2 frame (len=%d)", len(frame))
	}
	payload := frame[len(FrameMagic2)+1:]
	var src io.Reader
	switch frame[len(FrameMagic2)] {
	case EDG2CompRaw:
		src = bytes.NewReader(payload)
	case EDG2CompZstd:
		dec, err := zstd.NewReader(bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("zstd.NewReader: %v", err)
		}
		defer dec.Close()
		src = dec
	default:
		t.Fatalf("unknown EDG2 compression flag %d", frame[len(FrameMagic2)])
	}
	r := bufio.NewReader(src)
	var counts edg2TagCounts
	for {
		tag, err := r.ReadByte()
		if err != nil {
			t.Fatalf("read tag: %v", err)
		}
		switch tag {
		case 'E':
			counts.E++
			return counts
		case 'L':
			counts.L++
			n, err := binary.ReadUvarint(r)
			if err != nil {
				t.Fatalf("read L len: %v", err)
			}
			if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
				t.Fatalf("skip L body: %v", err)
			}
		case 'R':
			counts.R++
			if _, err := io.CopyN(io.Discard, r, int64(len(Key16{}))); err != nil {
				t.Fatalf("skip R: %v", err)
			}
		case 'D':
			counts.D++
			k, err := binary.ReadUvarint(r)
			if err != nil {
				t.Fatalf("read D count: %v", err)
			}
			if _, err := io.CopyN(io.Discard, r, int64(k)*int64(len(Key16{}))); err != nil {
				t.Fatalf("skip D hashes: %v", err)
			}
		case 'M':
			counts.M++
			if _, err := io.CopyN(io.Discard, r, int64(len(Key16{}))); err != nil {
				t.Fatalf("skip M: %v", err)
			}
		default:
			t.Fatalf("unknown tag %q", tag)
		}
	}
}

func BenchmarkEncode(b *testing.B) {
	edg2Opts := Options{ZstdWindow: EncodeEDG2Window, ZstdLevel: zstd.SpeedDefault}

	b.Run("cached-16", func(b *testing.B) {
		imgs := make([]string, 16)
		for i := range imgs {
			imgs[i] = image(180 << 10)
		}
		body := conversation(16, imgs)

		b.Run("edg1", func(b *testing.B) {
			known := NewIndexLRU(64 << 20)
			first, err := EncodeFrame1(body, known, CompressAuto)
			if err != nil {
				b.Fatal(err)
			}
			first.Settle(true)
			b.SetBytes(int64(len(body)))
			var frame int
			for b.Loop() {
				res, err := EncodeFrame1(body, known, CompressAuto)
				if err != nil {
					b.Fatal(err)
				}
				frame = len(res.Frame)
			}
			b.ReportMetric(float64(len(body))/float64(frame), "ratio")
			b.ReportMetric(float64(frame), "frame_B")
		})

		b.Run("edg2", func(b *testing.B) {
			known := NewIndexLRU(64 << 20)
			recipes := NewIndexLRU(DefaultRecipeBytes)
			t1, err := EncodeFrame2(body, known, recipes, CompressAuto, edg2Opts)
			if err != nil {
				b.Fatal(err)
			}
			t1.Settle(true)
			t2, err := EncodeFrame2(body, known, recipes, CompressAuto, edg2Opts)
			if err != nil {
				b.Fatal(err)
			}
			t2.Settle(true)

			b.SetBytes(int64(len(body)))
			var frame int
			for b.Loop() {
				res, err := EncodeFrame2(body, known, recipes, CompressAuto, edg2Opts)
				if err != nil {
					b.Fatal(err)
				}
				frame = len(res.Frame)
			}
			b.ReportMetric(float64(len(body))/float64(frame), "ratio")
			b.ReportMetric(float64(frame), "frame_B")
		})
	})

	freshInputs := []struct {
		name string
		body []byte
	}{
		{"new-text", prose(4 << 20)},
		{"mixed-text-base64", mixedTextBase64(1<<20, 1500<<10)},
	}
	for _, in := range freshInputs {
		b.Run(in.name, func(b *testing.B) {
			b.Run("edg1", func(b *testing.B) {
				b.SetBytes(int64(len(in.body)))
				var frame int
				for b.Loop() {
					res, err := EncodeFrame1(in.body, NewIndexLRU(64<<20), CompressAuto)
					if err != nil {
						b.Fatal(err)
					}
					frame = len(res.Frame)
				}
				b.ReportMetric(float64(len(in.body))/float64(frame), "ratio")
				b.ReportMetric(float64(frame), "frame_B")
			})
			b.Run("edg2", func(b *testing.B) {
				b.SetBytes(int64(len(in.body)))
				var frame int
				for b.Loop() {
					res, err := EncodeFrame2(in.body, NewIndexLRU(64<<20), NewIndexLRU(DefaultRecipeBytes), CompressAuto, edg2Opts)
					if err != nil {
						b.Fatal(err)
					}
					frame = len(res.Frame)
				}
				b.ReportMetric(float64(len(in.body))/float64(frame), "ratio")
				b.ReportMetric(float64(frame), "frame_B")
			})
		})
	}
}

func TestFrameModesRoundTrip(t *testing.T) {
	inputs := map[string][]byte{"base64": []byte(image(400 << 10)), "text": prose(400 << 10)}
	for name, body := range inputs {
		for _, m := range modes {
			res, err := EncodeFrame1(body, NewIndexLRU(64<<20), m.mode)
			if err != nil {
				t.Fatal(err)
			}
			got, missing, err := DecodeFrame1(res.Frame, len(body), NewChunkCache(64<<20))
			if err != nil || len(missing) != 0 || !bytes.Equal(got, body) {
				t.Fatalf("%s/%s: err %v, missing %d", name, m.name, err, len(missing))
			}
			ratio := float64(len(body)) / float64(len(res.Frame))
			if m.mode != CompressOff && ratio < 1.25 {
				t.Errorf("%s/%s: ratio %.2f", name, m.name, ratio)
			}
			if m.mode == CompressOff && ratio > 1.01 {
				t.Errorf("%s/off compressed: ratio %.2f", name, ratio)
			}
		}
	}
}

func TestEDG2ModesRoundTrip(t *testing.T) {
	inputs := map[string][]byte{
		"base64": []byte(image(400 << 10)),
		"text":   prose(400 << 10),
		"mixed":  mixedTextBase64(200<<10, 400<<10),
	}
	for name, body := range inputs {
		for _, m := range modes {
			res, err := EncodeFrame2(body, NewIndexLRU(64<<20), NewIndexLRU(DefaultRecipeBytes), m.mode, Options{
				ZstdWindow: FrontEDG2Window,
				ZstdLevel:  zstd.SpeedFastest,
			})
			if err != nil {
				t.Fatal(err)
			}
			dec, err := DecodeFrame2(res.Frame, len(body), NewChunkCache(64<<20), NewRecipeLRU(DefaultRecipeBytes))
			if err != nil || dec.HasMissing() || !bytes.Equal(dec.Body, body) {
				t.Fatalf("edg2 %s/%s: err %v, missing %+v", name, m.name, err, dec)
			}
			ratio := float64(len(body)) / float64(len(res.Frame))
			if m.mode != CompressOff && ratio < 1.25 {
				t.Errorf("edg2 %s/%s: ratio %.2f (want >= 1.25; AllLitEntropy broken?)", name, m.name, ratio)
			}
			if m.mode == CompressOff && ratio > 1.01 {
				t.Errorf("edg2 %s/off compressed: ratio %.2f", name, ratio)
			}
		}
	}
}

func TestEDG2MixedFrameBeatsEDG1(t *testing.T) {
	buildLongRangeMixed := func() []byte {
		var part bytes.Buffer
		for i := 0; i < 4000; i++ {
			fmt.Fprintf(&part, `{"id":"req-%06d","file":"pkg/service/handler_%03d.go","msg":"processing request batch %d with status ok"},`+"\n", i, i%251, i)
		}
		textA := part.Bytes()
		textB := bytes.ReplaceAll(textA, []byte(`"status ok"`), []byte(`"status ok v2"`))
		var b bytes.Buffer
		b.WriteString(`{"messages":[{"role":"user","content":"`)
		b.Write(textA)
		b.WriteString(`"},{"role":"user","image":"`)
		b.WriteString(image(200 << 10))
		b.WriteString(`"},{"role":"assistant","content":"`)
		b.Write(textB)
		b.WriteString(`"}]}`)
		return b.Bytes()
	}

	cases := []struct {
		name       string
		body       []byte
		minGainPct float64
	}{
		{"mixed-json-base64-window", buildLongRangeMixed(), 7.0},
		{"mixed-text-base64", mixedTextBase64(400<<10, 600<<10), 1.0},
	}
	configs := []struct {
		name string
		opts Options
	}{
		{"front-fastest-512k", Options{ZstdWindow: FrontEDG2Window, ZstdLevel: zstd.SpeedFastest}},
		{"encode-default-2m", Options{ZstdWindow: EncodeEDG2Window, ZstdLevel: zstd.SpeedDefault}},
	}
	for _, tc := range cases {
		edg1, err := EncodeFrame1(tc.body, NewIndexLRU(64<<20), CompressAuto)
		if err != nil {
			t.Fatal(err)
		}
		for _, cfg := range configs {
			t.Run(tc.name+"/"+cfg.name, func(t *testing.T) {
				edg2, err := EncodeFrame2(tc.body, NewIndexLRU(64<<20), NewIndexLRU(DefaultRecipeBytes), CompressAuto, cfg.opts)
				if err != nil {
					t.Fatal(err)
				}
				dec, err := DecodeFrame2(edg2.Frame, len(tc.body), NewChunkCache(64<<20), NewRecipeLRU(DefaultRecipeBytes))
				if err != nil || dec.HasMissing() || !bytes.Equal(dec.Body, tc.body) {
					t.Fatalf("decode failed: err=%v missing=%v", err, dec)
				}
				gainPct := 100 * float64(len(edg1.Frame)-len(edg2.Frame)) / float64(len(edg1.Frame))
				t.Logf("body=%d edg1=%d (%.2fx) edg2=%d (%.2fx, %.1f%% smaller)",
					len(tc.body), len(edg1.Frame), float64(len(tc.body))/float64(len(edg1.Frame)),
					len(edg2.Frame), float64(len(tc.body))/float64(len(edg2.Frame)), gainPct)
				if gainPct < tc.minGainPct {
					t.Fatalf("edg2 (%d) gain %.1f%% < %.1f%% over edg1 (%d) on %s",
						len(edg2.Frame), gainPct, tc.minGainPct, len(edg1.Frame), tc.name)
				}
			})
		}
	}

	pureB64 := []byte(image(400 << 10))
	for _, cfg := range configs {
		t.Run("pure-base64/"+cfg.name, func(t *testing.T) {
			edg2, err := EncodeFrame2(pureB64, NewIndexLRU(64<<20), NewIndexLRU(DefaultRecipeBytes), CompressAuto, cfg.opts)
			if err != nil {
				t.Fatal(err)
			}
			ratio := float64(len(pureB64)) / float64(len(edg2.Frame))
			if ratio < 1.30 {
				t.Fatalf("pure base64 ratio %.3f < 1.30 (AllLitEntropyCompression not effective)", ratio)
			}
			dec, err := DecodeFrame2(edg2.Frame, len(pureB64), NewChunkCache(64<<20), NewRecipeLRU(DefaultRecipeBytes))
			if err != nil || dec.HasMissing() || !bytes.Equal(dec.Body, pureB64) {
				t.Fatalf("decode pure base64 failed: err=%v", err)
			}
		})
	}
}

func TestUnansweredChunksAreSentAgain(t *testing.T) {
	known := NewIndexLRU(64 << 20)
	body := prose(400 << 10)
	first, _ := EncodeFrame1(body, known, CompressAuto)
	second, _ := EncodeFrame1(body, known, CompressAuto)
	if second.Refs != 0 || second.Literals != first.Literals {
		t.Fatalf("second frame referenced %d chunks still in flight", second.Refs)
	}
	first.Settle(true)
	second.Settle(false)
	third, _ := EncodeFrame1(body, known, CompressAuto)
	if third.Literals != 0 {
		t.Fatalf("third frame resent %d held chunks", third.Literals)
	}
}

func TestEDG2UnansweredRecipesAreSentAsD(t *testing.T) {
	known := NewIndexLRU(64 << 20)
	recipes := NewIndexLRU(DefaultRecipeBytes)
	body := prose(600 << 10)
	opts := Options{ZstdWindow: FrontEDG2Window, ZstdLevel: zstd.SpeedFastest}

	t1, err := EncodeFrame2(body, known, recipes, CompressAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	t1.Settle(true)

	frameA, err := EncodeFrame2(body, known, recipes, CompressAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	if frameA.RecipesDefined == 0 || frameA.RecipesUsed != 0 {
		t.Fatalf("frame A: defined=%d used=%d, want defined>0 used=0", frameA.RecipesDefined, frameA.RecipesUsed)
	}
	frameB, err := EncodeFrame2(body, known, recipes, CompressAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	if frameB.RecipesUsed != 0 || frameB.RecipesDefined != frameA.RecipesDefined {
		t.Fatalf("frame B emitted M while A in flight: defined=%d used=%d", frameB.RecipesDefined, frameB.RecipesUsed)
	}
	if tags := inspectEDG2Tags(t, frameB.Frame); tags.M != 0 || tags.D != frameA.RecipesDefined {
		t.Fatalf("frame B wire tags = %+v, want D=%d M=0", tags, frameA.RecipesDefined)
	}

	frameA.Settle(true)
	frameB.Settle(false)

	frameC, err := EncodeFrame2(body, known, recipes, CompressAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	if frameC.RecipesUsed != frameA.RecipesDefined || frameC.RecipesDefined != 0 {
		t.Fatalf("frame C: defined=%d used=%d, want defined=0 used=%d", frameC.RecipesDefined, frameC.RecipesUsed, frameA.RecipesDefined)
	}
	if tags := inspectEDG2Tags(t, frameC.Frame); tags.M != frameA.RecipesDefined || tags.D != 0 {
		t.Fatalf("frame C wire tags = %+v, want D=0 M=%d", tags, frameA.RecipesDefined)
	}
}

func TestLostFrameForgetsItsChunks(t *testing.T) {
	known := NewIndexLRU(64 << 20)
	body := prose(400 << 10)
	first, _ := EncodeFrame1(body, known, CompressAuto)
	first.Settle(false)
	if entries, _ := known.Stats(); entries != 0 {
		t.Fatalf("index kept %d chunks of a lost frame", entries)
	}
	first.Settle(false)
}

func TestRepeatWithinFrameIsReferenced(t *testing.T) {
	part := prose(400 << 10)
	body := append(append([]byte{}, part...), part...)
	res, err := EncodeFrame1(body, NewIndexLRU(64<<20), CompressOff)
	if err != nil {
		t.Fatal(err)
	}
	if res.Refs == 0 {
		t.Fatal("a repeat inside one frame was sent as literals")
	}
	got, missing, err := DecodeFrame1(res.Frame, len(body), NewChunkCache(64<<20))
	if err != nil || len(missing) != 0 || !bytes.Equal(got, body) {
		t.Fatalf("err %v, missing %d", err, len(missing))
	}

	res2, err := EncodeFrame2(body, NewIndexLRU(64<<20), NewIndexLRU(DefaultRecipeBytes), CompressOff, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Refs == 0 || res2.RecipesDefined != 0 || res2.RecipesUsed != 0 {
		t.Fatalf("edg2 in-frame repeat: refs=%d defined=%d used=%d, want refs>0 defined=0 used=0",
			res2.Refs, res2.RecipesDefined, res2.RecipesUsed)
	}
	dec2, err := DecodeFrame2(res2.Frame, len(body), NewChunkCache(64<<20), NewRecipeLRU(DefaultRecipeBytes))
	if err != nil || dec2.HasMissing() || !bytes.Equal(dec2.Body, body) {
		t.Fatalf("edg2 decode: err=%v dec=%+v", err, dec2)
	}
}

func TestEncodeAllocatesOneFrame(t *testing.T) {
	body := []byte(image(8 << 20))
	if _, err := EncodeFrame1(body[:64<<10], NewIndexLRU(64<<20), CompressAuto); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	res, err := EncodeFrame1(body, NewIndexLRU(64<<20), CompressAuto)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	ratio := float64(after.TotalAlloc-before.TotalAlloc) / float64(len(body))
	t.Logf("edg1 allocated %.3fx the body for a %.3fx frame", ratio, float64(len(res.Frame))/float64(len(body)))
	if ratio > 1.25 {
		t.Fatalf("edg1 encoding allocated %.2fx the body", ratio)
	}

	opts := Options{ZstdWindow: FrontEDG2Window, ZstdLevel: zstd.SpeedFastest}
	if _, err := EncodeFrame2(body[:64<<10], NewIndexLRU(64<<20), NewIndexLRU(DefaultRecipeBytes), CompressAuto, opts); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.ReadMemStats(&before)
	res2, err := EncodeFrame2(body, NewIndexLRU(64<<20), NewIndexLRU(DefaultRecipeBytes), CompressAuto, opts)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	ratio2 := float64(after.TotalAlloc-before.TotalAlloc) / float64(len(body))
	t.Logf("edg2 allocated %.3fx the body for a %.3fx frame", ratio2, float64(len(res2.Frame))/float64(len(body)))
	if ratio2 > 1.25 {
		t.Fatalf("edg2 encoding allocated %.2fx the body", ratio2)
	}
}

func TestParseCompression(t *testing.T) {
	for _, s := range []string{"auto", "huffman", "off"} {
		if _, err := ParseCompression(s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ParseCompression("best"); err == nil {
		t.Fatal("accepted an unknown mode")
	}
}

func TestDecodeRejectsOverrunAfterMissing(t *testing.T) {
	const want = 4096 // maxChunks = 4096/2048 + 2 = 4

	buildEDG1 := func(t *testing.T, write func(*bytes.Buffer)) []byte {
		t.Helper()
		var raw bytes.Buffer
		write(&raw)
		var out bytes.Buffer
		out.WriteString(FrameMagic1)
		zw, err := flate.NewWriter(&out, flate.BestSpeed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := zw.Write(raw.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}

	buildEDG2 := func(t *testing.T, write func(*bytes.Buffer)) []byte {
		t.Helper()
		var raw bytes.Buffer
		write(&raw)
		var out bytes.Buffer
		out.WriteString(FrameMagic2)
		out.WriteByte(EDG2CompZstd)
		enc, err := zstd.NewWriter(&out, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(FrontEDG2Window))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := enc.Write(raw.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := enc.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}

	writeLit := func(b *bytes.Buffer, n int) {
		var tmp [binary.MaxVarintLen64]byte
		b.WriteByte('L')
		b.Write(tmp[:binary.PutUvarint(tmp[:], uint64(n))])
		b.Write(make([]byte, n))
	}

	t.Run("edg1/missing_then_many_R", func(t *testing.T) {
		frame := buildEDG1(t, func(b *bytes.Buffer) {
			for i := 0; i < 1000; i++ {
				var d Hash32
				binary.LittleEndian.PutUint64(d[:8], uint64(i+1))
				b.WriteByte('R')
				b.Write(d[:])
			}
			b.WriteByte('E')
		})
		_, _, err := DecodeFrame1(frame, want, NewChunkCache(64<<20))
		if !errors.Is(err, ErrFrame) {
			t.Fatalf("expected ErrFrame for excess R after missing, got %v", err)
		}
	})

	t.Run("edg1/missing_then_overrun_L", func(t *testing.T) {
		frame := buildEDG1(t, func(b *bytes.Buffer) {
			var missing Hash32
			missing[0] = 0xAA
			b.WriteByte('R')
			b.Write(missing[:])
			writeLit(b, want+1)
			b.WriteByte('E')
		})
		cache := NewChunkCache(64 << 20)
		_, _, err := DecodeFrame1(frame, want, cache)
		if !errors.Is(err, ErrFrame) {
			t.Fatalf("expected ErrFrame for overrun L after missing, got %v", err)
		}
		if entries, _ := cache.Stats(); entries != 0 {
			t.Fatalf("overrun literal polluted cache with %d entries", entries)
		}
	})

	t.Run("edg2/missing_then_many_R", func(t *testing.T) {
		frame := buildEDG2(t, func(b *bytes.Buffer) {
			for i := 0; i < 1000; i++ {
				var k Key16
				binary.LittleEndian.PutUint64(k[:8], uint64(i+1))
				b.WriteByte('R')
				b.Write(k[:])
			}
			b.WriteByte('E')
		})
		_, err := DecodeFrame2(frame, want, NewChunkCache(64<<20), NewRecipeLRU(DefaultRecipeBytes))
		if !errors.Is(err, ErrFrame) {
			t.Fatalf("expected ErrFrame for excess R after missing, got %v", err)
		}
	})

	t.Run("edg2/missing_then_overrun_L", func(t *testing.T) {
		frame := buildEDG2(t, func(b *bytes.Buffer) {
			var missing Key16
			missing[0] = 0xBB
			b.WriteByte('R')
			b.Write(missing[:])
			writeLit(b, want+1)
			b.WriteByte('E')
		})
		cache := NewChunkCache(64 << 20)
		_, err := DecodeFrame2(frame, want, cache, NewRecipeLRU(DefaultRecipeBytes))
		if !errors.Is(err, ErrFrame) {
			t.Fatalf("expected ErrFrame for overrun L after missing, got %v", err)
		}
		if entries, _ := cache.Stats(); entries != 0 {
			t.Fatalf("overrun literal polluted cache with %d entries", entries)
		}
	})

	t.Run("edg2/missing_then_overrun_cached_R", func(t *testing.T) {
		cache := NewChunkCache(64 << 20)
		big := make([]byte, want+1)
		bigKey := Hash16(big)
		cache.Put(bigKey, len(big), big)

		frame := buildEDG2(t, func(b *bytes.Buffer) {
			var missing Key16
			missing[0] = 0xCC
			b.WriteByte('R')
			b.Write(missing[:])
			b.WriteByte('R')
			b.Write(bigKey[:])
			b.WriteByte('E')
		})
		_, err := DecodeFrame2(frame, want, cache, NewRecipeLRU(DefaultRecipeBytes))
		if !errors.Is(err, ErrFrame) {
			t.Fatalf("expected ErrFrame for cached R overrun after missing, got %v", err)
		}
	})

	t.Run("edg2/missing_then_overrun_D", func(t *testing.T) {
		frame := buildEDG2(t, func(b *bytes.Buffer) {
			var missing Key16
			missing[0] = 0xDD
			b.WriteByte('R')
			b.Write(missing[:])
			var tmp [binary.MaxVarintLen64]byte
			b.WriteByte('D')
			b.Write(tmp[:binary.PutUvarint(tmp[:], 4)])
			for i := 0; i < 4; i++ {
				var k Key16
				k[0] = byte(i + 1)
				b.Write(k[:])
			}
			b.WriteByte('E')
		})
		_, err := DecodeFrame2(frame, want, NewChunkCache(64<<20), NewRecipeLRU(DefaultRecipeBytes))
		if !errors.Is(err, ErrFrame) {
			t.Fatalf("expected ErrFrame for excess D chunks after missing, got %v", err)
		}
	})

	t.Run("want_zero_safe", func(t *testing.T) {
		f1 := buildEDG1(t, func(b *bytes.Buffer) { b.WriteByte('E') })
		if got, missing, err := DecodeFrame1(f1, 0, NewChunkCache(64<<20)); err != nil || len(got) != 0 || len(missing) != 0 {
			t.Fatalf("edg1 want=0 empty: got=%d missing=%d err=%v", len(got), len(missing), err)
		}
		f2 := buildEDG2(t, func(b *bytes.Buffer) { b.WriteByte('E') })
		if dec, err := DecodeFrame2(f2, 0, NewChunkCache(64<<20), NewRecipeLRU(DefaultRecipeBytes)); err != nil || len(dec.Body) != 0 || dec.HasMissing() {
			t.Fatalf("edg2 want=0 empty: dec=%+v err=%v", dec, err)
		}
	})
}

func TestRecipeLRUEntryOverhead(t *testing.T) {
	r := NewRecipeLRU(1024)
	h := []Key16{{1}}
	r.Put(Key16{9}, h)
	entries, used := r.Stats()
	wantUsed := int64(RecipeEntryBytes + len(h)*len(Key16{}))
	if entries != 1 || used != wantUsed {
		t.Fatalf("RecipeLRU stats = (%d, %d), want (1, %d)", entries, used, wantUsed)
	}
}
