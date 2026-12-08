package edg2

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func TestL3aIndexSnapshotRoundTripOverPipe(t *testing.T) {
	encOld := NewEncoderState(64<<20, DefaultRecipeBytes)
	dec := NewDecoderState(64<<20, DefaultRecipeBytes)
	opts := Options{ZstdWindow: FrontEDG2Window, ZstdLevel: zstd.SpeedFastest}

	body := prose(600 << 10)
	// Turn 1: settle chunks.
	t1, err := encOld.EncodeFrame2(body, CompressAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := dec.DecodeFrame2(t1.Frame, len(body)); err != nil || out.HasMissing() {
		t.Fatalf("turn 1 decode: err=%v out=%+v", err, out)
	}
	t1.Settle(true)

	// Turn 2: settle recipes ('D').
	t2, err := encOld.EncodeFrame2(body, CompressAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := dec.DecodeFrame2(t2.Frame, len(body)); err != nil || out.HasMissing() {
		t.Fatalf("turn 2 decode: err=%v out=%+v", err, out)
	}
	t2.Settle(true)

	// Add an unsettled in-flight claim that MUST NOT be exported.
	unsettledBody := prose(64 << 10)
	unsettledBody[0] ^= 0xFF
	inFlight, err := encOld.EncodeFrame2(unsettledBody, CompressAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer inFlight.Settle(false)

	// Stream over an anonymous os.Pipe() like L3a SIGUSR2 handoff.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	errCh := make(chan error, 1)
	go func() {
		err := encOld.ExportIndexSnapshot(pw)
		_ = pw.Close()
		errCh <- err
	}()

	encNew := NewEncoderState(64<<20, DefaultRecipeBytes)
	if err := encNew.ImportIndexSnapshot(pr); err != nil {
		t.Fatalf("ImportIndexSnapshot: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("ExportIndexSnapshot: %v", err)
	}

	// New encoder must immediately emit 'M' with 0 literals and decode cleanly on existing decoder.
	t3, err := encNew.EncodeFrame2(body, CompressAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	tags := inspectEDG2Tags(t, t3.Frame)
	if tags.M == 0 || tags.L != 0 || tags.D != 0 {
		t.Fatalf("post-handoff tags = %+v, want M>0 D=0 L=0", tags)
	}
	out3, err := dec.DecodeFrame2(t3.Frame, len(body))
	if err != nil || out3.HasMissing() || !bytes.Equal(out3.Body, body) {
		t.Fatalf("post-handoff decode: err=%v out=%+v", err, out3)
	}

	// Unsettled in-flight chunks must NOT be treated as held in encNew.
	tUnsettled, err := encNew.EncodeFrame2(unsettledBody, CompressAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	if tUnsettled.Literals == 0 {
		t.Fatal("unsettled in-flight chunks leaked into L3a snapshot")
	}
}

func TestL3aIndexSnapshotPreservesLRUOrder(t *testing.T) {
	encOld := NewEncoderState(300, 300)
	kA, kB, kC := Key16{1}, Key16{2}, Key16{3}
	encOld.Known.Put(kA, 100, nil)
	encOld.Known.Put(kB, 100, nil)
	encOld.Known.Put(kC, 100, nil)
	// Touch kA so LRU order is: kB (coldest) -> kC -> kA (hottest).
	if !encOld.Known.Claim(kA, 100) {
		t.Fatal("expected kA to be held")
	}

	var buf bytes.Buffer
	if err := encOld.ExportIndexSnapshot(&buf); err != nil {
		t.Fatal(err)
	}
	snap := append([]byte(nil), buf.Bytes()...)

	// Import into capacity=200: coldest kB must be evicted, kC and kA must survive.
	encSmall := NewEncoderState(200, 300)
	if err := encSmall.ImportIndexSnapshot(bytes.NewReader(snap)); err != nil {
		t.Fatal(err)
	}
	if encSmall.Known.Claim(kB, 100) {
		t.Fatal("coldest key kB survived eviction; LRU order was not preserved")
	}
	// Re-import cleanly to check kA and kC without disturbing capacity.
	if err := encSmall.ImportIndexSnapshot(bytes.NewReader(snap)); err != nil {
		t.Fatal(err)
	}
	if !encSmall.Known.Claim(kA, 100) {
		t.Fatal("hottest key kA was lost")
	}
	if !encSmall.Known.Claim(kC, 100) {
		t.Fatal("warm key kC was lost")
	}
}

func TestL3aIndexSnapshotCorruptStreams(t *testing.T) {
	enc := NewEncoderState(64<<20, DefaultRecipeBytes)
	enc.Known.Put(Key16{1}, 4096, nil)
	enc.Recipes.Put(Key16{2}, 512, nil)

	var valid bytes.Buffer
	if err := enc.ExportIndexSnapshot(&valid); err != nil {
		t.Fatal(err)
	}
	good := valid.Bytes()

	cases := map[string][]byte{
		"empty":        nil,
		"bad_magic":    append([]byte("XXXX"), good[4:]...),
		"bad_version":  func() []byte { b := append([]byte(nil), good...); b[4] = 99; return b }(),
		"bad_flags":    func() []byte { b := append([]byte(nil), good...); b[5] = 1; return b }(),
		"truncated":    good[:len(good)-3],
		"bad_checksum": func() []byte { b := append([]byte(nil), good...); b[len(b)-1] ^= 0xFF; return b }(),
		"flipped_body": func() []byte { b := append([]byte(nil), good...); b[snapHeaderSize] ^= 0x01; return b }(),
		"zero_size": func() []byte {
			b := append([]byte(nil), good...)
			binary.LittleEndian.PutUint32(b[snapHeaderSize+16:snapHeaderSize+20], 0)
			return b
		}(),
	}

	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			dst := NewEncoderState(64<<20, DefaultRecipeBytes)
			dst.Known.Put(Key16{9}, 1024, nil)
			err := dst.ImportIndexSnapshot(bytes.NewReader(data))
			if !errors.Is(err, ErrCorruptSnapshot) {
				t.Fatalf("%s: err = %v, want ErrCorruptSnapshot", name, err)
			}
			if n, _ := dst.Known.Stats(); n != 0 {
				t.Fatalf("%s: failed import left %d entries in Known", name, n)
			}
		})
	}
}

func TestL3bCacheStreamRoundTripAndReleaseAll(t *testing.T) {
	enc := NewEncoderState(64<<20, DefaultRecipeBytes)
	decOld := NewDecoderState(64<<20, DefaultRecipeBytes)
	opts := Options{ZstdWindow: FrontEDG2Window, ZstdLevel: zstd.SpeedFastest}

	body := prose(600 << 10)
	for turn := 1; turn <= 2; turn++ {
		res, err := enc.EncodeFrame2(body, CompressAuto, opts)
		if err != nil {
			t.Fatal(err)
		}
		out, err := decOld.DecodeFrame2(res.Frame, len(body))
		if err != nil || out.HasMissing() || !bytes.Equal(out.Body, body) {
			t.Fatalf("turn %d decode: err=%v out=%+v", turn, err, out)
		}
		res.Settle(true)
	}
	wantChunks, wantBytes := decOld.Cache.Stats()
	wantRecipes, _ := decOld.Recipes.Stats()
	if wantChunks == 0 || wantRecipes == 0 {
		t.Fatalf("expected non-empty decoder state: chunks=%d recipes=%d", wantChunks, wantRecipes)
	}

	pr, pw := io.Pipe()
	type expRes struct {
		count int
		bytes int64
		err   error
	}
	ch := make(chan expRes, 1)
	go func() {
		c, b, err := decOld.ExportCacheStream(pw)
		_ = pw.Close()
		ch <- expRes{c, b, err}
	}()

	decNew := NewDecoderState(64<<20, DefaultRecipeBytes)
	impCount, impBytes, err := decNew.ImportCacheStream(pr)
	if err != nil {
		t.Fatalf("ImportCacheStream: %v", err)
	}
	exp := <-ch
	if exp.err != nil {
		t.Fatalf("ExportCacheStream: %v", exp.err)
	}
	if exp.count != impCount || exp.bytes != impBytes || impCount != wantChunks || impBytes != wantBytes {
		t.Fatalf("stream counts mismatch: exp=(%d,%d) imp=(%d,%d) want=(%d,%d)",
			exp.count, exp.bytes, impCount, impBytes, wantChunks, wantBytes)
	}
	if gotRecipes, _ := decNew.Recipes.Stats(); gotRecipes != wantRecipes {
		t.Fatalf("imported recipes = %d, want %d", gotRecipes, wantRecipes)
	}

	// Old process immediately releases all heap memory upon entering DRAIN.
	decOld.ReleaseAll()
	if n, u := decOld.Cache.Stats(); n != 0 || u != 0 {
		t.Fatalf("old cache not empty after ReleaseAll: (%d, %d)", n, u)
	}
	if n, u := decOld.Recipes.Stats(); n != 0 || u != 0 {
		t.Fatalf("old recipes not empty after ReleaseAll: (%d, %d)", n, u)
	}

	// Encoder continues seamlessly with 'M' frames against decNew (0 missing, 0 reset).
	t3, err := enc.EncodeFrame2(body, CompressAuto, opts)
	if err != nil {
		t.Fatal(err)
	}
	tags := inspectEDG2Tags(t, t3.Frame)
	if tags.M == 0 || tags.L != 0 {
		t.Fatalf("turn 3 tags = %+v, want M>0 L=0", tags)
	}
	out3, err := decNew.DecodeFrame2(t3.Frame, len(body))
	if err != nil || out3.HasMissing() || !bytes.Equal(out3.Body, body) {
		t.Fatalf("new decoder failed on M frame after L3b handoff: err=%v out=%+v", err, out3)
	}
}

func TestL3bCacheStreamPreservesLRUOrder(t *testing.T) {
	decOld := NewDecoderState(300, DefaultRecipeBytes)
	vA, vB, vC := bytes.Repeat([]byte("A"), 100), bytes.Repeat([]byte("B"), 100), bytes.Repeat([]byte("C"), 100)
	kA, kB, kC := Hash16(vA), Hash16(vB), Hash16(vC)
	decOld.Cache.Put(kA, len(vA), vA)
	decOld.Cache.Put(kB, len(vB), vB)
	decOld.Cache.Put(kC, len(vC), vC)
	// Touch kA so order is: kB (coldest) -> kC -> kA (hottest).
	if _, ok := decOld.Cache.Get(kA); !ok {
		t.Fatal("expected hit on kA")
	}

	var buf bytes.Buffer
	if _, _, err := decOld.ExportCacheStream(&buf); err != nil {
		t.Fatal(err)
	}

	// Import into capacity=200: kB must be evicted, kC and kA must survive with exact bytes.
	decSmall := NewDecoderState(200, DefaultRecipeBytes)
	if _, _, err := decSmall.ImportCacheStream(&buf); err != nil {
		t.Fatal(err)
	}
	if _, ok := decSmall.Cache.Get(kB); ok {
		t.Fatal("coldest chunk kB survived; LRU order not preserved")
	}
	if got, ok := decSmall.Cache.Get(kA); !ok || !bytes.Equal(got, vA) {
		t.Fatal("hottest chunk kA missing or corrupted")
	}
	if got, ok := decSmall.Cache.Get(kC); !ok || !bytes.Equal(got, vC) {
		t.Fatal("warm chunk kC missing or corrupted")
	}
}

func TestL3bCacheStreamCorruptStreams(t *testing.T) {
	dec := NewDecoderState(64<<20, DefaultRecipeBytes)
	v := bytes.Repeat([]byte("Z"), 64)
	k := Hash16(v)
	dec.Cache.Put(k, len(v), v)
	dec.Recipes.Put(RecipeID([]Key16{k}), []Key16{k})

	var valid bytes.Buffer
	if _, _, err := dec.ExportCacheStream(&valid); err != nil {
		t.Fatal(err)
	}
	good := valid.Bytes()

	cases := map[string][]byte{
		"empty":         nil,
		"bad_magic":     append([]byte("BAD!"), good[4:]...),
		"bad_version":   func() []byte { b := append([]byte(nil), good...); b[4] = 7; return b }(),
		"bad_flags":     func() []byte { b := append([]byte(nil), good...); b[5] = 2; return b }(),
		"truncated":     good[:len(good)-5],
		"bad_checksum":  func() []byte { b := append([]byte(nil), good...); b[len(b)-1] ^= 0xFF; return b }(),
		"flipped_chunk": func() []byte { b := append([]byte(nil), good...); b[snapHeaderSize+20] ^= 0x80; return b }(),
		"zero_val_len": func() []byte {
			b := append([]byte(nil), good...)
			binary.LittleEndian.PutUint32(b[snapHeaderSize+16:snapHeaderSize+20], 0)
			return b
		}(),
		"huge_val_len": func() []byte {
			b := append([]byte(nil), good...)
			binary.LittleEndian.PutUint32(b[snapHeaderSize+16:snapHeaderSize+20], maxSnapshotChunkBytes+1)
			return b
		}(),
	}

	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			dst := NewDecoderState(64<<20, DefaultRecipeBytes)
			dst.Cache.Put(Key16{9}, 4, []byte("old!"))
			_, _, err := dst.ImportCacheStream(bytes.NewReader(data))
			if !errors.Is(err, ErrCorruptSnapshot) {
				t.Fatalf("%s: err = %v, want ErrCorruptSnapshot", name, err)
			}
			if n, _ := dst.Cache.Stats(); n != 0 {
				t.Fatalf("%s: failed import left %d chunks", name, n)
			}
		})
	}
}

func TestConcurrentEncodeDecodeSnapshotRace(t *testing.T) {
	enc := NewEncoderState(4<<20, DefaultRecipeBytes)
	dec := NewDecoderState(4<<20, DefaultRecipeBytes)
	budget := NewInflightBudget(16 << 20)
	opts := Options{ZstdWindow: FrontEDG2Window, ZstdLevel: zstd.SpeedFastest}

	bodies := [][]byte{
		prose(128 << 10),
		prose(200 << 10),
		mixedTextBase64(64<<10, 64<<10),
	}

	var wg sync.WaitGroup
	// Concurrent encode + decode + settle workers.
	for w := 0; w < 6; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				body := bodies[(id+i)%len(bodies)]
				share := budget.TakeWithin(context.Background(), int64(len(body))+RequestOverhead, time.Second)
				if share == nil {
					continue
				}
				res, err := enc.EncodeFrame2(body, CompressAuto, opts)
				if err != nil {
					share.Free()
					t.Errorf("encode: %v", err)
					return
				}
				res.OnSettle(func(bool) { share.Free() })
				out, err := dec.DecodeFrame2(res.Frame, len(body))
				if err != nil {
					res.Settle(false)
					t.Errorf("decode: %v", err)
					return
				}
				res.Settle(true)
				if out.HasMissing() {
					reframed, err := enc.Reframe2(body, out.MissingKeys, CompressAuto, opts)
					if err != nil {
						t.Errorf("reframe: %v", err)
						return
					}
					if _, err := dec.DecodeFrame2(reframed.Frame, len(body)); err != nil {
						reframed.Settle(false)
						t.Errorf("reframe decode: %v", err)
						return
					}
					reframed.Settle(true)
				}
			}
		}(w)
	}

	// Concurrent L3a and L3b snapshot exporters running lock-free while traffic flows.
	for s := 0; s < 2; s++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				var idxBuf bytes.Buffer
				if err := enc.ExportIndexSnapshot(&idxBuf); err != nil {
					t.Errorf("ExportIndexSnapshot: %v", err)
					return
				}
				dstEnc := NewEncoderState(4<<20, DefaultRecipeBytes)
				if err := dstEnc.ImportIndexSnapshot(&idxBuf); err != nil {
					t.Errorf("ImportIndexSnapshot: %v", err)
					return
				}

				var cacheBuf bytes.Buffer
				if _, _, err := dec.ExportCacheStream(&cacheBuf); err != nil {
					t.Errorf("ExportCacheStream: %v", err)
					return
				}
				dstDec := NewDecoderState(4<<20, DefaultRecipeBytes)
				if _, _, err := dstDec.ImportCacheStream(&cacheBuf); err != nil {
					t.Errorf("ImportCacheStream: %v", err)
					return
				}
			}
		}()
	}

	wg.Wait()
	if used := budget.Used(); used != 0 {
		t.Fatalf("InflightBudget leaked %d bytes", used)
	}
}
