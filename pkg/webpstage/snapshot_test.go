package webpstage

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestSnapshotRoundTripPreservesWebPAndPassthroughPinningOverPipe(t *testing.T) {
	// Populate source stage with:
	// 1. webpImg: transcoded to WebP
	// 2. shedImg: shed due to tight deadline -> pinned as passthrough PNG
	// 3. lateImg: timed out while transcoding -> pinned as passthrough PNG
	// 4. keptImg: barely shrank (> 80%) -> pinned as passthrough PNG
	// 5. tooLargeImg: exceeded decode budget -> pinned as passthrough PNG
	var srcCalls atomic.Int64
	lateRelease := make(chan struct{})
	keptURL := testImage(100 << 10)
	keptB64 := []byte(keptURL[len("data:image/png;base64,"):])
	lateURL := testImage(100 << 10)
	lateB64 := []byte(lateURL[len("data:image/png;base64,"):])
	webpURL := testImage(100 << 10)
	shedURL := sizedDimensionURL(4000, 3000, 100<<10, 'S') // 12 MP -> shed at 200ms wait
	tooLargeURL := dimensionURL(6000, 5000)                // 30 MP -> too large

	src := webpStage(t, 2, 200*time.Millisecond, func(b64 []byte) ([]byte, error) {
		srcCalls.Add(1)
		if bytes.Equal(b64, lateB64) {
			<-lateRelease
			return bytes.Clone(b64[:len(b64)/2]), nil
		}
		if bytes.Equal(b64, keptB64) {
			return bytes.Clone(b64[:len(b64)*9/10]), nil // kept (> 0.8)
		}
		return bytes.Clone(b64[:len(b64)/2]), nil
	})

	// Turn 1 on old process: settle all five images.
	// Process shedURL first while rate is at default 10 MP/s (12 MP takes 1.2s > 200ms).
	if got := src.Process(context.Background(), conversation(1, []string{shedURL})); !bytes.Equal(got, conversation(1, []string{shedURL})) {
		t.Fatal("shedImg should have been shed as PNG")
	}
	gotWebp := src.Process(context.Background(), conversation(1, []string{webpURL}))
	if want := conversation(1, []string{asWebp(webpURL)}); !bytes.Equal(gotWebp, want) {
		t.Fatal("webpImg was not transcoded on source stage")
	}
	if got := src.Process(context.Background(), conversation(1, []string{keptURL})); !bytes.Equal(got, conversation(1, []string{keptURL})) {
		t.Fatal("keptImg should stay PNG")
	}
	if got := src.Process(context.Background(), conversation(1, []string{tooLargeURL})); !bytes.Equal(got, conversation(1, []string{tooLargeURL})) {
		t.Fatal("tooLargeImg should stay PNG")
	}
	if got := src.Process(context.Background(), conversation(1, []string{lateURL})); !bytes.Equal(got, conversation(1, []string{lateURL})) {
		t.Fatal("lateImg should time out as PNG")
	}
	close(lateRelease)
	waitIdle(t, src)

	snap := src.Stats()
	if snap["replaced"] != int64(1) || snap["shed"] != int64(1) || snap["kept"] != int64(1) || snap["too_large"] != int64(1) || snap["late"] != int64(1) {
		t.Fatalf("unexpected source stats before handover: %v", snap)
	}

	if src.Cache().Len() != 5 {
		t.Fatalf("source cache has %d entries, want 5", src.Cache().Len())
	}

	// Simulate SIGUSR2 L3a handover over an anonymous os.Pipe.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	exportErr := make(chan error, 1)
	go func() {
		err := src.ExportSnapshot(pw)
		_ = pw.Close()
		exportErr <- err
	}()

	// New process starts with generous wait and a fast transcoder that WOULD
	// transcode shedImg, lateImg, keptImg if their passthrough pins were lost.
	var dstCalls atomic.Int64
	dst := webpStage(t, 4, 10*time.Second, halfTranscoder(&dstCalls))
	if err := dst.ImportSnapshot(pr); err != nil {
		t.Fatalf("ImportSnapshot: %v", err)
	}
	if err := <-exportErr; err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}

	if dst.Cache().Len() != 5 {
		t.Fatalf("dest cache has %d entries, want 5", dst.Cache().Len())
	}

	// Turn 2 on new process: every single image MUST keep its exact Turn 1 format
	// with ZERO re-transcoding and ZERO format flips (0 Prompt Cache invalidation).
	turn2 := conversation(5, []string{webpURL, shedURL, keptURL, tooLargeURL, lateURL})
	wantTurn2 := conversation(5, []string{asWebp(webpURL), shedURL, keptURL, tooLargeURL, lateURL})
	gotTurn2 := dst.Process(context.Background(), turn2)
	if !bytes.Equal(gotTurn2, wantTurn2) {
		t.Fatal("format flip detected after snapshot handover!")
	}
	if dstCalls.Load() != 0 {
		t.Fatalf("dest transcoded %d images after snapshot import, want 0", dstCalls.Load())
	}
}

func TestSnapshotPreservesLRUOrderAndBudget(t *testing.T) {
	c := NewImageCache(10 * (imageEntryBytes + 100))
	for i := byte(1); i <= 5; i++ {
		c.Put([32]byte{i}, ImageResult{Size: 100, WebP: bytes.Repeat([]byte{i}, 100)})
	}
	// Promote key 1 to MRU; LRU order from oldest to newest is now: 2, 3, 4, 5, 1.
	if _, ok := c.Get([32]byte{1}); !ok {
		t.Fatal("key 1 missing")
	}

	var buf bytes.Buffer
	if err := c.ExportSnapshot(&buf); err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}

	// Import into a smaller cache that fits only 3 entries: oldest (2 and 3)
	// must be evicted, keeping 4, 5, and 1.
	dst := NewImageCache(3 * (imageEntryBytes + 100))
	if err := dst.ImportSnapshot(&buf); err != nil {
		t.Fatalf("ImportSnapshot: %v", err)
	}
	if dst.Len() != 3 {
		t.Fatalf("dst len=%d, want 3", dst.Len())
	}
	for _, evicted := range []byte{2, 3} {
		if _, ok := dst.Get([32]byte{evicted}); ok {
			t.Fatalf("key %d should have been evicted as LRU", evicted)
		}
	}
	for _, kept := range []byte{4, 5, 1} {
		r, ok := dst.Get([32]byte{kept})
		if !ok || !bytes.Equal(r.WebP, bytes.Repeat([]byte{kept}, 100)) {
			t.Fatalf("key %d missing or corrupted after import", kept)
		}
	}
}

func TestSnapshotEmptyRoundTrip(t *testing.T) {
	src := NewImageCache(1 << 20)
	var buf bytes.Buffer
	if err := src.ExportSnapshot(&buf); err != nil {
		t.Fatalf("ExportSnapshot empty: %v", err)
	}
	if buf.Len() != snapshotHeaderSize+4 {
		t.Fatalf("empty snapshot len=%d, want %d", buf.Len(), snapshotHeaderSize+4)
	}
	dst := NewImageCache(1 << 20)
	if err := dst.ImportSnapshot(&buf); err != nil {
		t.Fatalf("ImportSnapshot empty: %v", err)
	}
	if dst.Len() != 0 {
		t.Fatalf("dst len=%d, want 0", dst.Len())
	}
}

func TestSnapshotRejectsCorruptStreamsWithoutMutatingTarget(t *testing.T) {
	src := NewImageCache(1 << 20)
	k1 := [32]byte{0x11}
	k2 := [32]byte{0x22}
	src.Put(k1, ImageResult{Size: 1000, WebP: []byte("webp-payload-1")})
	src.Put(k2, ImageResult{Size: 2000}) // passthrough

	var good bytes.Buffer
	if err := src.ExportSnapshot(&good); err != nil {
		t.Fatal(err)
	}
	raw := good.Bytes()

	existingKey := [32]byte{0x99}
	checkReject := func(name string, data []byte, wantErr error) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			dst := NewImageCache(1 << 20)
			dst.Put(existingKey, ImageResult{Size: 555, WebP: []byte("keep-me")})
			err := dst.ImportSnapshot(bytes.NewReader(data))
			if err == nil {
				t.Fatalf("expected error %v, got nil", wantErr)
			}
			if wantErr != nil && !errors.Is(err, wantErr) {
				t.Fatalf("got err %v, want %v", err, wantErr)
			}
			// Target cache must remain untouched.
			if dst.Len() != 1 {
				t.Fatalf("corrupt import mutated cache len to %d", dst.Len())
			}
			if r, ok := dst.Get(existingKey); !ok || string(r.WebP) != "keep-me" {
				t.Fatal("existing entry was damaged by failed import")
			}
		})
	}

	badMagic := bytes.Clone(raw)
	copy(badMagic[0:4], "NOPE")
	checkReject("bad magic", badMagic, ErrInvalidSnapshot)

	badVersion := bytes.Clone(raw)
	binary.BigEndian.PutUint32(badVersion[4:8], 99)
	checkReject("bad version", badVersion, ErrInvalidSnapshot)

	badFlags := bytes.Clone(raw)
	binary.BigEndian.PutUint32(badFlags[8:12], 1)
	checkReject("bad flags", badFlags, ErrInvalidSnapshot)

	flippedPayload := bytes.Clone(raw)
	flippedPayload[snapshotHeaderSize+3] ^= 0xff
	checkReject("checksum mismatch", flippedPayload, ErrSnapshotChecksum)

	flippedCRC := bytes.Clone(raw)
	flippedCRC[len(flippedCRC)-1] ^= 0x01
	checkReject("corrupt crc", flippedCRC, ErrSnapshotChecksum)

	checkReject("truncated header", raw[:10], ErrInvalidSnapshot)
	checkReject("truncated body", raw[:len(raw)-6], ErrInvalidSnapshot)
	checkReject("truncated crc", raw[:len(raw)-2], ErrInvalidSnapshot)

	// Invalid kind byte (must fail before or on checksum).
	badKind := bytes.Clone(raw)
	badKind[snapshotHeaderSize+32] = 7
	checkReject("bad kind", badKind, ErrInvalidSnapshot)

	// Oversized count in header.
	hugeCount := bytes.Clone(raw)
	binary.BigEndian.PutUint32(hugeCount[12:16], 0xffffffff)
	checkReject("too many entries", hugeCount, ErrSnapshotTooLarge)
}

func TestReadSnapshotEnforcesMaxBytes(t *testing.T) {
	c := NewImageCache(1 << 20)
	c.Put([32]byte{1}, ImageResult{Size: 1000, WebP: bytes.Repeat([]byte("A"), 1024)})
	c.Put([32]byte{2}, ImageResult{Size: 1000, WebP: bytes.Repeat([]byte("B"), 1024)})

	var buf bytes.Buffer
	if err := c.ExportSnapshot(&buf); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readSnapshot(bytes.NewReader(buf.Bytes()), 1500); !errors.Is(err, ErrSnapshotTooLarge) {
		t.Fatalf("got err=%v, want ErrSnapshotTooLarge", err)
	}
}
