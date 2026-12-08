//go:build cgo

package webpstage

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	stdimage "image"
	"image/color"
	stdpng "image/png"
	"sync"
	"testing"
	"time"
)

func parseWebPHeader(data []byte) (width, height int, err error) {
	if len(data) < 30 {
		return 0, 0, fmt.Errorf("webp too short: %d bytes", len(data))
	}
	if string(data[0:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		return 0, 0, fmt.Errorf("missing RIFF/WEBP header")
	}
	riffSize := binary.LittleEndian.Uint32(data[4:8])
	if int(riffSize)+8 != len(data) {
		return 0, 0, fmt.Errorf("RIFF size %d + 8 != len %d", riffSize, len(data))
	}
	switch chunk := string(data[12:16]); chunk {
	case "VP8 ":
		if data[20]&1 != 0 || data[23] != 0x9d || data[24] != 0x01 || data[25] != 0x2a {
			return 0, 0, fmt.Errorf("invalid VP8 keyframe header")
		}
		return int(binary.LittleEndian.Uint16(data[26:28]) & 0x3fff),
			int(binary.LittleEndian.Uint16(data[28:30]) & 0x3fff), nil
	case "VP8X":
		return 1 + int(uint32(data[24])|uint32(data[25])<<8|uint32(data[26])<<16),
			1 + int(uint32(data[27])|uint32(data[28])<<8|uint32(data[29])<<16), nil
	case "VP8L":
		if data[20] != 0x2f {
			return 0, 0, fmt.Errorf("invalid VP8L signature")
		}
		bits := binary.LittleEndian.Uint32(data[21:25])
		return int(bits&0x3fff) + 1, int((bits>>14)&0x3fff) + 1, nil
	default:
		return 0, 0, fmt.Errorf("unknown WebP chunk %q", chunk)
	}
}

// screenshot draws flat panels with text-like strokes and a gradient, which
// PNG keeps losslessly and WebP shrinks.
func screenshot(w, h int) []byte {
	img := stdimage.NewRGBA(stdimage.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := color.RGBA{uint8(x * 255 / w), uint8(y * 255 / h), uint8((x ^ y) & 0xff), 255}
			if y%20 < 12 && (x*7+y*3)%13 < 5 {
				c = color.RGBA{20, 20, 30, 255}
			}
			img.Set(x, y, c)
		}
	}
	var b bytes.Buffer
	_ = stdpng.Encode(&b, img)
	return b.Bytes()
}

func TestNativeAvailable(t *testing.T) {
	if !NativeAvailable() {
		t.Fatal("NativeAvailable() must be true in cgo build")
	}
}

func TestWebpTranscoderIsDeterministicAndSmaller(t *testing.T) {
	transcode, ok := defaultTranscoder(90)
	if !ok {
		t.Fatal("defaultTranscoder must be available in cgo build")
	}
	in := base64.StdEncoding.AppendEncode(nil, screenshot(640, 400))
	a, err := transcode(in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := transcode(bytes.Clone(in))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("the same PNG gave two different WebPs")
	}
	if len(a) >= len(in) {
		t.Fatalf("WebP %d bytes is not smaller than PNG %d", len(a), len(in))
	}
	raw, err := base64.StdEncoding.DecodeString(string(a))
	if err != nil {
		t.Fatal(err)
	}
	w, h, err := parseWebPHeader(raw)
	if err != nil || w != 640 || h != 400 {
		t.Fatalf("output is not a 640x400 WebP: %dx%d %v", w, h, err)
	}
}

func TestWebpTranscoderAgreesWithItselfAcrossWorkers(t *testing.T) {
	transcode, ok := defaultTranscoder(85)
	if !ok {
		t.Fatal("defaultTranscoder unavailable")
	}
	in := base64.StdEncoding.AppendEncode(nil, screenshot(800, 500))
	want, err := transcode(in)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	outs := make([][]byte, 4)
	for i := range outs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			outs[idx], _ = transcode(in)
		}(i)
	}
	wg.Wait()
	for i, out := range outs {
		if !bytes.Equal(out, want) {
			t.Fatalf("worker %d encoded the same PNG to other bytes", i)
		}
	}
}

func TestWebpTranscoderRejectsWhatItMustNotTouch(t *testing.T) {
	transcode, ok := defaultTranscoder(90)
	if !ok {
		t.Fatal("defaultTranscoder unavailable")
	}
	png := screenshot(64, 64)
	animated := bytes.Replace(png, []byte("IDAT"), []byte("acTLIDAT"), 1)
	cases := map[string][]byte{
		"not base64": []byte("@@@@"),
		"not a PNG":  base64.StdEncoding.AppendEncode(nil, []byte("GIF89a not a png at all")),
		"animated":   base64.StdEncoding.AppendEncode(nil, animated),
	}
	for name, in := range cases {
		if _, err := transcode(in); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestWebpStageSendsARealWebp(t *testing.T) {
	s, err := New(Config{
		Mode:       ModeWebP,
		Quality:    85,
		Workers:    2,
		Wait:       10 * time.Second,
		QueueBytes: 64 << 20,
		CacheBytes: 64 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.IsStub() {
		t.Fatal("stage must not be stub in cgo build")
	}
	png := "data:image/png;base64," + base64.StdEncoding.EncodeToString(screenshot(800, 500))
	body := []byte(`{"input":[{"type":"input_image","image_url":"` + png + `"}]}`)
	got := s.Process(context.Background(), body)
	imgs := FindDataImages(got)
	if len(imgs) != 1 || imgs[0].Mime != "webp" {
		t.Fatalf("want one WebP data URL, got %+v (stats %v)", imgs, s.Stats())
	}
	raw, err := base64.StdEncoding.DecodeString(string(got[imgs[0].Start:imgs[0].End]))
	if err != nil {
		t.Fatal(err)
	}
	w, h, err := parseWebPHeader(raw)
	if err != nil || w != 800 || h != 500 {
		t.Fatalf("not an 800x500 WebP: %dx%d %v", w, h, err)
	}
	if !bytes.HasPrefix(got, []byte(`{"input":[{"type":"input_image","image_url":"data:image/webp;base64,`)) ||
		!bytes.HasSuffix(got, []byte(`"}]}`)) {
		t.Fatal("the JSON around the image changed")
	}
}

func TestWebpTranscoder16BitPNG(t *testing.T) {
	transcode, ok := defaultTranscoder(85)
	if !ok {
		t.Fatal("defaultTranscoder unavailable")
	}
	m := stdimage.NewNRGBA64(stdimage.Rect(0, 0, 64, 48))
	for y := 0; y < 48; y++ {
		for x := 0; x < 64; x++ {
			m.SetNRGBA64(x, y, color.NRGBA64{
				R: uint16(x * 1024), G: uint16(y * 1365), B: uint16((x ^ y) * 1024), A: 0xffff,
			})
		}
	}
	var pngBuf bytes.Buffer
	if err := stdpng.Encode(&pngBuf, m); err != nil {
		t.Fatal(err)
	}
	inB64 := base64.StdEncoding.AppendEncode(nil, pngBuf.Bytes())
	gotB64, err := transcode(inB64)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(string(gotB64))
	if err != nil {
		t.Fatal(err)
	}
	w, h, err := parseWebPHeader(raw)
	if err != nil || w != 64 || h != 48 {
		t.Fatalf("16-bit PNG transcode produced invalid WebP: %dx%d %v", w, h, err)
	}
}
