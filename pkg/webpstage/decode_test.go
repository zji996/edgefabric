package webpstage

import (
	"bytes"
	stdimage "image"
	"image/color"
	"image/draw"
	"testing"
)

func TestImagePix16BitMatchesDraw(t *testing.T) {
	alphas := []uint16{
		0x0000, 0x0001, 0x0002, 0x007f, 0x0080, 0x00ff,
		0x0100, 0x0101, 0x1234, 0x7fff, 0x8000, 0x8001,
		0xfeff, 0xff00, 0xfffe, 0xffff,
	}
	channels := []uint16{
		0x0000, 0x0001, 0x007f, 0x0080, 0x00ff,
		0x0100, 0x0101, 0x01ff, 0x1234, 0x7fff,
		0x8000, 0xabcd, 0xfeff, 0xff00, 0xfffe, 0xffff,
	}
	w, h := len(channels), len(alphas)

	nrgba64 := stdimage.NewNRGBA64(stdimage.Rect(0, 0, w, h))
	rgba64 := stdimage.NewRGBA64(stdimage.Rect(0, 0, w, h))
	for y, a := range alphas {
		for x, c := range channels {
			g := channels[(x+5)%len(channels)]
			b := channels[(x+11)%len(channels)]
			nrgba64.SetNRGBA64(x, y, color.NRGBA64{R: c, G: g, B: b, A: a})
			if x%2 == 0 {
				rgba64.SetRGBA64(x, y, color.RGBA64{
					R: uint16(uint32(c) * uint32(a) / 0xffff),
					G: uint16(uint32(g) * uint32(a) / 0xffff),
					B: uint16(uint32(b) * uint32(a) / 0xffff),
					A: a,
				})
			} else {
				rgba64.SetRGBA64(x, y, color.RGBA64{R: c, G: g, B: b, A: a})
			}
		}
	}

	check := func(name string, img stdimage.Image) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			b := img.Bounds()
			ref := stdimage.NewNRGBA(stdimage.Rect(0, 0, b.Dx(), b.Dy()))
			draw.Draw(ref, ref.Bounds(), img, b.Min, draw.Src)

			gotPix, gotW, gotH, gotStride := imagePix(img)
			if gotW != b.Dx() || gotH != b.Dy() || gotStride != 4*b.Dx() {
				t.Fatalf("geometry (%d,%d,%d), want (%d,%d,%d)", gotW, gotH, gotStride, b.Dx(), b.Dy(), 4*b.Dx())
			}
			if !bytes.Equal(gotPix, ref.Pix) {
				for i := 0; i < len(gotPix) && i < len(ref.Pix); i += 4 {
					if !bytes.Equal(gotPix[i:i+4], ref.Pix[i:i+4]) {
						px := i / 4
						t.Fatalf("first mismatch at (%d,%d): got %v, want %v",
							px%b.Dx(), px/b.Dx(), gotPix[i:i+4], ref.Pix[i:i+4])
					}
				}
				t.Fatalf("length mismatch: got %d, want %d", len(gotPix), len(ref.Pix))
			}
		})
	}

	check("NRGBA64", nrgba64)
	check("RGBA64", rgba64)
	check("NRGBA64_subimage", nrgba64.SubImage(stdimage.Rect(3, 2, w-2, h-1)))
	check("RGBA64_subimage", rgba64.SubImage(stdimage.Rect(3, 2, w-2, h-1)))
	check("NRGBA64_empty", stdimage.NewNRGBA64(stdimage.Rect(0, 0, 0, 0)))
	check("RGBA64_empty", stdimage.NewRGBA64(stdimage.Rect(0, 0, 0, 0)))
}
