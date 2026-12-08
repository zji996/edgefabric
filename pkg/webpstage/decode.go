package webpstage

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	stdimage "image"
	"image/draw"
	"image/png"
)

// webpMethod trades encoding effort for size, 0..6. On screenshots method 2
// takes about 40% of the time of method 4 for 3-5% more bytes; from 3 up
// libwebp adds its slow rate-distortion passes.
const webpMethod = 2

// imageMaxPixels bounds the pixel count accepted by the codec.
const imageMaxPixels = 40 << 20

// webpMaxSide is the largest width or height WebP can store.
const webpMaxSide = 16383

var errAnimated = errors.New("animated PNG")

// decodePNGDataURL turns the base64 payload of a PNG data URL into the decoded
// image.
func decodePNGDataURL(b64 []byte) (stdimage.Image, error) {
	w, h, err := pngHeaderSize(b64)
	if err != nil {
		return nil, err
	}
	if w > webpMaxSide || h > webpMaxSide || w*h > imageMaxPixels {
		return nil, fmt.Errorf("image %dx%d too large", w, h)
	}
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(b64)))
	n, err := base64.StdEncoding.Decode(raw, b64)
	if err != nil {
		return nil, err
	}
	raw = raw[:n]
	if animatedPNG(raw) {
		return nil, errAnimated
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if cfg.Width > webpMaxSide || cfg.Height > webpMaxSide || cfg.Width*cfg.Height > imageMaxPixels {
		return nil, fmt.Errorf("image %dx%d too large", cfg.Width, cfg.Height)
	}
	return png.Decode(bytes.NewReader(raw))
}

// imagePix returns an image's RGBA rows and their row stride: *image.RGBA and
// *image.NRGBA hand out their Pix untouched, 16-bit *image.NRGBA64 and
// *image.RGBA64 convert straight from Pix matching draw.Draw into *image.NRGBA
// byte for byte, and anything else is drawn into an *image.NRGBA.
func imagePix(img stdimage.Image) (pix []byte, width, height, stride int) {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	switch m := img.(type) {
	case *stdimage.RGBA:
		return m.Pix, w, h, 4 * w
	case *stdimage.NRGBA:
		return m.Pix, w, h, 4 * w
	case *stdimage.NRGBA64:
		if w <= 0 || h <= 0 {
			return nil, 0, 0, 0
		}
		dst := make([]byte, w*h*4)
		for y := 0; y < h; y++ {
			off := m.PixOffset(b.Min.X, b.Min.Y+y)
			srcRow := m.Pix[off : off+w*8]
			dstRow := dst[y*w*4 : (y+1)*w*4]
			for si, di := 0, 0; si < len(srcRow); si, di = si+8, di+4 {
				s := srcRow[si : si+8 : si+8]
				d := dstRow[di : di+4 : di+4]
				if s[6] == 0xff && s[7] == 0xff {
					d[0], d[1], d[2], d[3] = s[0], s[2], s[4], 0xff
					continue
				}
				a := uint32(s[6])<<8 | uint32(s[7])
				if a == 0 {
					continue
				}
				r := ((uint32(s[0])<<8 | uint32(s[1])) * a / 0xffff) * 0xffff / a
				g := ((uint32(s[2])<<8 | uint32(s[3])) * a / 0xffff) * 0xffff / a
				bl := ((uint32(s[4])<<8 | uint32(s[5])) * a / 0xffff) * 0xffff / a
				d[0] = uint8(r >> 8)
				d[1] = uint8(g >> 8)
				d[2] = uint8(bl >> 8)
				d[3] = uint8(a >> 8)
			}
		}
		return dst, w, h, 4 * w
	case *stdimage.RGBA64:
		if w <= 0 || h <= 0 {
			return nil, 0, 0, 0
		}
		dst := make([]byte, w*h*4)
		for y := 0; y < h; y++ {
			off := m.PixOffset(b.Min.X, b.Min.Y+y)
			srcRow := m.Pix[off : off+w*8]
			dstRow := dst[y*w*4 : (y+1)*w*4]
			for si, di := 0, 0; si < len(srcRow); si, di = si+8, di+4 {
				s := srcRow[si : si+8 : si+8]
				d := dstRow[di : di+4 : di+4]
				if s[6] == 0xff && s[7] == 0xff {
					d[0], d[1], d[2], d[3] = s[0], s[2], s[4], 0xff
					continue
				}
				a := uint32(s[6])<<8 | uint32(s[7])
				if a == 0 {
					d[0], d[1], d[2], d[3] = s[0], s[2], s[4], 0
					continue
				}
				r := (uint32(s[0])<<8 | uint32(s[1])) * 0xffff / a
				g := (uint32(s[2])<<8 | uint32(s[3])) * 0xffff / a
				bl := (uint32(s[4])<<8 | uint32(s[5])) * 0xffff / a
				d[0] = uint8(r >> 8)
				d[1] = uint8(g >> 8)
				d[2] = uint8(bl >> 8)
				d[3] = uint8(a >> 8)
			}
		}
		return dst, w, h, 4 * w
	default:
		dst := stdimage.NewNRGBA(stdimage.Rect(0, 0, w, h))
		draw.Draw(dst, dst.Bounds(), img, b.Min, draw.Src)
		return dst.Pix, w, h, 4 * w
	}
}

// animatedPNG reports whether an acTL chunk comes before the image data: a
// still re-encode would keep only the first frame.
func animatedPNG(raw []byte) bool {
	idat := bytes.Index(raw, []byte("IDAT"))
	actl := bytes.Index(raw, []byte("acTL"))
	return actl >= 0 && (idat < 0 || actl < idat)
}
