//go:build cgo

package webpstage

import (
	"encoding/base64"

	"github.com/zji996/edgefabric/internal/webpnative"
)

// DecodeGoMiB is the Go-heap share of DecodeBudgetMiB. The native codec holds
// part of the decode budget in C heap outside Go's GC.
const DecodeGoMiB = DecodeBudgetMiB * DecodeGoBytesPerPixel / DecodeBytesPerPixel

// NativeAvailable reports whether the native libwebp transcoder is compiled in.
func NativeAvailable() bool { return webpnative.Available() }

// defaultTranscoder returns the native libwebp transcoder when cgo is enabled.
func defaultTranscoder(quality int) (TranscodeFunc, bool) {
	return func(b64 []byte) ([]byte, error) {
		img, err := decodePNGDataURL(b64)
		if err != nil {
			return nil, err
		}
		pix, width, height, stride := imagePix(img)
		out, err := webpnative.Encode(pix, width, height, stride, quality, webpMethod)
		if err != nil {
			return nil, err
		}
		return base64.StdEncoding.AppendEncode(nil, out), nil
	}, true
}
