//go:build !cgo

package webpnative

import "errors"

// ErrEncode stands for a failure libwebp reported without a more specific
// reason.
var ErrEncode = errors.New("webp: encode failed")

// ErrUnsupported is returned by Encode when built without cgo.
var ErrUnsupported = errors.New("webp: native libwebp requires CGO_ENABLED=1")

// Available reports whether native libwebp encoding is compiled into this build.
func Available() bool { return false }

// Encode returns ErrUnsupported when built with CGO_ENABLED=0.
func Encode(pix []byte, width, height, stride, quality, method int) ([]byte, error) {
	return nil, ErrUnsupported
}
