//go:build !cgo

package webpstage

// DecodeGoMiB is the Go-heap share of DecodeBudgetMiB. Without cgo, no C heap
// is allocated by libwebp.
const DecodeGoMiB = DecodeBudgetMiB

// NativeAvailable reports whether the native libwebp transcoder is compiled in.
func NativeAvailable() bool { return false }

// defaultTranscoder signals graceful stub fallback when built with CGO_ENABLED=0.
func defaultTranscoder(int) (TranscodeFunc, bool) {
	return nil, false
}
