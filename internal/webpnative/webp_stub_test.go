//go:build !cgo

package webpnative

import (
	"errors"
	"testing"
)

func TestStubReturnsUnsupported(t *testing.T) {
	if Available() {
		t.Fatal("Available() must be false without cgo")
	}
	out, err := Encode(make([]byte, 4), 1, 1, 4, 85, 2)
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("got err=%v, want ErrUnsupported", err)
	}
	if out != nil {
		t.Fatalf("want nil output, got %d bytes", len(out))
	}
}
