//go:build !cgo

package webpstage

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestStubFallbackWithoutCGO(t *testing.T) {
	if NativeAvailable() {
		t.Fatal("NativeAvailable() must be false without cgo")
	}
	s, err := New(Config{
		Mode:    ModeWebP,
		Quality: 85,
		Workers: 2,
		Wait:    time.Second,
	})
	if err != nil {
		t.Fatalf("New in !cgo must degrade gracefully to stub without error, got: %v", err)
	}
	defer s.Close()
	if !s.IsStub() {
		t.Fatal("stage must report IsStub() == true without cgo")
	}
	body := conversation(1, []string{testImage(100 << 10)})
	got := s.Process(context.Background(), body)
	if !bytes.Equal(got, body) {
		t.Fatal("stub stage must return body unchanged")
	}
	if snap := s.Stats(); snap["stub"] != true {
		t.Fatalf("stats must report stub=true: %v", snap)
	}
}
