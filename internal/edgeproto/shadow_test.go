package edgeproto

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"testing"
)

func TestStickySampleDeterminismAndUniformity(t *testing.T) {
	// Edge percentages.
	if StickySample("api.example.com", "sess-1", 0) {
		t.Fatalf("0%% sample must always be false")
	}
	if !StickySample("api.example.com", "sess-1", 100) {
		t.Fatalf("100%% sample must always be true")
	}

	// Host normalization: uppercase + trailing dot must hash identically.
	for i := 0; i < 50; i++ {
		key := fmt.Sprintf("auth-prefix-%d", i)
		a := StickySample("API.Example.COM.", key, 25)
		b := StickySample("api.example.com", key, 25)
		if a != b {
			t.Fatalf("host normalization broke stickiness for %s", key)
		}
		// 50 turns of the same session always produce the exact same decision.
		for turn := 0; turn < 50; turn++ {
			if StickySample("api.example.com", key, 25) != a {
				t.Fatalf("non-deterministic sample on turn %d", turn)
			}
		}
	}

	// Uniformity across 10,000 sessions for 2% and 25%.
	const total = 10000
	hits2 := 0
	hits25 := 0
	for i := 0; i < total; i++ {
		key := fmt.Sprintf("session-%06d", i)
		if StickySample("api2.example.com", key, 2) {
			hits2++
		}
		if StickySample("api2.example.com", key, 25) {
			hits25++
		}
	}
	if hits2 < 140 || hits2 > 260 {
		t.Fatalf("2%% sampling out of expected range [140,260]: got %d/%d", hits2, total)
	}
	if hits25 < 2300 || hits25 > 2700 {
		t.Fatalf("25%% sampling out of expected range [2300,2700]: got %d/%d", hits25, total)
	}
}

func TestShadowEnvelopeRoundTrip(t *testing.T) {
	body := []byte(`{"model":"claude","messages":[{"role":"user","content":"hello"}]}`)
	env1 := &ShadowEnvelope{
		Host:            "api2.example.com",
		Method:          http.MethodPost,
		Path:            "/v1/messages",
		RawQuery:        "stream=true",
		Headers:         http.Header{"Accept": {"text/event-stream"}, "Content-Type": {"application/json"}},
		PreEncodeSHA256: ComputePreEncodeSHA256(body),
		Body:            body,
	}
	env2 := &ShadowEnvelope{
		Host:   "api2.example.com",
		Method: http.MethodGet,
		Path:   "/healthz",
	}

	var buf bytes.Buffer
	if err := WriteShadowEnvelope(&buf, env1); err != nil {
		t.Fatalf("WriteShadowEnvelope env1: %v", err)
	}
	if err := WriteShadowEnvelope(&buf, env2); err != nil {
		t.Fatalf("WriteShadowEnvelope env2: %v", err)
	}

	got1, err := ReadShadowEnvelope(&buf, 0)
	if err != nil {
		t.Fatalf("ReadShadowEnvelope env1: %v", err)
	}
	if !reflect.DeepEqual(env1, got1) {
		t.Fatalf("env1 mismatch:\ngot:  %+v\nwant: %+v", got1, env1)
	}

	got2, err := ReadShadowEnvelope(&buf, 0)
	if err != nil {
		t.Fatalf("ReadShadowEnvelope env2: %v", err)
	}
	if !reflect.DeepEqual(env2, got2) {
		t.Fatalf("env2 mismatch:\ngot:  %+v\nwant: %+v", got2, env2)
	}

	// Enforce maxBodyBytes limit on read.
	var bufBig bytes.Buffer
	_ = WriteShadowEnvelope(&bufBig, env1)
	if _, err := ReadShadowEnvelope(&bufBig, 10); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversized body got err=%v, want ErrPayloadTooLarge", err)
	}

	// Reject bad magic.
	badMagic := bytes.NewReader([]byte("NOPE00000000"))
	if _, err := ReadShadowEnvelope(badMagic, 0); !errors.Is(err, ErrInvalidShadowFrame) {
		t.Fatalf("bad magic got err=%v, want ErrInvalidShadowFrame", err)
	}
}
