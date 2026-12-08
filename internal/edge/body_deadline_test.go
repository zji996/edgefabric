package edge_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zji996/edgefabric/internal/edge"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/internal/lan"
)

// pacedReader emits payload in chunks with a fixed pause between writes so tests
// can simulate a slow-but-steady residential broadband upload that takes longer
// than BodyReadTimeout in wall-clock time without ever stalling longer than
// BodyReadTimeout between consecutive reads.
type pacedReader struct {
	data      []byte
	off       int
	chunkSize int
	delay     time.Duration
}

func (p *pacedReader) Read(dst []byte) (int, error) {
	if p.off >= len(p.data) {
		return 0, io.EOF
	}
	if p.off > 0 && p.delay > 0 {
		time.Sleep(p.delay)
	}
	rem := len(p.data) - p.off
	n := p.chunkSize
	if n <= 0 || n > len(dst) {
		n = len(dst)
	}
	if n > rem {
		n = rem
	}
	copy(dst[:n], p.data[p.off:p.off+n])
	p.off += n
	return n, nil
}

func startBodyDeadlinePair(t *testing.T, bodyReadTimeout, maxBodyReadDuration time.Duration) (*edge.Engine, *lan.Engine) {
	t.Helper()
	secret := "body-deadline-regression-secret-0123456789"
	kr := e2eKeyRing(t, secret)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("X-Body-Bytes", http.StatusText(http.StatusOK))
		w.Header().Set("X-Body-SHA256", hex.EncodeToString(h.Sum(nil)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(hex.EncodeToString(h.Sum(nil))))
		_ = n
	}))
	t.Cleanup(upstream.Close)

	edgeEng := edge.New(edge.Config{
		FrontNetwork:        "tcp",
		FrontAddr:           "127.0.0.1:0",
		TunnelNetwork:       "tcp",
		TunnelAddr:          "127.0.0.1:0",
		Keys:                kr,
		IndexBytes:          16 << 20,
		RecipeBytes:         2 << 20,
		InflightLimitBytes:  32 << 20,
		BodyReadTimeout:     bodyReadTimeout,
		MaxBodyReadDuration: maxBodyReadDuration,
		EDG2AckTimeout:      10 * time.Second,
		StrictDedup:         true,
		OnDedupBypass:       edgeproto.BypassReject503,
	})
	if err := edgeEng.Start(context.Background()); err != nil {
		t.Fatalf("edge.Start: %v", err)
	}
	t.Cleanup(func() {
		_ = edgeEng.Close()
	})

	route := edgeproto.DefaultRoute()
	route.Host = "compact.example.test"
	route.Upstream = upstream.URL
	route.Dedup = edgeproto.DedupEDG2
	route.MaxBodyMiB = 64

	lanEng, err := lan.New(lan.Config{
		NodeID:       "lan-deadline-test",
		TunnelURL:    "http://" + edgeEng.TunnelAddr() + edge.DefaultTunnelPath,
		KeyRing:      kr,
		CarrierCount: 2,
		StaggerMin:   5 * time.Millisecond,
		StaggerMax:   10 * time.Millisecond,
		CacheBytes:   32 << 20,
		RecipeBytes:  4 << 20,
		DrainTimeout: 5 * time.Second,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{route},
		},
	})
	if err != nil {
		t.Fatalf("lan.New: %v", err)
	}
	if err := lanEng.Start(context.Background()); err != nil {
		t.Fatalf("lan.Start: %v", err)
	}
	t.Cleanup(func() {
		_ = lanEng.Close()
	})

	waitEdgeHostReady(t, edgeEng, route.Host, 10*time.Second)
	return edgeEng, lanEng
}

func TestEDG2Stream_SlowSteadyUploadExceedsBodyReadTimeoutSucceeds(t *testing.T) {
	// BodyReadTimeout is 250ms, but client steadily uploads over ~900ms (>3.5x timeout)
	// within a single 2 MiB segment and across multiple segments. Must succeed with 200 OK
	// rather than spuriously returning 408 Request Timeout.
	edgeEng, _ := startBodyDeadlinePair(t, 250*time.Millisecond, 10*time.Second)

	t.Run("SingleSegmentSlowUpload", func(t *testing.T) {
		payload := bytes.Repeat([]byte("remote-compact-context-window-payload-0123456789\n"), 12000) // ~588 KiB (< 2 MiB seg0)
		wantSum := sha256.Sum256(payload)
		wantHex := hex.EncodeToString(wantSum[:])

		// 18 chunks * 50ms = ~850ms total (> 3x 250ms BodyReadTimeout) inside segment 0.
		pr := &pacedReader{
			data:      payload,
			chunkSize: len(payload) / 18,
			delay:     50 * time.Millisecond,
		}
		req, err := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/responses", pr)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "compact.example.test"
		req.ContentLength = int64(len(payload))

		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("slow steady single-segment POST failed: %v", err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d (%q), want 200 OK", resp.StatusCode, string(got))
		}
		if string(got) != wantHex {
			t.Fatalf("sha256 mismatch: got %q want %q", string(got), wantHex)
		}
	})

	t.Run("MultiSegmentSlowUpload", func(t *testing.T) {
		// 4.5 MiB body spans 3 EDG2_STREAM segments; 24 chunks * 40ms = ~920ms (> 3.5x BodyReadTimeout).
		payload := make([]byte, (4<<20)+(512<<10))
		for i := range payload {
			payload[i] = byte((i*31 + i/257) & 0xff)
		}
		wantSum := sha256.Sum256(payload)
		wantHex := hex.EncodeToString(wantSum[:])

		pr := &pacedReader{
			data:      payload,
			chunkSize: len(payload) / 24,
			delay:     40 * time.Millisecond,
		}
		req, err := http.NewRequest(http.MethodPost, "http://"+edgeEng.FrontAddr()+"/responses", pr)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "compact.example.test"
		req.ContentLength = int64(len(payload))

		client := &http.Client{Timeout: 15 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("slow steady multi-segment POST failed: %v", err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d (%q), want 200 OK", resp.StatusCode, string(got))
		}
		if string(got) != wantHex {
			t.Fatalf("sha256 mismatch: got %q want %q", string(got), wantHex)
		}
	})
}

func TestEDG2Stream_StalledUploadReturns408AndFreesBudget(t *testing.T) {
	edgeEng, _ := startBodyDeadlinePair(t, 200*time.Millisecond, 10*time.Second)

	conn, err := net.DialTimeout("tcp", edgeEng.FrontAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	start := time.Now()
	_, err = fmt.Fprintf(conn, "POST /responses HTTP/1.1\r\nHost: compact.example.test\r\nContent-Length: %d\r\n\r\n", 1<<20)
	if err != nil {
		t.Fatalf("write headers: %v", err)
	}
	if _, err := conn.Write(bytes.Repeat([]byte("S"), 16<<10)); err != nil {
		t.Fatalf("write partial body: %v", err)
	}
	// Stall completely and wait for 408 Request Timeout.
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	elapsed := time.Since(start)

	if resp.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("status = %d, want 408 Request Timeout", resp.StatusCode)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("408 took too long: %v", elapsed)
	}

	// Confirm InflightBudget is completely returned.
	deadline := time.Now().Add(2 * time.Second)
	for edgeEng.Stats().InflightUsed != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := edgeEng.Stats().InflightUsed; got != 0 {
		t.Fatalf("InflightUsed = %d after 408, want 0", got)
	}
}

func TestEDG2Stream_MaxBodyReadDurationCapsTrickleSlowLoris(t *testing.T) {
	edgeEng, _ := startBodyDeadlinePair(t, 250*time.Millisecond, 550*time.Millisecond)

	conn, err := net.DialTimeout("tcp", edgeEng.FrontAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	start := time.Now()
	_, err = fmt.Fprintf(conn, "POST /responses HTTP/1.1\r\nHost: compact.example.test\r\nContent-Length: %d\r\n\r\n", 10<<20)
	if err != nil {
		t.Fatalf("write headers: %v", err)
	}

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		chunk := bytes.Repeat([]byte("T"), 4096)
		ticker := time.NewTicker(70 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if _, werr := conn.Write(chunk); werr != nil {
					return
				}
			}
		}
	}()

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	close(stop)
	<-done
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	elapsed := time.Since(start)

	if resp.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("status = %d, want 408 Request Timeout", resp.StatusCode)
	}
	if elapsed < 400*time.Millisecond || elapsed > 2500*time.Millisecond {
		t.Fatalf("expected 408 around MaxBodyReadDuration (550ms), got %v", elapsed)
	}
}
