package edge

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/internal/lan"
)

func newTestH2CTransport() *http.Transport {
	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	protos.SetHTTP1(false)
	return &http.Transport{
		Protocols: &protos,
	}
}

func dialH2CEndpoint(
	ctx context.Context,
	tr *http.Transport,
	tunnelAddr, dialPath, clientID, target string,
	secret []byte,
	body io.Reader,
) (*http.Response, error) {
	url := fmt.Sprintf("http://%s%s", tunnelAddr, dialPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, body)
	if err != nil {
		return nil, err
	}
	if secret != nil {
		if err := edgeproto.SignDialRequest(req, clientID, target, secret, time.Now()); err != nil {
			return nil, err
		}
	}
	return tr.RoundTrip(req)
}

func startEdgeLanPairForDial(t *testing.T, edgeCfg Config, httpRoutes []edgeproto.Route, tcpRoutes []edgeproto.TCPRoute) (*Engine, *lan.Engine) {
	t.Helper()
	carrierSecret := []byte("carrier-secret-0123456789abcdef01")
	carrierKR, err := edgeproto.NewKeyRing(carrierSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing carrier: %v", err)
	}
	if edgeCfg.Keys == nil {
		edgeCfg.Keys = carrierKR
	}
	if edgeCfg.FrontNetwork == "" {
		edgeCfg.FrontNetwork = "tcp"
	}
	if edgeCfg.FrontAddr == "" {
		edgeCfg.FrontAddr = "127.0.0.1:0"
	}
	if edgeCfg.TunnelNetwork == "" {
		edgeCfg.TunnelNetwork = "tcp"
	}
	if edgeCfg.TunnelAddr == "" {
		edgeCfg.TunnelAddr = "127.0.0.1:0"
	}
	if edgeCfg.DrainTimeout == 0 {
		edgeCfg.DrainTimeout = 3 * time.Second
	}

	eng := New(edgeCfg)
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("edge.Start: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	lanEng, err := lan.New(lan.Config{
		NodeID:       "lan-dial-1",
		TunnelURL:    fmt.Sprintf("http://%s%s", eng.TunnelAddr(), eng.cfg.TunnelPath),
		KeyRing:      edgeCfg.Keys,
		CarrierCount: 2,
		StaggerMin:   10 * time.Millisecond,
		StaggerMax:   20 * time.Millisecond,
		DrainTimeout: 3 * time.Second,
		CacheBytes:   8 << 20,
		RecipeBytes:  2 << 20,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes:    httpRoutes,
			TCPRoutes: tcpRoutes,
		},
	})
	if err != nil {
		t.Fatalf("lan.New: %v", err)
	}
	if err := lanEng.Start(context.Background()); err != nil {
		t.Fatalf("lan.Start: %v", err)
	}
	t.Cleanup(func() { _ = lanEng.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		allReady := eng.Pool().HealthyCount("lan-dial-1") > 0
		for _, r := range httpRoutes {
			if ok, _, _ := eng.IsReady(r.Host); !ok {
				allReady = false
				break
			}
		}
		for _, tr := range tcpRoutes {
			if ok, _, _ := eng.IsTCPReady(tr.Name); !ok {
				allReady = false
				break
			}
		}
		if allReady {
			return eng, lanEng
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("edge+lan pair did not become ready within 5s")
	return nil, nil
}

func startMockSSHTarget(t *testing.T, banner string, trailer string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ssh: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if banner != "" {
					if _, err := c.Write([]byte(banner)); err != nil {
						return
					}
				}
				_, _ = io.Copy(c, c)
				if trailer != "" {
					_, _ = c.Write([]byte(trailer))
				}
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestDialStartConfigValidation(t *testing.T) {
	kr, _ := edgeproto.NewKeyRing([]byte("dial-key-12345678"), nil)

	// DialPath == TunnelPath must be rejected on Start.
	engSame := New(Config{
		TunnelPath: "/api/v1/_sync/carrier",
		DialPath:   "/api/v1/_sync/carrier",
		DialKeys:   kr,
	})
	if err := engSame.Start(context.Background()); err == nil {
		_ = engSame.Close()
		t.Fatal("expected Start to reject DialPath == TunnelPath")
	}

	// Invalid TCP route name in DialAllowedRoutes must be rejected on Start.
	engBadRoute := New(Config{
		DialPath:          "/api/v1/_sync/dial",
		DialKeys:          kr,
		DialAllowedRoutes: []string{"valid-ssh", "bad route with spaces!"},
	})
	if err := engBadRoute.Start(context.Background()); err == nil {
		_ = engBadRoute.Close()
		t.Fatal("expected Start to reject invalid DialAllowedRoutes entry")
	}
}

func TestDialStealth404AllFailureModes(t *testing.T) {
	dialSecret := []byte("dial-secret-only-9876543210abcdef")
	dialKR, err := edgeproto.NewKeyRing(dialSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing dial: %v", err)
	}
	sshAddr := startMockSSHTarget(t, "SSH-2.0-Stealth\r\n", "")

	eng, _ := startEdgeLanPairForDial(t, Config{
		DialPath:          "/api/v1/_sync/dial",
		DialKeys:          dialKR,
		DialAllowedRoutes: []string{"home-ssh"},
	}, nil, []edgeproto.TCPRoute{
		{Name: "home-ssh", Upstream: sshAddr},
		{Name: "secret-db", Upstream: sshAddr},
	})

	tr := newTestH2CTransport()
	defer tr.CloseIdleConnections()
	dialURL := fmt.Sprintf("http://%s/api/v1/_sync/dial", eng.TunnelAddr())

	check404 := func(name string, req *http.Request) {
		t.Helper()
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s: RoundTrip: %v", name, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: status = %d, want 404", name, resp.StatusCode)
		}
	}

	// 1. Missing headers
	reqNoHdr, _ := http.NewRequest(http.MethodPost, dialURL, nil)
	check404("missing-headers", reqNoHdr)

	// 2. Non-POST method (GET) with valid signature
	reqGet, _ := http.NewRequest(http.MethodGet, dialURL, nil)
	_ = edgeproto.SignDialRequest(reqGet, "laptop", "home-ssh", dialSecret, time.Now())
	check404("non-post", reqGet)

	// 3. Wrong secret
	reqWrongKey, _ := http.NewRequest(http.MethodPost, dialURL, nil)
	_ = edgeproto.SignDialRequest(reqWrongKey, "laptop", "home-ssh", []byte("wrong-secret-0000"), time.Now())
	check404("wrong-secret", reqWrongKey)

	// 4. Carrier signature replayed to Dial endpoint (even using dialSecret + injected target)
	reqCarrierReplay, _ := http.NewRequest(http.MethodPost, dialURL, nil)
	_ = edgeproto.SignRequest(reqCarrierReplay, "laptop", dialSecret, time.Now())
	reqCarrierReplay.Header.Set(edgeproto.HeaderTarget, "home-ssh")
	check404("carrier-sig-replay", reqCarrierReplay)

	// 5. Tampered X-Edge-Target
	reqTamper, _ := http.NewRequest(http.MethodPost, dialURL, nil)
	_ = edgeproto.SignDialRequest(reqTamper, "laptop", "home-ssh", dialSecret, time.Now())
	reqTamper.Header.Set(edgeproto.HeaderTarget, "secret-db")
	check404("tampered-target", reqTamper)

	// 6. Route exists on LAN, validly signed, but NOT in Edge DialAllowedRoutes -> silent 404
	reqDisallowed, _ := http.NewRequest(http.MethodPost, dialURL, nil)
	_ = edgeproto.SignDialRequest(reqDisallowed, "laptop", "secret-db", dialSecret, time.Now())
	check404("not-in-allowlist", reqDisallowed)

	// 7. Valid request succeeds, then replaying the exact same signed headers returns 404
	pr, pw := io.Pipe()
	reqValid, _ := http.NewRequest(http.MethodPost, dialURL, pr)
	_ = edgeproto.SignDialRequest(reqValid, "laptop", "home-ssh", dialSecret, time.Now())
	savedHeaders := reqValid.Header.Clone()

	resp, err := tr.RoundTrip(reqValid)
	if err != nil {
		t.Fatalf("valid dial RoundTrip: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid dial status = %d, want 200", resp.StatusCode)
	}
	_ = pw.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	reqReplay, _ := http.NewRequest(http.MethodPost, dialURL, nil)
	reqReplay.Header = savedHeaders
	check404("replayed-nonce", reqReplay)
}

func TestDialFullDuplexSSHBannerEchoAndHalfClose(t *testing.T) {
	dialSecret := []byte("dial-secret-ssh-full-duplex-123456")
	dialKR, err := edgeproto.NewKeyRing(dialSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	const (
		sshBanner  = "SSH-2.0-OpenSSH_9.9-EdgeFabric\r\n"
		sshTrailer = "HALFCLOSE-TAIL-OK"
	)
	sshAddr := startMockSSHTarget(t, sshBanner, sshTrailer)

	eng, _ := startEdgeLanPairForDial(t, Config{
		DialPath:          "/api/v1/_sync/dial",
		DialKeys:          dialKR,
		DialAllowedRoutes: []string{"home-ssh"},
	}, nil, []edgeproto.TCPRoute{
		{Name: "home-ssh", Upstream: sshAddr},
	})

	tr := newTestH2CTransport()
	defer tr.CloseIdleConnections()

	pr, pw := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := dialH2CEndpoint(ctx, tr, eng.TunnelAddr(), "/api/v1/_sync/dial", "macbook", "home-ssh", dialSecret, pr)
	if err != nil {
		t.Fatalf("dialH2CEndpoint: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d body=%q, want 200", resp.StatusCode, string(body))
	}

	// 1. Read SSH banner immediately (server-initiated first packet).
	gotBanner := make([]byte, len(sshBanner))
	if _, err := io.ReadFull(resp.Body, gotBanner); err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if string(gotBanner) != sshBanner {
		t.Fatalf("banner = %q, want %q", string(gotBanner), sshBanner)
	}

	// 2. Interactive keystroke echo.
	for _, msg := range []string{"ls -la\n", "uname -a\n"} {
		if _, err := pw.Write([]byte(msg)); err != nil {
			t.Fatalf("write interactive %q: %v", msg, err)
		}
		echo := make([]byte, len(msg))
		if _, err := io.ReadFull(resp.Body, echo); err != nil {
			t.Fatalf("read interactive %q: %v", msg, err)
		}
		if string(echo) != msg {
			t.Fatalf("echo = %q, want %q", string(echo), msg)
		}
	}

	// 3. Bulk payload + CloseWrite half-close, then verify echoed payload + server trailer arrive intact.
	bulk := make([]byte, 128<<10)
	if _, err := rand.Read(bulk); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	writeErrCh := make(chan error, 1)
	go func() {
		if _, err := pw.Write(bulk); err != nil {
			writeErrCh <- err
			return
		}
		writeErrCh <- pw.Close()
	}()

	rest, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll after half-close: %v", err)
	}
	if err := <-writeErrCh; err != nil {
		t.Fatalf("writer error: %v", err)
	}
	wantRest := append(append([]byte(nil), bulk...), []byte(sshTrailer)...)
	if !bytes.Equal(rest, wantRest) {
		t.Fatalf("half-close payload mismatch: got %d bytes, want %d bytes", len(rest), len(wantRest))
	}

	// Verify isolation: dial must not touch InflightBudget or NodeEncoderState.TCPConnections.
	snap := eng.Stats()
	if snap.InflightUsed != 0 {
		t.Fatalf("InflightUsed = %d, want 0", snap.InflightUsed)
	}
	if snap.Dial == nil || snap.Dial.TotalConns != 1 || snap.Dial.BytesIn == 0 || snap.Dial.BytesOut == 0 {
		t.Fatalf("unexpected dial stats: %+v", snap.Dial)
	}
	if ns, ok := snap.Nodes["lan-dial-1"]; ok && ns.TCPConnections != 0 {
		t.Fatalf("dial touched NodeEncoderState.TCPConnections = %d, want 0", ns.TCPConnections)
	}
}

func TestDialCoexistenceWithStrictDedupEDG2Stream(t *testing.T) {
	dialSecret := []byte("dial-coexist-secret-0123456789ab")
	dialKR, err := edgeproto.NewKeyRing(dialSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	// Mock HTTP upstream that verifies SHA-256 of streamed POST bodies.
	httpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"bytes":  n,
			"sha256": fmt.Sprintf("%x", h.Sum(nil)),
		})
	}))
	defer httpUpstream.Close()

	sshAddr := startMockSSHTarget(t, "SSH-2.0-Coexist\r\n", "DONE")

	eng, _ := startEdgeLanPairForDial(t, Config{
		StrictDedup:       true,
		DialPath:          "/api/v1/_sync/dial",
		DialKeys:          dialKR,
		DialAllowedRoutes: []string{"home-ssh"},
	}, []edgeproto.Route{
		{Host: "api.coexist.test", Upstream: httpUpstream.URL},
	}, []edgeproto.TCPRoute{
		{Name: "home-ssh", Upstream: sshAddr},
	})

	// Build a repeatable 256 KiB JSON-like payload for EDG2 dedup stream.
	baseBlock := strings.Repeat(`{"role":"assistant","content":"edgefabric-edg2-coexistence-test-chunk-0123456789"},`, 400)
	payloadBytes := []byte(baseBlock)
	wantHash := fmt.Sprintf("%x", sha256.Sum256(payloadBytes))

	var wg sync.WaitGroup
	errCh := make(chan error, 32)

	// 1. Run concurrent EDG2_STREAM requests (strict_dedup: true) over Front.
	frontClient := &http.Client{Timeout: 15 * time.Second}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := 0; iter < 3; iter++ {
				req, err := http.NewRequest(http.MethodPost, "http://"+eng.FrontAddr()+"/v1/chat", bytes.NewReader(payloadBytes))
				if err != nil {
					errCh <- err
					return
				}
				req.Host = "api.coexist.test"
				req.Header.Set("Content-Type", "application/json")
				resp, err := frontClient.Do(req)
				if err != nil {
					errCh <- fmt.Errorf("edg2 worker %d iter %d: %w", id, iter, err)
					return
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("edg2 worker %d iter %d: status=%d body=%s", id, iter, resp.StatusCode, string(body))
					return
				}
				var res struct {
					Bytes  int64  `json:"bytes"`
					SHA256 string `json:"sha256"`
				}
				if err := json.Unmarshal(body, &res); err != nil || res.SHA256 != wantHash || res.Bytes != int64(len(payloadBytes)) {
					errCh <- fmt.Errorf("edg2 worker %d iter %d: bad response %s", id, iter, string(body))
					return
				}
			}
		}(i)
	}

	// 2. Concurrently run multiple stealth Dial streams over Tunnel.
	tr := newTestH2CTransport()
	defer tr.CloseIdleConnections()
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			pr, pw := io.Pipe()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			resp, err := dialH2CEndpoint(ctx, tr, eng.TunnelAddr(), "/api/v1/_sync/dial",
				fmt.Sprintf("client-%d", id), "home-ssh", dialSecret, pr)
			if err != nil {
				errCh <- fmt.Errorf("dial worker %d: %w", id, err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("dial worker %d: status=%d", id, resp.StatusCode)
				return
			}
			msg := bytes.Repeat([]byte(fmt.Sprintf("dial-stream-%d-", id)), 1024)
			go func() {
				_, _ = pw.Write(msg)
				_ = pw.Close()
			}()
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				errCh <- fmt.Errorf("dial worker %d read: %w", id, err)
				return
			}
			want := append(append([]byte("SSH-2.0-Coexist\r\n"), msg...), []byte("DONE")...)
			if !bytes.Equal(got, want) {
				errCh <- fmt.Errorf("dial worker %d payload mismatch: got %d want %d", id, len(got), len(want))
				return
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	snap := eng.Stats()
	if snap.TotalPlainBypassBytes != 0 {
		t.Fatalf("TotalPlainBypassBytes = %d, want 0", snap.TotalPlainBypassBytes)
	}
	ns, ok := snap.Nodes["lan-dial-1"]
	if !ok {
		t.Fatalf("missing node stats for lan-dial-1")
	}
	if ns.EDG2Missing != 0 {
		t.Fatalf("edg2_missing = %d, want 0", ns.EDG2Missing)
	}
	if ns.EDG2Requests+ns.EDG2StreamRequests == 0 {
		t.Fatalf("expected EDG2 requests > 0, got %+v", ns)
	}
	if snap.Dial == nil || snap.Dial.TotalConns != 3 {
		t.Fatalf("expected dial.total_conns == 3, got %+v", snap.Dial)
	}
}

func TestDialTokenBucketRateLimitAndCancel(t *testing.T) {
	// 100 KiB/s rate, 32 KiB burst; transferring 64 KiB (2x burst) must not deadlock
	// and must take at least ~250ms (32 KiB immediate burst + 32 KiB paced at 100 KiB/s = 320ms).
	tb := newDialTokenBucket(100<<10, 32<<10, time.Now)
	start := time.Now()
	if err := tb.wait(context.Background(), 64<<10); err != nil {
		t.Fatalf("wait(64KiB): %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 220*time.Millisecond {
		t.Fatalf("token bucket did not rate-limit: elapsed=%v, want >= 220ms", elapsed)
	}

	// Context cancellation must return promptly instead of blocking for full wait duration.
	slowTB := newDialTokenBucket(1024, 1024, time.Now)
	if err := slowTB.wait(context.Background(), 1024); err != nil {
		t.Fatalf("drain burst: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	cStart := time.Now()
	err := slowTB.wait(ctx, 10*1024) // would take ~10s without cancellation
	if err == nil {
		t.Fatal("expected context deadline error")
	}
	if cElapsed := time.Since(cStart); cElapsed > 300*time.Millisecond {
		t.Fatalf("canceled wait blocked too long: %v", cElapsed)
	}
}

func TestDialSlidingWindowQuotaAbort429AndRecovery(t *testing.T) {
	dialSecret := []byte("dial-quota-secret-0123456789abcd")
	dialKR, err := edgeproto.NewKeyRing(dialSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	// Echo server that sends a small banner and echoes everything.
	sshAddr := startMockSSHTarget(t, "BANNER\n", "")

	// Small quota (16 KiB) with a short sliding window (300ms) for deterministic recovery test.
	eng, _ := startEdgeLanPairForDial(t, Config{
		DialPath:                 "/api/v1/_sync/dial",
		DialKeys:                 dialKR,
		DialAllowedRoutes:        []string{"home-ssh"},
		DialRateLimitBytesPerSec: -1, // disable rate limit to test quota cleanly
		DialQuotaBytes:           16 << 10,
		DialQuotaWindow:          300 * time.Millisecond,
	}, nil, []edgeproto.TCPRoute{
		{Name: "home-ssh", Upstream: sshAddr},
	})

	tr := newTestH2CTransport()
	defer tr.CloseIdleConnections()

	// 1. Open connection and push 64 KiB -> exceeds 16 KiB quota mid-connection -> immediate abort.
	pr, pw := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := dialH2CEndpoint(ctx, tr, eng.TunnelAddr(), "/api/v1/_sync/dial", "quota-client", "home-ssh", dialSecret, pr)
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dial 1 status = %d, want 200", resp.StatusCode)
	}

	go func() {
		chunk := bytes.Repeat([]byte("Q"), 8<<10)
		for i := 0; i < 8; i++ {
			if _, werr := pw.Write(chunk); werr != nil {
				return
			}
		}
		_ = pw.Close()
	}()
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	// Wait briefly for server handler to finish recording ClosedQuota.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st := eng.Stats().Dial; st != nil && st.ClosedQuota >= 1 && st.ActiveConns == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st := eng.Stats().Dial; st == nil || st.ClosedQuota < 1 {
		t.Fatalf("expected closed_quota >= 1, got %+v", st)
	}

	// 2. Immediate new connection must be rejected with 429 Too Many Requests + Retry-After.
	resp429, err := dialH2CEndpoint(ctx, tr, eng.TunnelAddr(), "/api/v1/_sync/dial", "quota-client", "home-ssh", dialSecret, nil)
	if err != nil {
		t.Fatalf("dial 2 (429): %v", err)
	}
	_, _ = io.Copy(io.Discard, resp429.Body)
	_ = resp429.Body.Close()
	if resp429.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("dial 2 status = %d, want 429", resp429.StatusCode)
	}
	ra := resp429.Header.Get("Retry-After")
	if v, err := strconv.Atoi(ra); err != nil || v < 1 {
		t.Fatalf("invalid Retry-After header %q", ra)
	}
	if st := eng.Stats().Dial; st == nil || st.RejectedQuota < 1 {
		t.Fatalf("expected rejected_quota >= 1, got %+v", st)
	}

	// 3. Wait for sliding window (300ms) to expire and verify automatic recovery.
	time.Sleep(380 * time.Millisecond)
	pr3, pw3 := io.Pipe()
	resp3, err := dialH2CEndpoint(ctx, tr, eng.TunnelAddr(), "/api/v1/_sync/dial", "quota-client", "home-ssh", dialSecret, pr3)
	if err != nil {
		t.Fatalf("dial 3 (recovery): %v", err)
	}
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("dial 3 recovery status = %d, want 200", resp3.StatusCode)
	}
	_ = pw3.Close()
	_, _ = io.Copy(io.Discard, resp3.Body)
	_ = resp3.Body.Close()
}

func TestDialMaxConns503AndIdleTimeout(t *testing.T) {
	dialSecret := []byte("dial-maxconns-idle-secret-012345")
	dialKR, err := edgeproto.NewKeyRing(dialSecret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	sshAddr := startMockSSHTarget(t, "SSH-2.0-Idle\r\n", "")

	eng, _ := startEdgeLanPairForDial(t, Config{
		DialPath:          "/api/v1/_sync/dial",
		DialKeys:          dialKR,
		DialAllowedRoutes: []string{"home-ssh"},
		DialMaxConns:      1,
		DialIdleTimeout:   150 * time.Millisecond,
	}, nil, []edgeproto.TCPRoute{
		{Name: "home-ssh", Upstream: sshAddr},
	})

	tr := newTestH2CTransport()
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Open 1st connection and hold it idle after reading banner.
	pr1, pw1 := io.Pipe()
	defer pw1.Close()
	resp1, err := dialH2CEndpoint(ctx, tr, eng.TunnelAddr(), "/api/v1/_sync/dial", "client-1", "home-ssh", dialSecret, pr1)
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	defer resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("dial 1 status = %d, want 200", resp1.StatusCode)
	}
	banner := make([]byte, len("SSH-2.0-Idle\r\n"))
	if _, err := io.ReadFull(resp1.Body, banner); err != nil {
		t.Fatalf("read banner: %v", err)
	}

	// 2. While 1st connection is active, 2nd connection must receive 503 Service Unavailable.
	resp2, err := dialH2CEndpoint(ctx, tr, eng.TunnelAddr(), "/api/v1/_sync/dial", "client-2", "home-ssh", dialSecret, nil)
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("dial 2 status = %d, want 503", resp2.StatusCode)
	}
	if st := eng.Stats().Dial; st == nil || st.RejectedMaxConns != 1 {
		t.Fatalf("expected rejected_max_conns == 1, got %+v", st)
	}

	// 3. Do not send any traffic on 1st connection; idle timeout (150ms) must close it cleanly.
	idleStart := time.Now()
	_, _ = io.ReadAll(resp1.Body)
	if elapsed := time.Since(idleStart); elapsed > 2*time.Second {
		t.Fatalf("idle connection was not closed in time: %v", elapsed)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st := eng.Stats().Dial; st != nil && st.ClosedIdle == 1 && st.ActiveConns == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected closed_idle == 1 and active_conns == 0, got %+v", eng.Stats().Dial)
}

type mockFlushWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	flushes atomic.Int32
}

func (m *mockFlushWriter) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.buf.Write(p)
}

func (m *mockFlushWriter) Flush() error {
	m.flushes.Add(1)
	return nil
}

func (m *mockFlushWriter) String() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.buf.String()
}

func TestDialCoalescerFirstPacketZeroDelayAndBatching(t *testing.T) {
	mw := &mockFlushWriter{}
	delay := 15 * time.Millisecond
	c := newDialCoalescer(mw, mw, delay, 4<<10, time.Now)

	// 1. First packet after idle must flush immediately (0ms).
	t0 := time.Now()
	if _, err := c.Write([]byte("A")); err != nil {
		t.Fatalf("Write A: %v", err)
	}
	if mw.flushes.Load() != 1 || time.Since(t0) > 10*time.Millisecond {
		t.Fatalf("first packet not flushed immediately: flushes=%d elapsed=%v", mw.flushes.Load(), time.Since(t0))
	}

	// 2. Consecutive small packets within delay must coalesce (no immediate flush).
	for i := 0; i < 5; i++ {
		if _, err := c.Write([]byte("b")); err != nil {
			t.Fatalf("Write b[%d]: %v", i, err)
		}
	}
	if mw.flushes.Load() != 1 {
		t.Fatalf("consecutive small packets should have coalesced, flushes=%d", mw.flushes.Load())
	}

	// 3. Wait for coalesce timer to fire once for all 5 packets.
	time.Sleep(delay + 20*time.Millisecond)
	if mw.flushes.Load() != 2 {
		t.Fatalf("expected 1 batched flush after delay, flushes=%d", mw.flushes.Load())
	}

	// 4. After idle (>= delay), next single-byte packet flushes immediately again (0ms).
	time.Sleep(delay + 5*time.Millisecond)
	if _, err := c.Write([]byte("C")); err != nil {
		t.Fatalf("Write C: %v", err)
	}
	if mw.flushes.Load() != 3 {
		t.Fatalf("post-idle first packet not flushed immediately: flushes=%d", mw.flushes.Load())
	}

	// 5. Residual buffered byte must be flushed synchronously on Close().
	if _, err := c.Write([]byte("tail")); err != nil {
		t.Fatalf("Write tail: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got, want := mw.String(), "AbbbbbCtail"; got != want {
		t.Fatalf("coalesced output = %q, want %q", got, want)
	}
}

func TestDialStatsOmitEmptyWhenDisabled(t *testing.T) {
	// Disabled by default (DialPath == "" and DialKeys == nil).
	engOff := New(Config{})
	rawOff, err := json.Marshal(engOff.Stats())
	if err != nil {
		t.Fatalf("marshal disabled stats: %v", err)
	}
	var mOff map[string]any
	if err := json.Unmarshal(rawOff, &mOff); err != nil {
		t.Fatalf("unmarshal disabled stats: %v", err)
	}
	if _, exists := mOff["dial"]; exists {
		t.Fatalf("disabled engine /stats JSON must omit 'dial' field, got: %s", string(rawOff))
	}

	// Enabled when both DialPath and DialKeys are set.
	kr, _ := edgeproto.NewKeyRing([]byte("dial-stats-key-123456"), nil)
	engOn := New(Config{
		DialPath:          "/api/v1/_sync/dial",
		DialKeys:          kr,
		DialAllowedRoutes: []string{"home-ssh"},
	})
	rawOn, err := json.Marshal(engOn.Stats())
	if err != nil {
		t.Fatalf("marshal enabled stats: %v", err)
	}
	var mOn map[string]any
	if err := json.Unmarshal(rawOn, &mOn); err != nil {
		t.Fatalf("unmarshal enabled stats: %v", err)
	}
	dialObj, exists := mOn["dial"]
	if !exists || dialObj == nil {
		t.Fatalf("enabled engine /stats JSON must include 'dial' field, got: %s", string(rawOn))
	}
}
