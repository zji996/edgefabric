package anytlsconsole

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
)

// encodeEDG2StreamBody encodes plain into [4B origLen BE][4B frameLen BE][EDG2 frame] segments.
func encodeEDG2StreamBody(t *testing.T, enc *edg2.EncoderState, plain []byte, segBytes int) ([]byte, int) {
	t.Helper()
	chunker := edg2.NewStreamChunker(bytes.NewReader(plain), segBytes)
	var out bytes.Buffer
	var scratch []byte
	var hdr [8]byte
	segments := 0
	for {
		seg, isFinal, err := chunker.NextSegment()
		if err != nil {
			if err == io.EOF {
				break
			}
			t.Fatalf("NextSegment: %v", err)
		}
		if len(seg.Plain) == 0 {
			if isFinal {
				break
			}
			continue
		}
		res, err := enc.EncodeSegment2(seg, scratch[:0], edg2.CompressAuto, edg2.Options{})
		if err != nil {
			t.Fatalf("EncodeSegment2: %v", err)
		}
		scratch = res.Frame
		res.Settle(true)

		binary.BigEndian.PutUint32(hdr[0:4], uint32(len(seg.Plain)))
		binary.BigEndian.PutUint32(hdr[4:8], uint32(len(res.Frame)))
		out.Write(hdr[:])
		out.Write(res.Frame)
		segments++
		if isFinal {
			break
		}
	}
	return out.Bytes(), segments
}

// openAnyTLSDedupHTTPConn opens a multiplexed AnyTLS stream to dedup.anytls.arpa:80 and wraps it as a net.Conn.
type testAnyTLSStreamConn struct {
	cli *testV2Client
	sid uint32
	buf bytes.Buffer
}

func openTestDedupStream(t *testing.T, cli *testV2Client, sid uint32) *testAnyTLSStreamConn {
	t.Helper()
	socksAddr, err := encodeSocksAddr("dedup.anytls.arpa:80")
	if err != nil {
		t.Fatalf("encodeSocksAddr: %v", err)
	}
	if err := writeTestFrame(cli.conn, cmdSYN, sid, nil); err != nil {
		t.Fatalf("write SYN: %v", err)
	}
	if err := writeTestFrame(cli.conn, cmdPSH, sid, socksAddr); err != nil {
		t.Fatalf("write socks addr: %v", err)
	}
	_ = cli.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		cmd, gotSID, payload, err := readTestFrame(cli.conn)
		if err != nil {
			t.Fatalf("read SYNACK: %v", err)
		}
		if cmd == cmdSYNACK && gotSID == sid {
			if len(payload) != 0 {
				t.Fatalf("dedup stream SYNACK failed: %q", string(payload))
			}
			return &testAnyTLSStreamConn{cli: cli, sid: sid}
		}
	}
}

func (c *testAnyTLSStreamConn) Read(p []byte) (int, error) {
	if c.buf.Len() > 0 {
		return c.buf.Read(p)
	}
	_ = c.cli.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		cmd, sid, payload, err := readTestFrame(c.cli.conn)
		if err != nil {
			return 0, err
		}
		if sid != c.sid {
			continue
		}
		switch cmd {
		case cmdPSH:
			c.buf.Write(payload)
			return c.buf.Read(p)
		case cmdFIN:
			return 0, io.EOF
		}
	}
}

func (c *testAnyTLSStreamConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := min(len(p), maxFramePayloadLen)
		if err := writeTestFrame(c.cli.conn, cmdPSH, c.sid, p[:n]); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *testAnyTLSStreamConn) Close() error {
	return writeTestFrame(c.cli.conn, cmdFIN, c.sid, nil)
}

func (c *testAnyTLSStreamConn) LocalAddr() net.Addr                { return c.cli.conn.LocalAddr() }
func (c *testAnyTLSStreamConn) RemoteAddr() net.Addr               { return c.cli.conn.RemoteAddr() }
func (c *testAnyTLSStreamConn) SetDeadline(t time.Time) error      { return nil }
func (c *testAnyTLSStreamConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *testAnyTLSStreamConn) SetWriteDeadline(t time.Time) error { return nil }

func TestBuiltinDedupEndToEndStreamingHealth409AndSSRF(t *testing.T) {
	// Real upstream HTTP server receiving decoded plaintext.
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.Header.Get("X-Edge-Dedup") != "" || r.Header.Get("X-Edge-Dedup-Proto") != "" {
			http.Error(w, "internal dedup headers leaked to upstream", http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Upstream-Echo-Len", r.Header.Get("X-Test-Tag"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer upstream.Close()
	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")

	store, _ := NewStore(StoreConfig{})
	defer store.Close()
	key, _ := store.CreateKey(CreateKeyRequest{Name: "builtin-dedup"}, "test")

	srv, err := NewServer(store, ServerConfig{
		ListenAddr:            "127.0.0.1:0",
		DedupBackend:          "builtin",
		AllowLoopbackOutbound: true,
	})
	if err != nil {
		t.Fatalf("NewServer builtin: %v", err)
	}
	if !srv.DedupBackendEnabled() {
		t.Fatalf("expected DedupBackendEnabled=true for builtin")
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// 1. Handshake advertises dedup=1, dedup-proto=edg2_stream, dedup-epoch.
	cli, _, settings, _ := dialAnyTLSV2WithExtra(t, ln.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5, map[string]string{
		"caps": "dedup:edg2,edg2_stream",
	})
	defer cli.Close()
	if settings["dedup"] != "1" || settings["dedup-proto"] != "edg2_stream" || settings["dedup-target"] != "dedup.anytls.arpa" || settings["dedup-epoch"] == "" {
		t.Fatalf("unexpected builtin cmdServerSettings: %v", settings)
	}
	epoch := settings["dedup-epoch"]

	// 2. GET /health and GET /healthz over dedup.anytls.arpa return 204 + epoch + frames.
	for i, path := range []string{"/health", "/healthz"} {
		st := openTestDedupStream(t, cli, uint32(10+i))
		req, _ := http.NewRequest(http.MethodGet, "http://dedup.anytls.arpa"+path, nil)
		if err := req.Write(st); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(st), req)
		if err != nil {
			t.Fatalf("read %s resp: %v", path, err)
		}
		_ = resp.Body.Close()
		_ = st.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("%s status = %d, want 204", path, resp.StatusCode)
		}
		if resp.Header.Get("X-Edge-Dedup-Epoch") != epoch {
			t.Fatalf("%s epoch = %q, want %q", path, resp.Header.Get("X-Edge-Dedup-Epoch"), epoch)
		}
		if resp.Header.Get("X-Edge-Dedup-Frames") != "2,edg2_stream" {
			t.Fatalf("%s frames = %q, want 2,edg2_stream", path, resp.Header.Get("X-Edge-Dedup-Frames"))
		}
	}

	// 3. Multi-segment edg2_stream pass 1 (cold) + pass 2 (warm dedup) -> exact plaintext echoed.
	enc := edg2.NewEncoderState(16<<20, 4<<20)
	// Build a ~180 KiB payload with repeated structured blocks so multi-segment chunking & dedup exercise both paths.
	var payloadBuf bytes.Buffer
	for i := 0; i < 60; i++ {
		payloadBuf.WriteString("{\"role\":\"user\",\"content\":\"edgefabric builtin edg2_stream dedup test block ")
		payloadBuf.WriteString(strings.Repeat("0123456789abcdef", 180))
		payloadBuf.WriteString("\"}\n")
	}
	plain := payloadBuf.Bytes()

	wire1, segs1 := encodeEDG2StreamBody(t, enc, plain, 64*1024)
	if segs1 < 2 {
		t.Fatalf("expected multi-segment payload, got %d segments", segs1)
	}
	wire2, _ := encodeEDG2StreamBody(t, enc, plain, 64*1024)
	if len(wire2) >= len(wire1)/2 {
		t.Fatalf("expected warm dedup pass 2 (%dB) to be significantly smaller than cold pass 1 (%dB)", len(wire2), len(wire1))
	}

	sendStreamReq := func(sid uint32, body []byte, tag string) (*http.Response, []byte) {
		st := openTestDedupStream(t, cli, sid)
		defer st.Close()
		req, _ := http.NewRequest(http.MethodPost, "http://"+upstreamHost+"/v1/chat?stream=1", bytes.NewReader(body))
		req.Host = upstreamHost
		req.ContentLength = -1
		req.Header.Set("X-Edge-Dedup", "2")
		req.Header.Set("X-Edge-Dedup-Proto", "edg2_stream")
		req.Header.Set("X-Edge-Dedup-Target-Scheme", "http")
		req.Header.Set("X-Edge-Dedup-Epoch", epoch)
		req.Header.Set("X-Test-Tag", tag)
		if err := req.Write(st); err != nil {
			t.Fatalf("write stream req %s: %v", tag, err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(st), req)
		if err != nil {
			t.Fatalf("read stream resp %s: %v", tag, err)
		}
		respBody, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read stream resp body %s: %v", tag, err)
		}
		return resp, respBody
	}

	resp1, got1 := sendStreamReq(20, wire1, "pass1")
	if resp1.StatusCode != http.StatusOK || !bytes.Equal(got1, plain) {
		t.Fatalf("pass1 failed: status=%d len=%d (want %d)", resp1.StatusCode, len(got1), len(plain))
	}

	resp2, got2 := sendStreamReq(21, wire2, "pass2")
	if resp2.StatusCode != http.StatusOK || !bytes.Equal(got2, plain) {
		t.Fatalf("pass2 failed: status=%d len=%d (want %d)", resp2.StatusCode, len(got2), len(plain))
	}

	// 4. Cache miss (clear server decoder cache, resend warm reference wire2) -> 409 Conflict + X-Edge-Dedup-Reset: 1.
	hitsBeforeMiss := upstreamHits.Load()
	srv.builtinDedup.dec.ReleaseAll()
	srv.builtinDedup.dec = edg2.NewDecoderState(defaultBuiltinDedupCacheBytes, defaultBuiltinDedupRecipeBytes)

	respMiss, _ := sendStreamReq(22, wire2, "miss")
	if respMiss.StatusCode != http.StatusConflict {
		t.Fatalf("cache miss status = %d, want 409 Conflict", respMiss.StatusCode)
	}
	if respMiss.Header.Get("X-Edge-Dedup-Reset") != "1" {
		t.Fatalf("expected X-Edge-Dedup-Reset: 1 on 409, got %q", respMiss.Header.Get("X-Edge-Dedup-Reset"))
	}
	if upstreamHits.Load() != hitsBeforeMiss {
		t.Fatalf("cache miss on segment 0 must not hit upstream (before=%d after=%d)", hitsBeforeMiss, upstreamHits.Load())
	}

	// 5. SSRF protection in builtin decoder: private/CGNAT/metadata targets return 403 Forbidden.
	for idx, blockedHost := range []string{
		net.JoinHostPort(net.IPv4(10, 0, 0, 1).String(), "80"),
		"100.100.100.200:80",
		"169.254.169.254:80",
	} {
		st := openTestDedupStream(t, cli, uint32(30+idx))
		req, _ := http.NewRequest(http.MethodPost, "http://"+blockedHost+"/latest/meta-data/", bytes.NewReader(wire1))
		req.Host = blockedHost
		req.ContentLength = -1
		req.Header.Set("X-Edge-Dedup", "2")
		req.Header.Set("X-Edge-Dedup-Proto", "edg2_stream")
		req.Header.Set("X-Edge-Dedup-Target-Scheme", "http")
		if err := req.Write(st); err != nil {
			t.Fatalf("write ssrf req %s: %v", blockedHost, err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(st), req)
		if err != nil {
			t.Fatalf("read ssrf resp %s: %v", blockedHost, err)
		}
		_ = resp.Body.Close()
		_ = st.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("SSRF target %s status = %d, want 403 Forbidden", blockedHost, resp.StatusCode)
		}
	}
}

func TestDualModeDedupRoutesStreamLocallyAndLegacyToExternal(t *testing.T) {
	// Upstream for builtin edg2_stream
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Handled-By", "builtin-upstream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer upstream.Close()
	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")

	// Mock external unix dedup backend handling legacy single-frame edg2
	sockPath := filepath.Join(t.TempDir(), "ext-dedup.sock")
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer unixLn.Close()
	extSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" {
				w.Header().Set("X-Edge-Dedup-Epoch", "ext-99")
				w.Header().Set("X-Edge-Dedup-Frames", "2")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Handled-By", "external-edg2")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		}),
	}
	go func() { _ = extSrv.Serve(unixLn) }()
	defer extSrv.Shutdown(context.Background())

	store, _ := NewStore(StoreConfig{})
	defer store.Close()
	key, _ := store.CreateKey(CreateKeyRequest{Name: "dual-mode"}, "test")

	srv, err := NewServer(store, ServerConfig{
		ListenAddr:            "127.0.0.1:0",
		DedupBackend:          "unix:" + sockPath,
		DedupBuiltinStream:    true,
		AllowLoopbackOutbound: true,
	})
	if err != nil {
		t.Fatalf("NewServer dual: %v", err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cli, _, settings, _ := dialAnyTLSV2WithExtra(t, ln.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5, map[string]string{
		"caps": "dedup:edg2,edg2_stream",
	})
	defer cli.Close()
	if settings["dedup-proto"] != "edg2,edg2_stream" {
		t.Fatalf("dual mode dedup-proto = %q, want edg2,edg2_stream", settings["dedup-proto"])
	}

	// 1. edg2_stream request -> handled locally by builtin decoder
	enc := edg2.NewEncoderState(4<<20, 1<<20)
	plain := []byte("dual-mode-stream-payload")
	wire, _ := encodeEDG2StreamBody(t, enc, plain, 64*1024)
	st1 := openTestDedupStream(t, cli, 1)
	req1, _ := http.NewRequest(http.MethodPost, "http://"+upstreamHost+"/v1/stream", bytes.NewReader(wire))
	req1.Host = upstreamHost
	req1.ContentLength = -1
	req1.Header.Set("X-Edge-Dedup", "2")
	req1.Header.Set("X-Edge-Dedup-Proto", "edg2_stream")
	req1.Header.Set("X-Edge-Dedup-Target-Scheme", "http")
	_ = req1.Write(st1)
	resp1, err := http.ReadResponse(bufio.NewReader(st1), req1)
	if err != nil {
		t.Fatalf("read resp1: %v", err)
	}
	got1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	_ = st1.Close()
	if resp1.StatusCode != http.StatusOK || resp1.Header.Get("X-Handled-By") != "builtin-upstream" || !bytes.Equal(got1, plain) {
		t.Fatalf("dual edg2_stream failed: status=%d by=%q body=%q", resp1.StatusCode, resp1.Header.Get("X-Handled-By"), string(got1))
	}

	// 2. Legacy single-frame edg2 request (no X-Edge-Dedup-Proto: edg2_stream) -> forwarded to external unix backend
	legacyBody := []byte("EDG2-legacy-raw-frame")
	st2 := openTestDedupStream(t, cli, 2)
	req2, _ := http.NewRequest(http.MethodPost, "http://api.example.test/v1/legacy", bytes.NewReader(legacyBody))
	req2.Host = "api.example.test"
	req2.Header.Set("X-Edge-Dedup", "2")
	req2.Header.Set("X-Edge-Dedup-Len", "21")
	_ = req2.Write(st2)
	resp2, err := http.ReadResponse(bufio.NewReader(st2), req2)
	if err != nil {
		t.Fatalf("read resp2: %v", err)
	}
	got2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	_ = st2.Close()
	if resp2.StatusCode != http.StatusOK || resp2.Header.Get("X-Handled-By") != "external-edg2" || !bytes.Equal(got2, legacyBody) {
		t.Fatalf("dual legacy edg2 failed: status=%d by=%q body=%q", resp2.StatusCode, resp2.Header.Get("X-Handled-By"), string(got2))
	}
}
