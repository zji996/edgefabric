//go:build ignore

// EdgeFabric Chaos Lab Workload & Mock Upstream Tool.
//
// Modes:
//   -mode gencert  : generate self-signed ECDSA P-256 TLS cert/key for chaos containers
//   -mode upstream : run mock HTTP/JSON/SSE/WebSocket upstream server
//   -mode load     : execute multi-turn LLM JSON + PNG replay, long SSE, WS, concurrent uploads,
//                    and dual-egress failover assertions
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	mode := flag.String("mode", "load", "mode: gencert | upstream | load")
	outDir := flag.String("out-dir", ".", "output directory for gencert")
	listenAddr := flag.String("listen", ":18080", "listen address for upstream mode")
	edgeA := flag.String("edge-a", "edge-a:8443", "host:port of egress-a Caddy HTTPS endpoint")
	edgeB := flag.String("edge-b", "edge-b:8443", "host:port of egress-b Caddy HTTPS endpoint")
	duration := flag.Duration("duration", 20*time.Second, "total workload duration")
	sseEvents := flag.Int("sse-events", 120, "number of events in the long SSE stream on edge-b")
	sseInterval := flag.Duration("sse-interval", 150*time.Millisecond, "interval between SSE events")
	sseReadyFile := flag.String("sse-ready-file", "", "file to create once long SSE is streaming")
	flag.Parse()

	var err error
	switch *mode {
	case "gencert":
		err = runGenCert(*outDir)
	case "upstream":
		err = runUpstream(*listenAddr)
	case "load":
		err = runLoad(*edgeA, *edgeB, *duration, *sseEvents, *sseInterval, *sseReadyFile)
	default:
		err = fmt.Errorf("unknown mode %q", *mode)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "chaos-workload (%s): %v\n", *mode, err)
		os.Exit(1)
	}
}

func runGenCert(outDir string) error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "edgefabric-chaos-lab"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames: []string{
			"localhost",
			"edge-a",
			"edge-b",
			"api.example.com",
			"chat.example.com",
			"ws.example.com",
			"new.example.com",
			"*.example.com",
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(outDir, "cert.pem"), certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, "key.pem"), keyPEM, 0o600)
}

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func wsAcceptKey(clientKey string) string {
	h := sha1.Sum([]byte(clientKey + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func writeWSFrame(w io.Writer, opcode byte, payload []byte, masked bool) error {
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0f)
	n := 2
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	switch {
	case len(payload) < 126:
		hdr[1] = maskBit | byte(len(payload))
	case len(payload) < 65536:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(payload)))
		n = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(len(payload)))
		n = 10
	}
	if !masked {
		if _, err := w.Write(hdr[:n]); err != nil {
			return err
		}
		_, err := w.Write(payload)
		return err
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	copy(hdr[n:n+4], mask[:])
	n += 4
	if _, err := w.Write(hdr[:n]); err != nil {
		return err
	}
	mp := make([]byte, len(payload))
	for i := range payload {
		mp[i] = payload[i] ^ mask[i%4]
	}
	_, err := w.Write(mp)
	return err
}

func readWSFrame(r io.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	op := hdr[0] & 0x0f
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return op, payload, nil
}

func runUpstream(listenAddr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sum := sha256.Sum256(body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Body-SHA256", hex.EncodeToString(sum[:]))
		w.Header().Set("X-Body-Len", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		count := 80
		interval := 150 * time.Millisecond
		if q := r.URL.Query().Get("count"); q != "" {
			_, _ = fmt.Sscanf(q, "%d", &count)
		}
		if q := r.URL.Query().Get("interval_ms"); q != "" {
			var ms int
			if _, err := fmt.Sscanf(q, "%d", &ms); err == nil && ms > 0 {
				interval = time.Duration(ms) * time.Millisecond
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		for i := 0; i < count; i++ {
			if r.Context().Err() != nil {
				return
			}
			_, _ = fmt.Fprintf(w, "data: chaos-event-%d\n\n", i)
			if fl != nil {
				fl.Flush()
			}
			if i < count-1 {
				select {
				case <-time.After(interval):
				case <-r.Context().Done():
					return
				}
			}
		}
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "expected websocket", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAcceptKey(r.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n"
		if _, err := rw.WriteString(resp); err != nil {
			return
		}
		if err := rw.Flush(); err != nil {
			return
		}
		for {
			op, payload, err := readWSFrame(rw)
			if err != nil {
				return
			}
			if op == 0x8 {
				_ = writeWSFrame(rw, 0x8, nil, false)
				_ = rw.Flush()
				return
			}
			if err := writeWSFrame(rw, op, append([]byte("echo:"), payload...), false); err != nil {
				return
			}
			if err := rw.Flush(); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	fmt.Printf("chaos upstream listening on %s\n", listenAddr)
	return http.ListenAndServe(listenAddr, mux)
}

func makeClientForEdge(edgeAddr string) *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true, //nolint:gosec // local self-signed chaos lab
			},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", edgeAddr)
			},
		},
	}
}

func makeSyntheticPNGDataURL() string {
	img := image.NewRGBA(image.Rect(0, 0, 256, 256))
	for y := 0; y < 256; y++ {
		for x := 0; x < 256; x++ {
			img.SetRGBA(x, y, color.RGBA{
				R: uint8((x * 3) % 256),
				G: uint8((y * 5) % 256),
				B: uint8((x + y) % 256),
				A: 255,
			})
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func makeChaosLLMPayload(pngURL string, turn int) []byte {
	var b bytes.Buffer
	b.WriteString(`{"model":"chaos-llm","messages":[`)
	for i := 0; i < 200; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"role":"assistant","content":"history-block-%03d: edgefabric chaos verification shared context %08x"}`, i, i*2654435761)
	}
	fmt.Fprintf(&b, `,{"role":"user","content":[{"type":"image_url","image_url":{"url":"%s"}},{"type":"text","text":"chaos-turn-%d"}]}]}`, pngURL, turn)
	return b.Bytes()
}

func runLoad(edgeAAddr, edgeBAddr string, duration time.Duration, sseEvents int, sseInterval time.Duration, sseReadyFile string) error {
	clientA := makeClientForEdge(edgeAAddr)
	clientB := makeClientForEdge(edgeBAddr)
	pngURL := makeSyntheticPNGDataURL()

	// 1. Verify both egresses are ready before chaos starts.
	for name, cl := range map[string]*http.Client{"edge-a": clientA, "edge-b": clientB} {
		resp, err := cl.Get("https://api.example.com/readyz?host=api.example.com")
		if err != nil {
			return fmt.Errorf("%s /readyz failed: %w", name, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s /readyz status=%d", name, resp.StatusCode)
		}
	}

	// 2. Verify WebSocket 101 through edge-b.
	if err := verifyWebSocket(edgeBAddr); err != nil {
		return fmt.Errorf("websocket check failed: %w", err)
	}
	fmt.Println("[workload] WebSocket 101 bidirectional check PASS")

	// 3. Verify concurrent 2 MiB uploads through edge-b.
	if err := verifyConcurrentUploads(clientB); err != nil {
		return fmt.Errorf("concurrent upload check failed: %w", err)
	}
	fmt.Println("[workload] Concurrent uploads check PASS")

	// 4. Start long SSE stream on edge-b that MUST survive caddy reload, SIGHUP, SIGUSR2, and edge-a SIGKILL.
	sseDone := make(chan error, 1)
	go func() {
		sseClient := makeClientForEdge(edgeBAddr)
		sseClient.Timeout = duration + 60*time.Second
		url := fmt.Sprintf("https://api.example.com/sse?count=%d&interval_ms=%d", sseEvents, sseInterval.Milliseconds())
		resp, err := sseClient.Get(url)
		if err != nil {
			sseDone <- fmt.Errorf("long SSE GET: %w", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			sseDone <- fmt.Errorf("long SSE status=%d", resp.StatusCode)
			return
		}
		sc := bufio.NewScanner(resp.Body)
		got := 0
		signaled := false
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			want := fmt.Sprintf("data: chaos-event-%d", got)
			if line != want {
				sseDone <- fmt.Errorf("SSE mismatch at %d: got %q want %q", got, line, want)
				return
			}
			got++
			if !signaled && got >= 3 {
				signaled = true
				if sseReadyFile != "" {
					_ = os.WriteFile(sseReadyFile, []byte("ready\n"), 0o644)
				}
			}
		}
		if err := sc.Err(); err != nil {
			sseDone <- fmt.Errorf("SSE read error after %d/%d events: %w", got, sseEvents, err)
			return
		}
		if got != sseEvents {
			sseDone <- fmt.Errorf("SSE incomplete: got %d/%d", got, sseEvents)
			return
		}
		sseDone <- nil
	}()

	// 5. Continuous multi-turn LLM JSON + PNG replay across edge-a and edge-b with automatic failover to edge-b.
	var okCount, edgeBFailoverCount atomic.Int64
	deadline := time.Now().Add(duration)
	turn := 0
	for time.Now().Before(deadline) {
		turn++
		payload := makeChaosLLMPayload(pngURL, turn)
		wantSum := sha256.Sum256(payload)
		wantHex := hex.EncodeToString(wantSum[:])

		primary := clientA
		isPrimaryA := true
		if turn%2 == 0 {
			primary = clientB
			isPrimaryA = false
		}
		err := postAndVerify(primary, payload, wantHex)
		if err != nil {
			// Retry on edge-b (handles edge-a SIGKILL failover and brief SIGUSR2 carrier reconnect under tc netem).
			var errB error
			for attempt := 0; attempt < 5; attempt++ {
				if errB = postAndVerify(clientB, payload, wantHex); errB == nil {
					break
				}
				time.Sleep(300 * time.Millisecond)
			}
			if errB != nil {
				return fmt.Errorf("turn %d failed (primary=%v, failover edge-b=%v)", turn, err, errB)
			}
			if isPrimaryA {
				edgeBFailoverCount.Add(1)
			}
		}
		okCount.Add(1)
		time.Sleep(150 * time.Millisecond)
	}

	if err := <-sseDone; err != nil {
		return err
	}

	summary := map[string]any{
		"status":                "PASS",
		"llm_turns_ok":          okCount.Load(),
		"edge_b_failover_turns": edgeBFailoverCount.Load(),
		"sse_events_received":   sseEvents,
	}
	enc, _ := json.Marshal(summary)
	fmt.Printf("[workload] SUMMARY %s\n", string(enc))
	return nil
}

func postAndVerify(cl *http.Client, payload []byte, wantHex string) error {
	req, _ := http.NewRequest(http.MethodPost, "https://api.example.com/echo", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status=%d", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Body-SHA256"); got != wantHex {
		return fmt.Errorf("sha256 mismatch: got=%s want=%s", got, wantHex)
	}
	return nil
}

func verifyWebSocket(edgeAddr string) error {
	tlsConn, err := tls.Dial("tcp", edgeAddr, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // local chaos cert
		ServerName:         "ws.example.com",
		NextProtos:         []string{"http/1.1"},
	})
	if err != nil {
		return err
	}
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	wsKey := base64.StdEncoding.EncodeToString([]byte("chaos-ws-key-123"))
	hs := "GET /ws HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + wsKey + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(tlsConn, hs); err != nil {
		return err
	}
	br := bufio.NewReader(tlsConn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.Contains(statusLine, "101") {
		return fmt.Errorf("expected 101, got %q", strings.TrimSpace(statusLine))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "\r\n" {
			break
		}
	}
	for i := 0; i < 3; i++ {
		msg := fmt.Sprintf("chaos-ws-%d", i)
		if err := writeWSFrame(tlsConn, 0x1, []byte(msg), true); err != nil {
			return err
		}
		op, payload, err := readWSFrame(br)
		if err != nil {
			return err
		}
		if op != 0x1 || string(payload) != "echo:"+msg {
			return fmt.Errorf("ws echo mismatch: op=%d payload=%q", op, string(payload))
		}
	}
	_ = writeWSFrame(tlsConn, 0x8, nil, true)
	return nil
}

func verifyConcurrentUploads(cl *http.Client) error {
	const size = 2 << 20
	var wg sync.WaitGroup
	errCh := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			buf := make([]byte, size)
			_, _ = rand.Read(buf)
			sum := sha256.Sum256(buf)
			req, _ := http.NewRequest(http.MethodPost, "https://ws.example.com/echo", bytes.NewReader(buf))
			req.Header.Set("Content-Type", "application/octet-stream")
			resp, err := cl.Do(req)
			if err != nil {
				errCh <- fmt.Errorf("upload %d: %w", idx, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("upload %d status=%d", idx, resp.StatusCode)
				return
			}
			if got := resp.Header.Get("X-Body-SHA256"); got != hex.EncodeToString(sum[:]) {
				errCh <- fmt.Errorf("upload %d sha256 mismatch", idx)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		return err
	}
	return nil
}
