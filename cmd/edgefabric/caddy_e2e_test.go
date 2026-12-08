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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var (
	buildBinOnce sync.Once
	builtBinPath string
	builtBinErr  error
)

func getEdgeFabricBinary(t *testing.T) string {
	t.Helper()
	buildBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "ef-bin-*")
		if err != nil {
			builtBinErr = err
			return
		}
		bin := filepath.Join(dir, "edgefabric")
		cmd := exec.Command("go", "build", "-o", bin, ".")
		out, err := cmd.CombinedOutput()
		if err != nil {
			builtBinErr = fmt.Errorf("go build failed: %w\n%s", err, string(out))
			return
		}
		builtBinPath = bin
	})
	if builtBinErr != nil {
		t.Fatalf("build edgefabric binary: %v", builtBinErr)
	}
	return builtBinPath
}

func requireCaddy(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("caddy")
	if err != nil {
		t.Skipf("caddy binary not found in PATH: %v", err)
	}
	return p
}

func shortTempDir(t *testing.T, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return dir
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free tcp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func writeSelfSignedCert(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "edgefabric-e2e-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames: []string{
			"localhost",
			"api.example.com",
			"chat.example.com",
			"ws.example.com",
			"new.example.com",
			"drop.example.com",
			"egress-a.example.com",
			"egress-b.example.com",
			"*.example.com",
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func writeKeyFile(t *testing.T, dir, name, secret string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	content := fmt.Sprintf("current: %s\n", secret)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	return p
}

type managedProc struct {
	name string
	cmd  *exec.Cmd
	logs *bytes.Buffer
	mu   sync.Mutex
	done chan error
}

func startManagedProc(t *testing.T, name, bin string, args ...string) *managedProc {
	t.Helper()
	var buf bytes.Buffer
	cmd := exec.Command(bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	mp := &managedProc{
		name: name,
		cmd:  cmd,
		logs: &buf,
		done: make(chan error, 1),
	}
	cmd.Stdout = &syncWriter{mu: &mp.mu, w: &buf}
	cmd.Stderr = &syncWriter{mu: &mp.mu, w: &buf}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	go func() {
		mp.done <- cmd.Wait()
	}()
	t.Cleanup(func() {
		mp.KillGroup()
	})
	return mp
}

func (m *managedProc) KillGroup() {
	if m == nil || m.cmd == nil || m.cmd.Process == nil {
		return
	}
	pid := m.cmd.Process.Pid
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	select {
	case <-m.done:
		return
	case <-time.After(1500 * time.Millisecond):
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	select {
	case <-m.done:
	case <-time.After(1500 * time.Millisecond):
	}
}

func (m *managedProc) Logs() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.logs.String()
}

type syncWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func newUnixHTTPClient(sockPath string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func newTLSClient(httpsPort int) *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true, //nolint:gosec // local self-signed E2E test
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", httpsPort))
			},
		},
	}
}

func writeCaddyfile(t *testing.T, path string, adminPort, httpsPort int, certPath, keyPath, frontSock, tunnelSock, extraComment string) {
	t.Helper()
	cfg := fmt.Sprintf(`# %s
{
	admin 127.0.0.1:%d
	auto_https off
	grace_period 10m
	servers {
		protocols h1 h2
	}
}

https://:%d {
	tls %s %s

	handle /api/v1/_sync/carrier {
		reverse_proxy unix//%s {
			transport http {
				versions h2c
			}
			flush_interval -1
			request_buffers 0
			response_buffers 0
		}
	}

	handle {
		reverse_proxy unix//%s {
			flush_interval -1
			request_buffers 0
			response_buffers 0
		}
	}
}
`, extraComment, adminPort, httpsPort, certPath, keyPath, tunnelSock, frontSock)
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write Caddyfile: %v", err)
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

func waitForAdminOK(t *testing.T, sockPath, path string, timeout time.Duration) {
	t.Helper()
	client := newUnixHTTPClient(sockPath)
	waitForCondition(t, timeout, fmt.Sprintf("admin %s %s == 200", sockPath, path), func() bool {
		resp, err := client.Get("http://unix" + path)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode == http.StatusOK
	})
}

func waitForTCP(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	waitForCondition(t, timeout, "tcp listen "+addr, func() bool {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	})
}

func fileInode(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("stat %s: unexpected sys type", path)
	}
	return st.Ino
}

type edgeStatsResp struct {
	Draining bool `json:"draining"`
	Routes   int  `json:"routes"`
	Nodes    map[string]struct {
		BaseEpoch    string  `json:"base_epoch"`
		InstanceGen  uint64  `json:"instance_gen"`
		Carriers     int     `json:"carriers"`
		KnownEntries int     `json:"known_entries"`
		Requests     uint64  `json:"requests"`
		EDG2Requests uint64  `json:"edg2_requests"`
		OrigBytes    uint64  `json:"orig_bytes"`
		WireBytes    uint64  `json:"wire_bytes"`
		DedupRatio   float64 `json:"dedup_ratio"`
		EDG2Missing  uint64  `json:"edg2_missing"`
	} `json:"nodes"`
}

func fetchEdgeStats(t *testing.T, adminSock string) edgeStatsResp {
	t.Helper()
	client := newUnixHTTPClient(adminSock)
	resp, err := client.Get("http://unix/stats")
	if err != nil {
		t.Fatalf("GET /stats on %s: %v", adminSock, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /stats status=%d", resp.StatusCode)
	}
	var out edgeStatsResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode /stats: %v", err)
	}
	return out
}

type lanStatsResp struct {
	NodeID         string `json:"node_id"`
	BaseEpoch      string `json:"base_epoch"`
	InstanceGen    uint64 `json:"instance_gen"`
	Draining       bool   `json:"draining"`
	RouteGen       uint64 `json:"route_gen"`
	RouteCount     int    `json:"route_count"`
	ActiveCarriers int    `json:"active_carriers"`
	EDG2Hits       int64  `json:"edg2_hits"`
	EDG2Missing    int64  `json:"edg2_missing"`
}

func fetchLanStats(t *testing.T, adminSock string) lanStatsResp {
	t.Helper()
	client := newUnixHTTPClient(adminSock)
	resp, err := client.Get("http://unix/stats")
	if err != nil {
		t.Fatalf("GET /stats on %s: %v", adminSock, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET lan /stats status=%d", resp.StatusCode)
	}
	var out lanStatsResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode lan /stats: %v", err)
	}
	return out
}

// buildConversationPayload builds a realistic multi-turn LLM JSON body with a
// large shared prefix plus a turn-specific suffix.
func buildConversationPayload(baseHistory []byte, turn int) []byte {
	var b bytes.Buffer
	b.WriteString(`{"model":"test-llm","messages":[`)
	b.Write(baseHistory)
	fmt.Fprintf(&b, `,{"role":"user","content":"turn-%d: summarize the architecture and verify byte integrity"}]`, turn)
	b.WriteString(`}`)
	return b.Bytes()
}

func makeBaseHistory(approxBytes int) []byte {
	var b bytes.Buffer
	for i := 0; b.Len() < approxBytes; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"role":"assistant","content":"segment-%04d: EdgeFabric reverse edge transport with EDG2 content-defined chunking and zero-downtime hot reload verification payload %08x"}`, i, i*2654435761)
	}
	return b.Bytes()
}

// minimal RFC 6455 WebSocket helpers (no external dependency required).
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
	maskedPayload := make([]byte, len(payload))
	for i := range payload {
		maskedPayload[i] = payload[i] ^ mask[i%4]
	}
	_, err := w.Write(maskedPayload)
	return err
}

func readWSFrame(r io.Reader) (opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode = hdr[0] & 0x0f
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
	payload = make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return opcode, payload, nil
}

func startMockUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/echo":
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

		case r.URL.Path == "/sse":
			count := 40
			interval := 100 * time.Millisecond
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
				_, _ = fmt.Fprintf(w, "data: event-%d\n\n", i)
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

		case r.URL.Path == "/ws":
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				http.Error(w, "expected websocket upgrade", http.StatusBadRequest)
				return
			}
			key := r.Header.Get("Sec-WebSocket-Key")
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			resp := "HTTP/1.1 101 Switching Protocols\r\n" +
				"Upgrade: websocket\r\n" +
				"Connection: Upgrade\r\n" +
				"Sec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\n\r\n"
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
				if op == 0x8 { // close
					_ = writeWSFrame(rw, 0x8, nil, false)
					_ = rw.Flush()
					return
				}
				reply := append([]byte("echo:"), payload...)
				if err := writeWSFrame(rw, op, reply, false); err != nil {
					return
				}
				if err := rw.Flush(); err != nil {
					return
				}
			}

		default:
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "host=%s path=%s", r.Host, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCaddyRealE2E_EDG2_WebSocket_Security(t *testing.T) {
	caddyBin := requireCaddy(t)
	efBin := getEdgeFabricBinary(t)

	dir := shortTempDir(t, "ef-e2e-1-*")
	certPath, keyPath := writeSelfSignedCert(t, dir)
	hmacKey := writeKeyFile(t, dir, "keys.yaml", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

	upstream := startMockUpstream(t)

	frontSock := filepath.Join(dir, "front.sock")
	tunnelSock := filepath.Join(dir, "tunnel.sock")
	edgeAdminSock := filepath.Join(dir, "edge-admin.sock")
	lanAdminSock := filepath.Join(dir, "lan-admin.sock")

	routesPath := filepath.Join(dir, "routes.yaml")
	routesYAML := fmt.Sprintf(`routes:
  - host: api.example.com
    upstream: %s
    dedup: edg2
    sse_coalesce_ms: 0
  - host: ws.example.com
    upstream: %s
    dedup: off
`, upstream.URL, upstream.URL)
	if err := os.WriteFile(routesPath, []byte(routesYAML), 0o600); err != nil {
		t.Fatalf("write routes.yaml: %v", err)
	}

	adminPort := freeTCPPort(t)
	httpsPort := freeTCPPort(t)
	caddyfilePath := filepath.Join(dir, "Caddyfile")
	writeCaddyfile(t, caddyfilePath, adminPort, httpsPort, certPath, keyPath, frontSock, tunnelSock, "e2e-1")

	edgeProc := startManagedProc(t, "edge", efBin, "edge",
		"-front-listen", "unix://"+frontSock,
		"-tunnel-listen", "unix://"+tunnelSock,
		"-key-file", hmacKey,
		"-admin-sock", edgeAdminSock,
		"-expose-readyz-on-front",
	)
	waitForAdminOK(t, edgeAdminSock, "/healthz", 10*time.Second)

	caddyProc := startManagedProc(t, "caddy", caddyBin, "run", "--config", caddyfilePath, "--adapter", "caddyfile")
	waitForTCP(t, fmt.Sprintf("127.0.0.1:%d", httpsPort), 10*time.Second)

	lanProc := startManagedProc(t, "lan", efBin, "lan",
		"-node-id", "lan-e2e-1",
		"-routes", routesPath,
		"-tunnel-url", fmt.Sprintf("https://127.0.0.1:%d/api/v1/_sync/carrier", httpsPort),
		"-key-file", hmacKey,
		"-carriers", "2",
		"-admin-sock", lanAdminSock,
		"-insecure-skip-verify",
	)
	_ = lanProc
	waitForAdminOK(t, edgeAdminSock, "/readyz?host=api.example.com", 15*time.Second)

	client := newTLSClient(httpsPort)

	// 1. Security: unsigned POST to /api/v1/_sync/carrier MUST return 404.
	{
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("https://127.0.0.1:%d/api/v1/_sync/carrier", httpsPort), strings.NewReader("probe"))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("unsigned carrier probe failed: %v\nedge logs:\n%s\ncaddy logs:\n%s", err, edgeProc.Logs(), caddyProc.Logs())
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("unsigned carrier probe status = %d, want 404", resp.StatusCode)
		}
	}

	// 2. Multi-turn large JSON requests: EDG2 dedup > 3x and 100% byte integrity.
	baseHist := makeBaseHistory(48 * 1024)
	for turn := 1; turn <= 6; turn++ {
		payload := buildConversationPayload(baseHist, turn)
		wantSum := sha256.Sum256(payload)
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("https://api.example.com:%d/echo", httpsPort), bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("turn %d failed: %v", turn, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("turn %d status = %d, want 200", turn, resp.StatusCode)
		}
		gotSum := resp.Header.Get("X-Body-SHA256")
		if gotSum != hex.EncodeToString(wantSum[:]) {
			t.Fatalf("turn %d body sha256 mismatch: got %s, want %s", turn, gotSum, hex.EncodeToString(wantSum[:]))
		}
	}
	stats := fetchEdgeStats(t, edgeAdminSock)
	ns, ok := stats.Nodes["lan-e2e-1"]
	if !ok {
		t.Fatalf("missing node lan-e2e-1 in /stats: %+v", stats)
	}
	if ns.DedupRatio <= 3.0 {
		t.Fatalf("EDG2 dedup ratio = %.2f (orig=%d wire=%d), want > 3.0", ns.DedupRatio, ns.OrigBytes, ns.WireBytes)
	}
	t.Logf("EDG2 6-turn dedup verified: ratio=%.2fx orig=%d wire=%d missing=%d", ns.DedupRatio, ns.OrigBytes, ns.WireBytes, ns.EDG2Missing)

	// 3. WebSocket 101 full-duplex through real Caddy -> edge -> lan -> upstream.
	{
		tlsConn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", httpsPort), &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true, //nolint:gosec // local test cert
			ServerName:         "ws.example.com",
			NextProtos:         []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("ws tls dial: %v", err)
		}
		defer tlsConn.Close()
		_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))

		wsKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
		hs := "GET /ws HTTP/1.1\r\n" +
			"Host: ws.example.com\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Key: " + wsKey + "\r\n" +
			"Sec-WebSocket-Version: 13\r\n\r\n"
		if _, err := io.WriteString(tlsConn, hs); err != nil {
			t.Fatalf("ws write handshake: %v", err)
		}
		br := bufio.NewReader(tlsConn)
		statusLine, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("ws read status line: %v", err)
		}
		if !strings.Contains(statusLine, "101") {
			t.Fatalf("ws handshake status = %q, want 101", strings.TrimSpace(statusLine))
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("ws read header: %v", err)
			}
			if line == "\r\n" {
				break
			}
		}

		for i := 0; i < 5; i++ {
			msg := fmt.Sprintf("hello-ws-frame-%d", i)
			if err := writeWSFrame(tlsConn, 0x1, []byte(msg), true); err != nil {
				t.Fatalf("ws write frame %d: %v", i, err)
			}
			op, payload, err := readWSFrame(br)
			if err != nil {
				t.Fatalf("ws read frame %d: %v", i, err)
			}
			if op != 0x1 || string(payload) != "echo:"+msg {
				t.Fatalf("ws frame %d mismatch: op=%d payload=%q, want %q", i, op, string(payload), "echo:"+msg)
			}
		}
		_ = writeWSFrame(tlsConn, 0x8, nil, true)
	}

	// 4. Concurrent 4 MiB uploads without corruption.
	{
		const uploadSize = 4 << 20
		var wg sync.WaitGroup
		errCh := make(chan error, 3)
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				buf := make([]byte, uploadSize)
				_, _ = rand.Read(buf)
				want := sha256.Sum256(buf)
				req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("https://ws.example.com:%d/echo", httpsPort), bytes.NewReader(buf))
				req.Header.Set("Content-Type", "application/octet-stream")
				resp, err := client.Do(req)
				if err != nil {
					errCh <- fmt.Errorf("upload %d: %w", idx, err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("upload %d: status=%d", idx, resp.StatusCode)
					return
				}
				if got := resp.Header.Get("X-Body-SHA256"); got != hex.EncodeToString(want[:]) {
					errCh <- fmt.Errorf("upload %d: sha256 mismatch got=%s want=%s", idx, got, hex.EncodeToString(want[:]))
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
	}
}

func TestCaddyRealE2E_ZeroDowntimeDisruptions(t *testing.T) {
	caddyBin := requireCaddy(t)
	efBin := getEdgeFabricBinary(t)

	dir := shortTempDir(t, "ef-e2e-2-*")
	certPath, keyPath := writeSelfSignedCert(t, dir)
	hmacKey := writeKeyFile(t, dir, "keys.yaml", "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")

	upstream := startMockUpstream(t)

	frontSock := filepath.Join(dir, "front.sock")
	tunnelSock := filepath.Join(dir, "tunnel.sock")
	edgeAdminSock := filepath.Join(dir, "edge-admin.sock")
	lanAdminSock := filepath.Join(dir, "lan-admin.sock")
	lanHandoffSock := filepath.Join(dir, "lan-handoff.sock")

	routesPath := filepath.Join(dir, "routes.yaml")
	initialRoutes := fmt.Sprintf(`routes:
  - host: api.example.com
    upstream: %s
    dedup: edg2
    sse_coalesce_ms: 0
  - host: drop.example.com
    upstream: %s
    dedup: off
`, upstream.URL, upstream.URL)
	if err := os.WriteFile(routesPath, []byte(initialRoutes), 0o600); err != nil {
		t.Fatalf("write routes.yaml: %v", err)
	}

	adminPort := freeTCPPort(t)
	httpsPort := freeTCPPort(t)
	caddyfilePath := filepath.Join(dir, "Caddyfile")
	writeCaddyfile(t, caddyfilePath, adminPort, httpsPort, certPath, keyPath, frontSock, tunnelSock, "gen-1")

	edgeProc := startManagedProc(t, "edge", efBin, "edge",
		"-front-listen", "unix://"+frontSock,
		"-tunnel-listen", "unix://"+tunnelSock,
		"-key-file", hmacKey,
		"-admin-sock", edgeAdminSock,
	)
	waitForAdminOK(t, edgeAdminSock, "/healthz", 10*time.Second)

	caddyProc := startManagedProc(t, "caddy", caddyBin, "run", "--config", caddyfilePath, "--adapter", "caddyfile")
	waitForTCP(t, fmt.Sprintf("127.0.0.1:%d", httpsPort), 10*time.Second)

	lan1Proc := startManagedProc(t, "lan1", efBin, "lan",
		"-node-id", "lan-e2e-2",
		"-routes", routesPath,
		"-tunnel-url", fmt.Sprintf("https://127.0.0.1:%d/api/v1/_sync/carrier", httpsPort),
		"-key-file", hmacKey,
		"-carriers", "2",
		"-admin-sock", lanAdminSock,
		"-handoff-sock", lanHandoffSock,
		"-insecure-skip-verify",
	)
	waitForAdminOK(t, edgeAdminSock, "/readyz?host=api.example.com", 15*time.Second)

	client := newTLSClient(httpsPort)

	// Warm up EDG2 cache before disruptions so both edge Known and lan DecoderState are hot.
	baseHist := makeBaseHistory(40 * 1024)
	for turn := 1; turn <= 2; turn++ {
		payload := buildConversationPayload(baseHist, turn)
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("https://api.example.com:%d/echo", httpsPort), bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("warmup turn %d: %v", turn, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("warmup turn %d status=%d", turn, resp.StatusCode)
		}
	}

	// Start long SSE stream (~8s: 80 events every 100ms) that MUST survive all 4 hot disruptions.
	const totalEvents = 80
	sseStarted := make(chan struct{})
	sseDone := make(chan error, 1)
	go func() {
		sseClient := newTLSClient(httpsPort)
		sseClient.Timeout = 45 * time.Second
		resp, err := sseClient.Get(fmt.Sprintf("https://api.example.com:%d/sse?count=%d&interval_ms=100", httpsPort, totalEvents))
		if err != nil {
			sseDone <- fmt.Errorf("sse GET failed: %w", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			sseDone <- fmt.Errorf("sse status = %d, want 200", resp.StatusCode)
			return
		}
		scanner := bufio.NewScanner(resp.Body)
		got := 0
		signaled := false
		for scanner.Scan() {
			line := scanner.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			want := fmt.Sprintf("data: event-%d", got)
			if line != want {
				sseDone <- fmt.Errorf("sse event mismatch at %d: got %q want %q", got, line, want)
				return
			}
			got++
			if !signaled && got >= 3 {
				signaled = true
				close(sseStarted)
			}
		}
		if err := scanner.Err(); err != nil {
			sseDone <- fmt.Errorf("sse scanner error after %d events: %w", got, err)
			return
		}
		if got != totalEvents {
			sseDone <- fmt.Errorf("sse received %d/%d events", got, totalEvents)
			return
		}
		sseDone <- nil
	}()

	select {
	case <-sseStarted:
	case err := <-sseDone:
		t.Fatalf("SSE failed before disruptions started: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for SSE to start streaming")
	}

	// Disruption (a): caddy reload
	writeCaddyfile(t, caddyfilePath, adminPort, httpsPort, certPath, keyPath, frontSock, tunnelSock, "gen-2-reloaded")
	reloadCmd := exec.Command(caddyBin, "reload", "--config", caddyfilePath, "--adapter", "caddyfile", "--address", fmt.Sprintf("127.0.0.1:%d", adminPort))
	if out, err := reloadCmd.CombinedOutput(); err != nil {
		t.Fatalf("caddy reload failed: %v\n%s\ncaddy logs:\n%s", err, string(out), caddyProc.Logs())
	}
	t.Log("Disruption (a) caddy reload succeeded")

	// Disruption (b): SIGHUP lan to add new.example.com and remove drop.example.com
	updatedRoutes := fmt.Sprintf(`routes:
  - host: api.example.com
    upstream: %s
    dedup: edg2
    sse_coalesce_ms: 0
  - host: new.example.com
    upstream: %s
    dedup: off
`, upstream.URL, upstream.URL)
	if err := os.WriteFile(routesPath, []byte(updatedRoutes), 0o600); err != nil {
		t.Fatalf("update routes.yaml: %v", err)
	}
	if err := lan1Proc.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("SIGHUP lan1: %v", err)
	}
	waitForAdminOK(t, edgeAdminSock, "/readyz?host=new.example.com", 10*time.Second)
	{
		resp, err := client.Get(fmt.Sprintf("https://new.example.com:%d/hello", httpsPort))
		if err != nil {
			t.Fatalf("GET new.example.com failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET new.example.com status = %d, want 200", resp.StatusCode)
		}
		resp2, err := client.Get(fmt.Sprintf("https://drop.example.com:%d/hello", httpsPort))
		if err != nil {
			t.Fatalf("GET drop.example.com failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp2.Body)
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusNotFound {
			t.Fatalf("GET drop.example.com status = %d, want 404", resp2.StatusCode)
		}
	}
	t.Log("Disruption (b) SIGHUP lan route hot-reload succeeded")

	// Disruption (c): SIGUSR2 edge for L3a seamless upgrade (FD inheritance + hot state pipe)
	frontInodeBefore := fileInode(t, frontSock)
	adminInodeBefore := fileInode(t, edgeAdminSock)
	if err := edgeProc.cmd.Process.Signal(syscall.SIGUSR2); err != nil {
		t.Fatalf("SIGUSR2 edge: %v", err)
	}
	waitForCondition(t, 15*time.Second, "new edge child binds fresh admin.sock", func() bool {
		info, err := os.Stat(edgeAdminSock)
		if err != nil {
			return false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		return ok && st.Ino != adminInodeBefore
	})
	waitForAdminOK(t, edgeAdminSock, "/healthz", 10*time.Second)
	frontInodeAfter := fileInode(t, frontSock)
	if frontInodeAfter != frontInodeBefore {
		t.Fatalf("front.sock inode changed across SIGUSR2: before=%d after=%d", frontInodeBefore, frontInodeAfter)
	}
	// Verify hot Known index AND RouteRegistry were transferred into the new edge process.
	stAfterUpgrade := fetchEdgeStats(t, edgeAdminSock)
	if ns, ok := stAfterUpgrade.Nodes["lan-e2e-2"]; !ok || ns.KnownEntries == 0 {
		t.Fatalf("expected hot Known entries preserved after SIGUSR2, got: %+v", stAfterUpgrade.Nodes)
	}
	if stAfterUpgrade.Routes < 2 {
		t.Fatalf("expected RouteRegistry preserved across SIGUSR2 (>=2 routes), got %d", stAfterUpgrade.Routes)
	}
	t.Log("Disruption (c) SIGUSR2 edge L3a seamless upgrade succeeded (front.sock inode preserved, Known index & routes hot)")

	// Disruption (d): start lan2 with the EXACT SAME admin_sock & handoff_sock paths
	// via -handoff-from lanHandoffSock after lan1 already ran SIGHUP (RouteGen >= 2).
	lan1StatsBefore := fetchLanStats(t, lanAdminSock)
	if lan1StatsBefore.RouteGen < 2 {
		t.Fatalf("expected lan1 RouteGen >= 2 after SIGHUP, got %d", lan1StatsBefore.RouteGen)
	}
	lanAdminInodeBefore := fileInode(t, lanAdminSock)
	lanHandoffInodeBefore := fileInode(t, lanHandoffSock)

	lan2Proc := startManagedProc(t, "lan2", efBin, "lan",
		"-node-id", "lan-e2e-2",
		"-routes", routesPath,
		"-tunnel-url", fmt.Sprintf("https://127.0.0.1:%d/api/v1/_sync/carrier", httpsPort),
		"-key-file", hmacKey,
		"-carriers", "2",
		"-admin-sock", lanAdminSock,
		"-handoff-sock", lanHandoffSock,
		"-handoff-from", lanHandoffSock,
		"-insecure-skip-verify",
	)
	_ = lan2Proc
	// Wait until lan2 takes over the exact same admin_sock & handoff_sock paths:
	// observe lanAdminSock reporting lan2's incremented InstanceGen (avoids Linux inode reuse false negatives).
	deadline := time.Now().Add(15 * time.Second)
	lan2Ready := false
	for time.Now().Before(deadline) {
		clientAdm := newUnixHTTPClient(lanAdminSock)
		resp, err := clientAdm.Get("http://unix/stats")
		if err == nil {
			var st lanStatsResp
			decErr := json.NewDecoder(resp.Body).Decode(&st)
			resp.Body.Close()
			if decErr == nil && st.InstanceGen == lan1StatsBefore.InstanceGen+1 && !st.Draining {
				if _, hErr := os.Stat(lanHandoffSock); hErr == nil {
					lan2Ready = true
					break
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !lan2Ready {
		t.Fatalf("timed out waiting for lan2 to take over same admin_sock & handoff_sock\nlan1 logs:\n%s\nlan2 logs:\n%s\nedge logs:\n%s",
			lan1Proc.Logs(), lan2Proc.Logs(), edgeProc.Logs())
	}
	_ = lanAdminInodeBefore
	_ = lanHandoffInodeBefore
	waitForAdminOK(t, lanAdminSock, "/healthz", 15*time.Second)
	waitForAdminOK(t, edgeAdminSock, "/readyz?host=api.example.com", 15*time.Second)

	lan2Stats := fetchLanStats(t, lanAdminSock)
	if lan2Stats.BaseEpoch != lan1StatsBefore.BaseEpoch || lan2Stats.InstanceGen != lan1StatsBefore.InstanceGen+1 {
		t.Fatalf("L3b handoff identity mismatch: lan1=(%s,%d) lan2=(%s,%d)",
			lan1StatsBefore.BaseEpoch, lan1StatsBefore.InstanceGen,
			lan2Stats.BaseEpoch, lan2Stats.InstanceGen)
	}
	if lan2Stats.RouteGen < lan1StatsBefore.RouteGen {
		t.Fatalf("L3b handoff did not preserve route_gen: lan1=%d lan2=%d", lan1StatsBefore.RouteGen, lan2Stats.RouteGen)
	}
	// Wait for new edge to observe lan2's InstanceGen and finish draining any old lan1 idle carrier.
	waitForCondition(t, 10*time.Second, "edge observes lan2 instance_gen", func() bool {
		st := fetchEdgeStats(t, edgeAdminSock)
		ns, ok := st.Nodes["lan-e2e-2"]
		return ok && ns.InstanceGen == lan2Stats.InstanceGen && ns.Carriers >= 1
	})
	time.Sleep(150 * time.Millisecond)

	// Verify lan2 ROUTE_SYNC after prior SIGHUP works by adding chat.example.com via SIGHUP on lan2.
	postHandoffRoutes := fmt.Sprintf(`routes:
  - host: api.example.com
    upstream: %s
    dedup: edg2
    sse_coalesce_ms: 0
  - host: new.example.com
    upstream: %s
    dedup: off
  - host: chat.example.com
    upstream: %s
    dedup: off
`, upstream.URL, upstream.URL, upstream.URL)
	if err := os.WriteFile(routesPath, []byte(postHandoffRoutes), 0o600); err != nil {
		t.Fatalf("update routes.yaml for lan2: %v", err)
	}
	if err := lan2Proc.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("SIGHUP lan2: %v", err)
	}
	waitForAdminOK(t, edgeAdminSock, "/readyz?host=chat.example.com", 10*time.Second)

	// Send multi-turn EDG2 requests through new edge + new lan2; assert 0 EDG2Missing!
	for turn := 3; turn <= 5; turn++ {
		payload := buildConversationPayload(baseHist, turn)
		wantSum := sha256.Sum256(payload)
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("https://api.example.com:%d/echo", httpsPort), bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("post-handoff turn %d failed: %v", turn, err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("post-handoff turn %d status=%d body=%q\nedge stats=%+v\nlan1 logs:\n%s\nlan2 logs:\n%s\nedge logs:\n%s",
				turn, resp.StatusCode, string(bodyBytes), fetchEdgeStats(t, edgeAdminSock), lan1Proc.Logs(), lan2Proc.Logs(), edgeProc.Logs())
		}
		if got := resp.Header.Get("X-Body-SHA256"); got != hex.EncodeToString(wantSum[:]) {
			t.Fatalf("post-handoff turn %d sha256 mismatch", turn)
		}
	}
	lan2StatsAfter := fetchLanStats(t, lanAdminSock)
	if lan2StatsAfter.EDG2Missing != 0 {
		t.Fatalf("expected 0 EDG2Missing after L3b handoff, got %d", lan2StatsAfter.EDG2Missing)
	}
	t.Log("Disruption (d) L3b UDS SO_PEERCRED same-sock handoff succeeded with 0 EDG2Missing & post-SIGHUP ROUTE_SYNC")

	// Hard assertion: long SSE across all 4 disruptions completes 100% with 0 drops.
	select {
	case err := <-sseDone:
		if err != nil {
			t.Fatalf("long SSE failed during disruptions: %v\nedge logs:\n%s\nlan1 logs:\n%s", err, edgeProc.Logs(), lan1Proc.Logs())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("timed out waiting for long SSE to complete")
	}

	// Verify old lan1 exits cleanly after draining the long SSE stream.
	select {
	case err := <-lan1Proc.done:
		if err != nil {
			t.Fatalf("old lan1 exited with error after drain: %v\nlogs:\n%s", err, lan1Proc.Logs())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("old lan1 did not exit after L3b handoff drain\nlogs:\n%s", lan1Proc.Logs())
	}
	t.Log("All 4 zero-downtime disruptions verified: 100% SSE events, old lan1 exited cleanly")
}

func TestCaddyRealE2E_MultiEgressLoadBalancingAndFailover(t *testing.T) {
	caddyBin := requireCaddy(t)
	efBin := getEdgeFabricBinary(t)

	dir := shortTempDir(t, "ef-e2e-3-*")
	certPath, keyPath := writeSelfSignedCert(t, dir)
	hmacKey := writeKeyFile(t, dir, "keys.yaml", "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")

	upstream := startMockUpstream(t)

	// Egress A sockets & ports
	frontSockA := filepath.Join(dir, "front-a.sock")
	tunnelSockA := filepath.Join(dir, "tunnel-a.sock")
	adminSockA := filepath.Join(dir, "admin-a.sock")
	caddyAdminPortA := freeTCPPort(t)
	httpsPortA := freeTCPPort(t)
	caddyfileA := filepath.Join(dir, "Caddyfile.a")
	writeCaddyfile(t, caddyfileA, caddyAdminPortA, httpsPortA, certPath, keyPath, frontSockA, tunnelSockA, "egress-a")

	// Egress B sockets & ports
	frontSockB := filepath.Join(dir, "front-b.sock")
	tunnelSockB := filepath.Join(dir, "tunnel-b.sock")
	adminSockB := filepath.Join(dir, "admin-b.sock")
	caddyAdminPortB := freeTCPPort(t)
	httpsPortB := freeTCPPort(t)
	caddyfileB := filepath.Join(dir, "Caddyfile.b")
	writeCaddyfile(t, caddyfileB, caddyAdminPortB, httpsPortB, certPath, keyPath, frontSockB, tunnelSockB, "egress-b")

	// Routes & dual-egress lan.yaml
	routesPath := filepath.Join(dir, "routes.yaml")
	routesYAML := fmt.Sprintf(`routes:
  - host: api.example.com
    upstream: %s
    dedup: edg2
    sse_coalesce_ms: 0
`, upstream.URL)
	if err := os.WriteFile(routesPath, []byte(routesYAML), 0o600); err != nil {
		t.Fatalf("write routes.yaml: %v", err)
	}

	lanAdminSock := filepath.Join(dir, "lan-admin.sock")
	lanConfigPath := filepath.Join(dir, "lan.yaml")
	lanYAML := fmt.Sprintf(`node_id: lan-dual-e2e
routes: %s
key_file: %s
admin_sock: %s
insecure_skip_verify: true
egresses:
  - name: egress-a
    tunnel_url: https://127.0.0.1:%d/api/v1/_sync/carrier
    carriers: 2
  - name: egress-b
    tunnel_url: https://127.0.0.1:%d/api/v1/_sync/carrier
    carriers: 2
`, routesPath, hmacKey, lanAdminSock, httpsPortA, httpsPortB)
	if err := os.WriteFile(lanConfigPath, []byte(lanYAML), 0o600); err != nil {
		t.Fatalf("write lan.yaml: %v", err)
	}

	edgeA := startManagedProc(t, "edge-a", efBin, "edge",
		"-front-listen", "unix://"+frontSockA,
		"-tunnel-listen", "unix://"+tunnelSockA,
		"-key-file", hmacKey,
		"-admin-sock", adminSockA,
		"-expose-readyz-on-front",
	)
	edgeB := startManagedProc(t, "edge-b", efBin, "edge",
		"-front-listen", "unix://"+frontSockB,
		"-tunnel-listen", "unix://"+tunnelSockB,
		"-key-file", hmacKey,
		"-admin-sock", adminSockB,
		"-expose-readyz-on-front",
	)
	waitForAdminOK(t, adminSockA, "/healthz", 10*time.Second)
	waitForAdminOK(t, adminSockB, "/healthz", 10*time.Second)

	caddyA := startManagedProc(t, "caddy-a", caddyBin, "run", "--config", caddyfileA, "--adapter", "caddyfile")
	caddyB := startManagedProc(t, "caddy-b", caddyBin, "run", "--config", caddyfileB, "--adapter", "caddyfile")
	waitForTCP(t, fmt.Sprintf("127.0.0.1:%d", httpsPortA), 10*time.Second)
	waitForTCP(t, fmt.Sprintf("127.0.0.1:%d", httpsPortB), 10*time.Second)

	lanProc := startManagedProc(t, "lan", efBin, "lan", "-config", lanConfigPath)

	clientA := newTLSClient(httpsPortA)
	clientB := newTLSClient(httpsPortB)

	// 1. Both egresses report 200 OK on /readyz?host=api.example.com via real Caddy.
	waitForCondition(t, 15*time.Second, "edge-a front /readyz == 200", func() bool {
		resp, err := clientA.Get(fmt.Sprintf("https://127.0.0.1:%d/readyz?host=api.example.com", httpsPortA))
		if err != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	waitForCondition(t, 15*time.Second, "edge-b front /readyz == 200", func() bool {
		resp, err := clientB.Get(fmt.Sprintf("https://127.0.0.1:%d/readyz?host=api.example.com", httpsPortB))
		if err != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})

	// 2. Both egresses serve multi-turn requests sharing the single LAN DecoderState.
	baseHist := makeBaseHistory(32 * 1024)
	for turn := 1; turn <= 4; turn++ {
		payload := buildConversationPayload(baseHist, turn)
		wantSum := sha256.Sum256(payload)
		c, port := clientA, httpsPortA
		if turn%2 == 0 {
			c, port = clientB, httpsPortB
		}
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("https://api.example.com:%d/echo", port), bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("dual-egress turn %d failed: %v\n--- edgeA ---\n%s\n--- edgeB ---\n%s\n--- caddyA ---\n%s\n--- caddyB ---\n%s\n--- lan ---\n%s",
				turn, err, edgeA.Logs(), edgeB.Logs(), caddyA.Logs(), caddyB.Logs(), lanProc.Logs())
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("dual-egress turn %d status=%d", turn, resp.StatusCode)
		}
		if got := resp.Header.Get("X-Body-SHA256"); got != hex.EncodeToString(wantSum[:]) {
			t.Fatalf("dual-egress turn %d sha256 mismatch", turn)
		}
	}

	// 3. Start long SSE on edge-b, then SIGKILL edge-a mid-stream; edge-b MUST finish 100%.
	const totalEvents = 35
	sseStarted := make(chan struct{})
	sseDone := make(chan error, 1)
	go func() {
		sseClient := newTLSClient(httpsPortB)
		sseClient.Timeout = 30 * time.Second
		resp, err := sseClient.Get(fmt.Sprintf("https://api.example.com:%d/sse?count=%d&interval_ms=80", httpsPortB, totalEvents))
		if err != nil {
			sseDone <- fmt.Errorf("edge-b sse GET failed: %w", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			sseDone <- fmt.Errorf("edge-b sse status=%d", resp.StatusCode)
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
			want := fmt.Sprintf("data: event-%d", got)
			if line != want {
				sseDone <- fmt.Errorf("edge-b sse mismatch at %d: got %q want %q", got, line, want)
				return
			}
			got++
			if !signaled && got >= 3 {
				signaled = true
				close(sseStarted)
			}
		}
		if err := sc.Err(); err != nil {
			sseDone <- fmt.Errorf("edge-b sse scanner err: %w", err)
			return
		}
		if got != totalEvents {
			sseDone <- fmt.Errorf("edge-b sse got %d/%d events", got, totalEvents)
			return
		}
		sseDone <- nil
	}()

	select {
	case <-sseStarted:
	case err := <-sseDone:
		t.Fatalf("edge-b SSE failed early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for edge-b SSE to start")
	}

	// SIGKILL edge-a hard!
	if err := syscall.Kill(-edgeA.cmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL edge-a: %v", err)
	}
	<-edgeA.done
	t.Log("SIGKILL edge-a complete; verifying edge-b zero interruption and failover traffic")

	// Immediately send failover requests through edge-b while SSE is still running.
	for turn := 5; turn <= 8; turn++ {
		payload := buildConversationPayload(baseHist, turn)
		wantSum := sha256.Sum256(payload)
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("https://api.example.com:%d/echo", httpsPortB), bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		resp, err := clientB.Do(req)
		if err != nil {
			t.Fatalf("failover turn %d on edge-b failed: %v\nedge-b logs:\n%s", turn, err, edgeB.Logs())
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("failover turn %d status=%d", turn, resp.StatusCode)
		}
		if got := resp.Header.Get("X-Body-SHA256"); got != hex.EncodeToString(wantSum[:]) {
			t.Fatalf("failover turn %d sha256 mismatch", turn)
		}
	}

	select {
	case err := <-sseDone:
		if err != nil {
			t.Fatalf("edge-b long SSE interrupted by edge-a SIGKILL: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("timed out waiting for edge-b SSE")
	}
}
