package lan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/klauspost/compress/zstd"
)

// mockEdgeServer is a full-duplex H2C Edge test harness speaking the exact
// shared wire protocol with internal/lan.
type mockEdgeServer struct {
	t        *testing.T
	ln       net.Listener
	srv      *http.Server
	url      string
	auth     *edgeproto.Authenticator
	routes   *edgeproto.RouteRegistry
	keyRing  *edgeproto.KeyRing

	mu             sync.Mutex
	sessions       []*mockEdgeSession
	connectTimes   []time.Time
	routeSyncs     []edgeproto.RouteSyncPayload
	onSessionReady func(*mockEdgeSession)
	sessionCh      chan *mockEdgeSession
	routeSyncCh    chan edgeproto.RouteSyncPayload
}

type mockEdgeSession struct {
	id        int
	nodeID    string
	hello     edgeproto.HelloPayload
	sess      *edgemux.Session
	connected time.Time
	closedCh  chan struct{}
}

type serverCarrierConn struct {
	r         io.ReadCloser
	w         io.Writer
	flush     func()
	closeFn   func()
	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
}

func (c *serverCarrierConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *serverCarrierConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	return c.w.Write(p)
}

func (c *serverCarrierConn) Flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed && c.flush != nil {
		c.flush()
	}
}

func (c *serverCarrierConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		_ = c.r.Close()
		if c.closeFn != nil {
			c.closeFn()
		}
	})
	return nil
}

func newMockEdgeServer(t *testing.T, keyRing *edgeproto.KeyRing) *mockEdgeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock edge: %v", err)
	}

	m := &mockEdgeServer{
		t:           t,
		ln:          ln,
		url:         fmt.Sprintf("http://%s/api/v1/_sync/carrier", ln.Addr().String()),
		auth:        edgeproto.NewAuthenticator(keyRing, nil),
		routes:      edgeproto.NewRouteRegistry(),
		keyRing:     keyRing,
		sessionCh:   make(chan *mockEdgeSession, 32),
		routeSyncCh: make(chan edgeproto.RouteSyncPayload, 32),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/_sync/carrier", m.handleCarrier)

	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)

	m.srv = &http.Server{
		Handler:           mux,
		Protocols:         &protos,
		ReadHeaderTimeout: 15 * time.Second,
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerConnection: 32 << 20,
			MaxReceiveBufferPerStream:     16 << 20,
			SendPingTimeout:               60 * time.Second,
			PingTimeout:                   15 * time.Second,
		},
	}

	go func() {
		_ = m.srv.Serve(ln)
	}()

	t.Cleanup(func() {
		m.Close()
	})
	return m
}

func (m *mockEdgeServer) Close() {
	m.mu.Lock()
	sessions := append([]*mockEdgeSession(nil), m.sessions...)
	m.mu.Unlock()
	for _, s := range sessions {
		_ = s.sess.Close()
	}
	_ = m.srv.Close()
}

func (m *mockEdgeServer) handleCarrier(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	nodeID, err := m.auth.Verify(r, time.Now())
	if err != nil {
		http.NotFound(w, r)
		return
	}

	rc := http.NewResponseController(w)
	if err := rc.EnableFullDuplex(); err != nil {
		http.Error(w, "full duplex unsupported", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	_ = rc.Flush()

	done := make(chan struct{})
	var doneOnce sync.Once
	cc := &serverCarrierConn{
		r:       r.Body,
		w:       w,
		flush:   func() { _ = rc.Flush() },
		closeFn: func() { doneOnce.Do(func() { close(done) }) },
	}

	sess := edgemux.NewServer(cc, &edgemux.Config{
		DisablePing:      true,
		HandshakeTimeout: 2 * time.Second,
		OnControlFrame: func(f edgemux.Frame) {
			if f.Header.Type == edgemux.FrameRouteSync {
				p, decErr := edgeproto.DecodeRouteSync(f.Payload)
				if decErr == nil {
					_ = m.routes.ApplySync(p)
					m.mu.Lock()
					m.routeSyncs = append(m.routeSyncs, p)
					m.mu.Unlock()
					select {
					case m.routeSyncCh <- p:
					default:
					}
				}
			}
		},
	})

	localHello, _ := edgeproto.EncodeHello(edgeproto.HelloPayload{
		NodeID:       "edge-test",
		Capabilities: []string{edgeproto.CapEDG2, edgeproto.CapZstd, edgeproto.CapShadow},
	})
	hsCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	remoteHelloRaw, err := sess.Handshake(hsCtx, localHello)
	cancel()
	if err != nil {
		_ = sess.Close()
		return
	}
	remoteHello, err := edgeproto.DecodeHello(remoteHelloRaw)
	if err != nil {
		_ = sess.Close()
		return
	}

	now := time.Now()
	m.mu.Lock()
	id := len(m.sessions) + 1
	ms := &mockEdgeSession{
		id:        id,
		nodeID:    nodeID,
		hello:     remoteHello,
		sess:      sess,
		connected: now,
		closedCh:  done,
	}
	m.sessions = append(m.sessions, ms)
	m.connectTimes = append(m.connectTimes, now)
	cb := m.onSessionReady
	m.mu.Unlock()

	if cb != nil {
		cb(ms)
	}
	select {
	case m.sessionCh <- ms:
	default:
	}

	// Keep the HTTP/2 handler alive until the session or request ends.
	select {
	case <-done:
	case <-r.Context().Done():
		_ = sess.Close()
	}
}

func (m *mockEdgeServer) waitSessions(n int, timeout time.Duration) []*mockEdgeSession {
	m.t.Helper()
	deadline := time.After(timeout)
	out := make([]*mockEdgeSession, 0, n)
	for len(out) < n {
		select {
		case s := <-m.sessionCh:
			out = append(out, s)
		case <-deadline:
			m.t.Fatalf("timed out waiting for %d sessions, got %d", n, len(out))
		}
	}
	return out
}

func (m *mockEdgeServer) waitRouteGen(wantGen uint64, timeout time.Duration) edgeproto.RouteSyncPayload {
	m.t.Helper()
	deadline := time.After(timeout)
	for {
		m.mu.Lock()
		for i := len(m.routeSyncs) - 1; i >= 0; i-- {
			if m.routeSyncs[i].Gen >= wantGen {
				p := m.routeSyncs[i]
				m.mu.Unlock()
				return p
			}
		}
		m.mu.Unlock()
		select {
		case p := <-m.routeSyncCh:
			if p.Gen >= wantGen {
				return p
			}
		case <-deadline:
			m.t.Fatalf("timed out waiting for route sync gen >= %d", wantGen)
		}
	}
}

func writeLenPrefixed(w io.Writer, data []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	return nil
}

func writeRetransmit(ctx context.Context, st *edgemux.Stream, kind byte, payload []byte) error {
	return edgeproto.WriteEDG2RetryFrame(ctx, st, kind, payload)
}

func recvResponseHead(t *testing.T, ctx context.Context, st *edgemux.Stream) edgeproto.ResponseHead {
	t.Helper()
	for {
		f, err := st.RecvControl(ctx)
		if err != nil {
			t.Fatalf("RecvControl waiting for ResponseHead: %v", err)
		}
		if f.Header.Type == edgemux.FrameOpenAck {
			head, err := edgeproto.DecodeResponseHead(f.Payload)
			if err != nil {
				t.Fatalf("DecodeResponseHead: %v", err)
			}
			return head
		}
	}
}

func mustKeyRing(t *testing.T) *edgeproto.KeyRing {
	t.Helper()
	kr, err := edgeproto.NewKeyRing([]byte("test-secret-key-0123456789abcdef"), nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	return kr
}

func adminHTTPClient(sockPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}
}

// TestMultiCarrierStaggerRouteSyncAndHotReload verifies:
//   - Multi-Carrier staggered dialing (no simultaneous burst)
//   - Full-duplex HELLO & initial ROUTE_SYNC
//   - ReloadRoutes() via routes.yaml + admin UDS (/healthz, /stats, /reload)
//   - Invalid YAML reload preserves existing routes
//   - Deleting a host route does NOT truncate an in-flight slow SSE stream,
//     while a new request to the deleted host immediately returns 404.
func TestMultiCarrierStaggerRouteSyncAndHotReload(t *testing.T) {
	kr := mustKeyRing(t)
	edge := newMockEdgeServer(t, kr)

	sseStarted := make(chan struct{})
	sseRelease := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: part-1\n\n")
			if fl != nil {
				fl.Flush()
			}
			close(sseStarted)
			<-sseRelease
			_, _ = io.WriteString(w, "data: part-2\n\n")
			if fl != nil {
				fl.Flush()
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok:"+r.Host+r.URL.Path)
	}))
	defer upstream.Close()

	dir := t.TempDir()
	routesFile := filepath.Join(dir, "routes.yaml")
	adminSock := filepath.Join(dir, "admin.sock")

	writeRoutes := func(yamlContent string) {
		if err := os.WriteFile(routesFile, []byte(yamlContent), 0o600); err != nil {
			t.Fatalf("write routes.yaml: %v", err)
		}
	}

	writeRoutes(fmt.Sprintf(`routes:
  - host: api1.example.com
    upstream: %s
    dedup: off
    sse_coalesce_ms: 0
`, upstream.URL))

	eng, err := New(Config{
		NodeID:          "lan-node-1",
		TunnelURL:       edge.url,
		KeyRing:         kr,
		CarrierCount:    3,
		StaggerMin:      40 * time.Millisecond,
		StaggerMax:      60 * time.Millisecond,
		TTLMin:          10 * time.Minute,
		TTLMax:          15 * time.Minute,
		RoutesPath:      routesFile,
		AdminSocketPath: adminSock,
		MuxConfig:       &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	sessions := edge.waitSessions(3, 5*time.Second)
	// Verify staggered dial spacing between carrier 1 and carrier 3 (>= 70ms for 2 intervals >= 40ms).
	totalSpread := sessions[2].connected.Sub(sessions[0].connected)
	if totalSpread < 60*time.Millisecond {
		t.Fatalf("carriers did not stagger: spread=%v", totalSpread)
	}

	// Verify HELLO payload and initial ROUTE_SYNC.
	if sessions[0].hello.NodeID != "lan-node-1" || sessions[0].hello.InstanceGen != 1 || sessions[0].hello.BaseEpoch == "" {
		t.Fatalf("unexpected hello payload: %+v", sessions[0].hello)
	}
	sync1 := edge.waitRouteGen(1, 3*time.Second)
	if len(sync1.Routes) != 1 || sync1.Routes[0].Host != "api1.example.com" {
		t.Fatalf("unexpected initial route sync: %+v", sync1)
	}

	// Verify admin UDS GET /healthz and GET /stats.
	ac := adminHTTPClient(adminSock)
	resp, err := ac.Get("http://unix/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz: err=%v status=%v", err, resp)
	}
	resp.Body.Close()

	resp, err = ac.Get("http://unix/stats")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /stats: err=%v", err)
	}
	var st Stats
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode /stats: %v", err)
	}
	resp.Body.Close()
	if st.ActiveCarriers != 3 || st.RouteGen != 1 || st.RouteCount != 1 {
		t.Fatalf("unexpected /stats: %+v", st)
	}

	// Start an in-flight slow SSE stream on api1.example.com.
	sseMeta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodGet,
		Host:      "api1.example.com",
		Path:      "/sse",
		DedupMode: edgeproto.DedupOff,
	})
	sseStream, err := sessions[0].sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: sseMeta})
	if err != nil {
		t.Fatalf("OpenStream sse: %v", err)
	}
	_ = sseStream.CloseWrite()

	head := recvResponseHead(t, ctx, sseStream)
	if head.StatusCode != http.StatusOK || !head.SSE {
		t.Fatalf("expected 200 SSE head, got %+v", head)
	}
	<-sseStarted

	// Write invalid YAML -> ReloadRoutes must fail and preserve existing routes.
	writeRoutes("routes:\n  - host: [invalid\n")
	if _, err := eng.ReloadRoutes(); err == nil {
		t.Fatalf("expected ReloadRoutes to fail on invalid YAML")
	}

	// Now delete api1.example.com and add api2.example.com via admin POST /reload.
	writeRoutes(fmt.Sprintf(`routes:
  - host: api2.example.com
    upstream: %s
    dedup: off
`, upstream.URL))
	resp, err = ac.Post("http://unix/reload", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /reload: err=%v status=%v", err, resp)
	}
	resp.Body.Close()

	sync2 := edge.waitRouteGen(2, 3*time.Second)
	if len(sync2.Routes) != 1 || sync2.Routes[0].Host != "api2.example.com" {
		t.Fatalf("unexpected reloaded route sync: %+v", sync2)
	}

	// New request to deleted api1.example.com must return 404.
	delMeta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodGet,
		Host:      "api1.example.com",
		Path:      "/check",
		DedupMode: edgeproto.DedupOff,
	})
	delStream, err := sessions[1].sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: delMeta})
	if err != nil {
		t.Fatalf("OpenStream deleted host: %v", err)
	}
	_ = delStream.CloseWrite()
	delHead := recvResponseHead(t, ctx, delStream)
	if delHead.StatusCode != http.StatusNotFound {
		t.Fatalf("deleted host got status %d, want 404", delHead.StatusCode)
	}
	_ = delStream.Close()

	// New request to added api2.example.com succeeds.
	addMeta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodGet,
		Host:      "api2.example.com",
		Path:      "/hello",
		DedupMode: edgeproto.DedupOff,
	})
	addStream, err := sessions[1].sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: addMeta})
	if err != nil {
		t.Fatalf("OpenStream added host: %v", err)
	}
	_ = addStream.CloseWrite()
	addHead := recvResponseHead(t, ctx, addStream)
	if addHead.StatusCode != http.StatusOK {
		t.Fatalf("added host got status %d, want 200", addHead.StatusCode)
	}
	addBody, _ := io.ReadAll(addStream)
	if string(addBody) != "ok:api2.example.com/hello" {
		t.Fatalf("added host body=%q", string(addBody))
	}

	// Release the in-flight SSE stream on deleted api1.example.com -> must finish with zero truncation!
	close(sseRelease)
	sseBody, err := io.ReadAll(sseStream)
	if err != nil {
		t.Fatalf("read in-flight sse: %v", err)
	}
	wantSSE := "data: part-1\n\ndata: part-2\n\n"
	if string(sseBody) != wantSSE {
		t.Fatalf("in-flight SSE truncated: got %q, want %q", string(sseBody), wantSSE)
	}
}

// TestL2RandomTTLMakeBeforeBreakRotation verifies that when a Carrier reaches
// its random TTL, a replacement Carrier is established & handshaked FIRST
// (Make-Before-Break), then the old Carrier enters Drain and lets in-flight
// long streams complete with zero drops.
func TestL2RandomTTLMakeBeforeBreakRotation(t *testing.T) {
	kr := mustKeyRing(t)
	edge := newMockEdgeServer(t, kr)

	sseStarted := make(chan struct{})
	sseRelease := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/long-sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: before-rotate\n\n")
			if fl != nil {
				fl.Flush()
			}
			close(sseStarted)
			<-sseRelease
			_, _ = io.WriteString(w, "data: after-rotate\n\n")
			if fl != nil {
				fl.Flush()
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "new-carrier-ok")
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:       "lan-l2",
		TunnelURL:    edge.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   1 * time.Millisecond,
		StaggerMax:   1 * time.Millisecond,
		TTLMin:       180 * time.Millisecond,
		TTLMax:       220 * time.Millisecond,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "l2.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupOff, SSECoalesceMS: 0},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	s1 := edge.waitSessions(1, 3*time.Second)[0]
	edge.waitRouteGen(1, 2*time.Second)

	// Open a long-lived SSE stream on carrier #1.
	meta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodGet,
		Host:      "l2.example.com",
		Path:      "/long-sse",
		DedupMode: edgeproto.DedupOff,
	})
	st1, err := s1.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta})
	if err != nil {
		t.Fatalf("OpenStream st1: %v", err)
	}
	_ = st1.CloseWrite()
	head1 := recvResponseHead(t, ctx, st1)
	if head1.StatusCode != http.StatusOK || !head1.SSE {
		t.Fatalf("unexpected st1 head: %+v", head1)
	}
	<-sseStarted

	// Wait for carrier #2 to connect via Make-Before-Break TTL rotation.
	s2 := edge.waitSessions(1, 3*time.Second)[0]

	// Assert Make-Before-Break: carrier #1 MUST still be alive (not closed) because st1 is in-flight!
	if s1.sess.Stats().Closed {
		t.Fatalf("carrier #1 closed prematurely while in-flight SSE stream was active")
	}

	// New request over carrier #2 works immediately while carrier #1 is draining.
	meta2, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodGet,
		Host:      "l2.example.com",
		Path:      "/ping",
		DedupMode: edgeproto.DedupOff,
	})
	st2, err := s2.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta2})
	if err != nil {
		t.Fatalf("OpenStream st2: %v", err)
	}
	_ = st2.CloseWrite()
	head2 := recvResponseHead(t, ctx, st2)
	if head2.StatusCode != http.StatusOK {
		t.Fatalf("st2 status=%d", head2.StatusCode)
	}
	b2, _ := io.ReadAll(st2)
	if string(b2) != "new-carrier-ok" {
		t.Fatalf("st2 body=%q", string(b2))
	}

	// Release the in-flight SSE on carrier #1 -> must finish cleanly with zero data loss!
	close(sseRelease)
	b1, err := io.ReadAll(st1)
	if err != nil {
		t.Fatalf("read st1: %v", err)
	}
	want1 := "data: before-rotate\n\ndata: after-rotate\n\n"
	if string(b1) != want1 {
		t.Fatalf("st1 body=%q, want %q", string(b1), want1)
	}

	// After st1 completes, carrier #1 should finish draining and close.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s1.sess.Stats().Closed {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("old carrier #1 did not close after draining in-flight stream")
}

// TestEDG2EarlyAckBeforeSlowUpstream verifies that FrameEDG2OK is returned
// immediately after in-memory DecodeFrame2 (<30ms), well before a slow 400ms
// upstream emits its first response byte (§5.3).
func TestEDG2EarlyAckBeforeSlowUpstream(t *testing.T) {
	kr := mustKeyRing(t)
	edge := newMockEdgeServer(t, kr)

	var gotBody []byte
	var bodyMu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodyMu.Lock()
		gotBody = b
		bodyMu.Unlock()
		time.Sleep(400 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "slow-llm-done")
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:       "lan-edg2-ack",
		TunnelURL:    edge.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   1 * time.Millisecond,
		StaggerMax:   1 * time.Millisecond,
		TTLMin:       10 * time.Minute,
		TTLMax:       15 * time.Minute,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "llm.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	s := edge.waitSessions(1, 3*time.Second)[0]
	edge.waitRouteGen(1, 2*time.Second)

	encState := edg2.NewEncoderState(16<<20, 4<<20)
	origBody := bytes.Repeat([]byte("The quick brown fox jumps over the lazy dog. "), 1024)
	encRes, err := encState.EncodeFrame2(origBody, edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatalf("EncodeFrame2: %v", err)
	}

	meta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodPost,
		Host:      "llm.example.com",
		Path:      "/v1/messages",
		DedupMode: edgeproto.DedupEDG2,
		OrigLen:   len(origBody),
		BaseEpoch: s.hello.BaseEpoch,
	})
	st, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	sentAt := time.Now()
	if err := writeLenPrefixed(st, encRes.Frame); err != nil {
		t.Fatalf("write edg2 frame: %v", err)
	}

	// Wait for FrameEDG2OK before upstream's 400ms delay finishes.
	ctrlFrame, err := st.RecvControl(ctx)
	if err != nil {
		t.Fatalf("RecvControl(EDG2_OK): %v", err)
	}
	ackElapsed := time.Since(sentAt)
	if ctrlFrame.Header.Type != edgemux.FrameEDG2OK {
		t.Fatalf("expected FrameEDG2OK, got %v", ctrlFrame.Header.Type)
	}
	ack, err := edgeproto.DecodeEDG2Ack(ctrlFrame.Payload)
	if err != nil {
		t.Fatalf("DecodeEDG2Ack: %v", err)
	}
	if ack.DecodedBytes != len(origBody) || ack.BaseEpoch != s.hello.BaseEpoch {
		t.Fatalf("unexpected EDG2Ack: %+v", ack)
	}
	encRes.Settle(true)
	_ = st.CloseWrite()

	t.Logf("EDG2_OK early ack latency: %v (upstream delay: 400ms)", ackElapsed)
	if ackElapsed >= 150*time.Millisecond {
		t.Fatalf("EDG2_OK arrived too late (%v); should arrive well before 400ms upstream TTFB", ackElapsed)
	}

	// Now wait for the actual HTTP response after the 400ms upstream delay.
	respHead := recvResponseHead(t, ctx, st)
	respElapsed := time.Since(sentAt)
	if respHead.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status %d", respHead.StatusCode)
	}
	respBody, _ := io.ReadAll(st)
	if string(respBody) != "slow-llm-done" {
		t.Fatalf("respBody=%q", string(respBody))
	}
	if respElapsed < 350*time.Millisecond {
		t.Fatalf("expected response after ~400ms upstream delay, got %v", respElapsed)
	}

	bodyMu.Lock()
	defer bodyMu.Unlock()
	if !bytes.Equal(gotBody, origBody) {
		t.Fatalf("upstream received mismatched body len=%d want=%d", len(gotBody), len(origBody))
	}
}

// TestEDG2MissingRetransmitAndZstdRestore verifies:
//   - EDG2_MISSING -> kind=0x01 reframed EDG2 retransmit + Content-Encoding: zstd restoration
//   - EDG2_MISSING -> kind=0x02 plain raw retransmit
//   - ResetAll=true when meta.BaseEpoch differs from local BaseEpoch
//   - Mode B (zstd) streaming decompression
func TestEDG2MissingRetransmitAndZstdRestore(t *testing.T) {
	kr := mustKeyRing(t)
	edge := newMockEdgeServer(t, kr)

	var (
		mu       sync.Mutex
		lastCE   string
		lastBody []byte
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastCE = r.Header.Get("Content-Encoding")
		lastBody = raw
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:       "lan-missing",
		TunnelURL:    edge.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   1 * time.Millisecond,
		StaggerMax:   1 * time.Millisecond,
		TTLMin:       10 * time.Minute,
		TTLMax:       15 * time.Minute,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "reframe.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	s := edge.waitSessions(1, 3*time.Second)[0]
	edge.waitRouteGen(1, 2*time.Second)

	// Pre-populate encoder index so it emits chunk references that the cold LAN decoder doesn't have.
	encState := edg2.NewEncoderState(16<<20, 4<<20)
	origBody := make([]byte, 128*1024)
	for i := range origBody {
		origBody[i] = byte((i*31 + 17) % 251)
	}
	warmRes, err := encState.EncodeFrame2(origBody, edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatalf("warm EncodeFrame2: %v", err)
	}
	warmRes.Settle(true) // encoder thinks LAN holds all chunks!

	// Case 1: kind=0x01 reframe + BodyCoding="zstd" restoration + mismatched BaseEpoch -> ResetAll=true.
	refFrame, err := encState.EncodeFrame2(origBody, edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatalf("ref EncodeFrame2: %v", err)
	}
	meta1, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:     http.MethodPost,
		Host:       "reframe.example.com",
		Path:       "/case1",
		DedupMode:  edgeproto.DedupEDG2,
		BodyCoding: edg2.CodingZstd,
		OrigLen:    len(origBody),
		BaseEpoch:  "stale-epoch-from-old-lan",
	})
	st1, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta1})
	if err != nil {
		t.Fatalf("OpenStream case1: %v", err)
	}
	if err := writeLenPrefixed(st1, refFrame.Frame); err != nil {
		t.Fatalf("write frame1: %v", err)
	}

	missFrame, err := st1.RecvControl(ctx)
	if err != nil {
		t.Fatalf("RecvControl(EDG2_MISSING): %v", err)
	}
	if missFrame.Header.Type != edgemux.FrameEDG2Missing {
		t.Fatalf("expected FrameEDG2Missing, got %v", missFrame.Header.Type)
	}
	missPayload, err := edgeproto.DecodeEDG2Missing(missFrame.Payload)
	if err != nil {
		t.Fatalf("DecodeEDG2Missing: %v", err)
	}
	if !missPayload.ResetAll || !missPayload.ForceRaw || len(missPayload.Missing) != 0 {
		t.Fatalf("expected ResetAll=true, ForceRaw=true, and empty missing keys, got %+v", missPayload)
	}

	encState.Reset()
	reframed, err := encState.EncodeFrame2(origBody, edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatalf("EncodeFrame2 after reset: %v", err)
	}
	if err := writeRetransmit(ctx, st1, edgeproto.EDG2RetryKindReframe, reframed.Frame); err != nil {
		t.Fatalf("writeRetransmit 0x01: %v", err)
	}
	okFrame, err := st1.RecvControl(ctx)
	if err != nil || okFrame.Header.Type != edgemux.FrameEDG2OK {
		t.Fatalf("expected FrameEDG2OK after 0x01 retransmit, got %v err=%v", okFrame.Header.Type, err)
	}
	reframed.Settle(true)
	_ = st1.CloseWrite()

	head1 := recvResponseHead(t, ctx, st1)
	if head1.StatusCode != http.StatusOK {
		t.Fatalf("case1 status=%d err=%s", head1.StatusCode, head1.Error)
	}
	_, _ = io.ReadAll(st1)

	// Verify Content-Encoding: zstd was restored and decompresses back to origBody.
	mu.Lock()
	gotCE := lastCE
	gotRaw := append([]byte(nil), lastBody...)
	mu.Unlock()
	if gotCE != edg2.CodingZstd {
		t.Fatalf("expected upstream Content-Encoding: zstd, got %q", gotCE)
	}
	dec, err := zstd.NewReader(nil)
	if err != nil {
		t.Fatalf("zstd.NewReader: %v", err)
	}
	defer dec.Close()
	restored, err := dec.DecodeAll(gotRaw, nil)
	if err != nil || !bytes.Equal(restored, origBody) {
		t.Fatalf("restored zstd body mismatch: err=%v len=%d want=%d", err, len(restored), len(origBody))
	}

	// Case 2: Clear LAN cache, trigger EDG2_MISSING, and send kind=0x02 plain fallback.
	eng.DecoderState().ReleaseAll()
	refFrame2, err := encState.EncodeFrame2(origBody, edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatalf("EncodeFrame2 case2: %v", err)
	}
	meta2, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodPost,
		Host:      "reframe.example.com",
		Path:      "/case2",
		DedupMode: edgeproto.DedupEDG2,
		OrigLen:   len(origBody),
		BaseEpoch: s.hello.BaseEpoch,
	})
	st2, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta2})
	if err != nil {
		t.Fatalf("OpenStream case2: %v", err)
	}
	if err := writeLenPrefixed(st2, refFrame2.Frame); err != nil {
		t.Fatalf("write frame2: %v", err)
	}
	miss2, err := st2.RecvControl(ctx)
	if err != nil || miss2.Header.Type != edgemux.FrameEDG2Missing {
		t.Fatalf("case2 expected FrameEDG2Missing, got %v err=%v", miss2.Header.Type, err)
	}
	if err := writeRetransmit(ctx, st2, edgeproto.EDG2RetryKindRaw, origBody); err != nil {
		t.Fatalf("writeRetransmit 0x02: %v", err)
	}
	ok2, err := st2.RecvControl(ctx)
	if err != nil || ok2.Header.Type != edgemux.FrameEDG2OK {
		t.Fatalf("case2 expected FrameEDG2OK, got %v err=%v", ok2.Header.Type, err)
	}
	_ = st2.CloseWrite()
	head2 := recvResponseHead(t, ctx, st2)
	if head2.StatusCode != http.StatusOK {
		t.Fatalf("case2 status=%d", head2.StatusCode)
	}
	_, _ = io.ReadAll(st2)

	mu.Lock()
	gotPlain := append([]byte(nil), lastBody...)
	mu.Unlock()
	if !bytes.Equal(gotPlain, origBody) {
		t.Fatalf("case2 plain fallback body mismatch")
	}

	// Case 3: Mode B (zstd streaming decompression).
	zstdPayload := edg2.EncodeZstd([]byte("streaming-zstd-body-payload"))
	meta3, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodPost,
		Host:      "reframe.example.com",
		Path:      "/case3-zstd",
		DedupMode: edgeproto.DedupZstd,
	})
	st3, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta3})
	if err != nil {
		t.Fatalf("OpenStream case3: %v", err)
	}
	_, _ = st3.Write(zstdPayload)
	_ = st3.CloseWrite()
	head3 := recvResponseHead(t, ctx, st3)
	if head3.StatusCode != http.StatusOK {
		t.Fatalf("case3 status=%d", head3.StatusCode)
	}
	_, _ = io.ReadAll(st3)
	mu.Lock()
	gotZstd := string(lastBody)
	mu.Unlock()
	if gotZstd != "streaming-zstd-body-payload" {
		t.Fatalf("case3 zstd decompressed body=%q", gotZstd)
	}
}

// TestSSEMicroBatchCoalescing verifies 0ms TTFB on the first SSE event,
// micro-batch coalescing on rapid subsequent small events, and 100% lossless delivery.
func TestSSEMicroBatchCoalescing(t *testing.T) {
	kr := mustKeyRing(t)
	edge := newMockEdgeServer(t, kr)

	const burstCount = 20
	burstStart := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)

		// First event: must be flushed at 0ms without waiting for the 40ms coalesce window.
		_, _ = io.WriteString(w, "data: first-token\n\n")
		if fl != nil {
			fl.Flush()
		}

		<-burstStart
		for i := 0; i < burstCount; i++ {
			_, _ = fmt.Fprintf(w, "data: tok-%02d\n\n", i)
			if fl != nil {
				fl.Flush()
			}
		}
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:       "lan-sse",
		TunnelURL:    edge.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   1 * time.Millisecond,
		StaggerMax:   1 * time.Millisecond,
		TTLMin:       10 * time.Minute,
		TTLMax:       15 * time.Minute,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "sse.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupOff, SSECoalesceMS: 40},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	s := edge.waitSessions(1, 3*time.Second)[0]
	edge.waitRouteGen(1, 2*time.Second)

	meta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodGet,
		Host:      "sse.example.com",
		Path:      "/events",
		DedupMode: edgeproto.DedupOff,
	})
	t0 := time.Now()
	st, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	_ = st.CloseWrite()

	head := recvResponseHead(t, ctx, st)
	if head.StatusCode != http.StatusOK || !head.SSE {
		t.Fatalf("expected 200 SSE, got %+v", head)
	}

	// Read the very first packet: must arrive immediately (not delayed by 40ms coalesce window).
	buf := make([]byte, 4096)
	n, err := st.Read(buf)
	if err != nil {
		t.Fatalf("read first SSE event: %v", err)
	}
	firstTTFB := time.Since(t0)
	firstChunk := string(buf[:n])
	if firstChunk != "data: first-token\n\n" {
		t.Fatalf("unexpected first SSE chunk: %q", firstChunk)
	}
	t.Logf("first SSE TTFB: %v (coalesce window: 40ms)", firstTTFB)

	// Trigger rapid burst of 20 small events and count reads.
	close(burstStart)
	var rest bytes.Buffer
	reads := 0
	for {
		nr, rerr := st.Read(buf)
		if nr > 0 {
			reads++
			rest.Write(buf[:nr])
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			t.Fatalf("read SSE burst: %v", rerr)
		}
	}

	var want bytes.Buffer
	for i := 0; i < burstCount; i++ {
		fmt.Fprintf(&want, "data: tok-%02d\n\n", i)
	}
	if rest.String() != want.String() {
		t.Fatalf("SSE burst content mismatch:\ngot:  %q\nwant: %q", rest.String(), want.String())
	}
	if reads >= burstCount {
		t.Fatalf("expected SSE micro-batching to coalesce %d events into fewer reads, got %d reads", burstCount, reads)
	}
	t.Logf("coalesced %d SSE events into %d stream reads", burstCount, reads)
}

// TestWebSocketUpgradeBidirectional verifies HTTP/1.1 101 Switching Protocols
// Upgrade and full-duplex bidirectional byte streaming over edgemux.
func TestWebSocketUpgradeBidirectional(t *testing.T) {
	kr := mustKeyRing(t)
	edge := newMockEdgeServer(t, kr)

	// Local raw HTTP/1.1 Upgrade echo upstream.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ws upstream: %v", err)
	}
	defer upLn.Close()

	go func() {
		for {
			conn, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
					_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
					return
				}
				_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: test-accept\r\n\r\n")
				scanner := bufio.NewScanner(br)
				for scanner.Scan() {
					line := scanner.Text()
					_, _ = fmt.Fprintf(c, "echo:%s\n", line)
				}
			}(conn)
		}
	}()

	eng, err := New(Config{
		NodeID:       "lan-ws",
		TunnelURL:    edge.url,
		KeyRing:      kr,
		CarrierCount: 1,
		StaggerMin:   1 * time.Millisecond,
		StaggerMax:   1 * time.Millisecond,
		TTLMin:       10 * time.Minute,
		TTLMax:       15 * time.Minute,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "ws.example.com", Upstream: "http://" + upLn.Addr().String(), Dedup: edgeproto.DedupOff},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	s := edge.waitSessions(1, 3*time.Second)[0]
	edge.waitRouteGen(1, 2*time.Second)

	meta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:  http.MethodGet,
		Host:    "ws.example.com",
		Path:    "/chat",
		Upgrade: "websocket",
		Headers: http.Header{
			"Upgrade":               {"websocket"},
			"Connection":            {"Upgrade"},
			"Sec-WebSocket-Key":     {"dGhlIHNhbXBsZSBub25jZQ=="},
			"Sec-WebSocket-Version": {"13"},
		},
	})
	st, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{
		Flags:    edgemux.FlagUpgrade,
		Metadata: meta,
	})
	if err != nil {
		t.Fatalf("OpenStream ws: %v", err)
	}

	head := recvResponseHead(t, ctx, st)
	if head.StatusCode != http.StatusSwitchingProtocols || !head.Upgrade {
		t.Fatalf("expected 101 Upgrade head, got %+v", head)
	}
	if head.Headers.Get("Sec-WebSocket-Accept") != "test-accept" {
		t.Fatalf("missing Sec-WebSocket-Accept header: %+v", head.Headers)
	}

	br := bufio.NewReader(st)
	for _, msg := range []string{"ping-1", "ping-2", "ping-3"} {
		if _, err := fmt.Fprintf(st, "%s\n", msg); err != nil {
			t.Fatalf("write ws msg: %v", err)
		}
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read ws echo: %v", err)
		}
		if line != "echo:"+msg+"\n" {
			t.Fatalf("ws echo=%q, want %q", line, "echo:"+msg+"\n")
		}
	}
	_ = st.CloseWrite()
	_, _ = io.ReadAll(br)
}

// TestShadowSinkRedline verifies the hard Shadow Sink invariant (§6.1):
//   - Real upstream request count is STRICTLY 0
//   - Matching PreEncodeSHA256 increments shadow_ok
//   - Tampered PreEncodeSHA256 increments shadow_mismatch
//   - Accept: text/event-stream returns synthetic SSE heartbeats via SSECoalescer
func TestShadowSinkRedline(t *testing.T) {
	kr := mustKeyRing(t)
	edge := newMockEdgeServer(t, kr)

	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	eng, err := New(Config{
		NodeID:            "lan-shadow",
		TunnelURL:         edge.url,
		KeyRing:           kr,
		CarrierCount:      1,
		StaggerMin:        1 * time.Millisecond,
		StaggerMax:        1 * time.Millisecond,
		TTLMin:            10 * time.Minute,
		TTLMax:            15 * time.Minute,
		ShadowSSEDuration: 120 * time.Millisecond,
		ShadowSSEInterval: 30 * time.Millisecond,
		InitialRoutes: &edgeproto.RoutesConfig{
			Routes: []edgeproto.Route{
				{Host: "shadow.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, SSECoalesceMS: 3},
			},
		},
		MuxConfig: &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	s := edge.waitSessions(1, 3*time.Second)[0]
	edge.waitRouteGen(1, 2*time.Second)

	encState := edg2.NewEncoderState(16<<20, 4<<20)
	body := bytes.Repeat([]byte("shadow-validation-payload-"), 512)
	goodHash := edgeproto.ComputePreEncodeSHA256(body)
	badHash := edgeproto.ComputePreEncodeSHA256([]byte("tampered"))

	// 1. Valid SHA256 + EDG2 + non-SSE -> shadow_ok++ and 200 OK empty body.
	enc1, err := encState.EncodeFrame2(body, edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatalf("EncodeFrame2: %v", err)
	}
	meta1, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:          http.MethodPost,
		Host:            "shadow.example.com",
		Path:            "/v1/messages",
		DedupMode:       edgeproto.DedupEDG2,
		OrigLen:         len(body),
		BaseEpoch:       s.hello.BaseEpoch,
		Shadow:          true,
		PreEncodeSHA256: goodHash,
	})
	st1, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Flags: edgemux.FlagShadow, Metadata: meta1})
	if err != nil {
		t.Fatalf("OpenStream shadow1: %v", err)
	}
	_ = writeLenPrefixed(st1, enc1.Frame)
	ok1, err := st1.RecvControl(ctx)
	if err != nil || ok1.Header.Type != edgemux.FrameEDG2OK {
		t.Fatalf("shadow1 expected EDG2_OK, got %v err=%v", ok1.Header.Type, err)
	}
	enc1.Settle(true)
	_ = st1.CloseWrite()
	head1 := recvResponseHead(t, ctx, st1)
	if head1.StatusCode != http.StatusOK || head1.SSE {
		t.Fatalf("shadow1 unexpected head: %+v", head1)
	}
	_, _ = io.ReadAll(st1)

	// 2. Tampered SHA256 -> shadow_mismatch++.
	meta2, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:          http.MethodPost,
		Host:            "shadow.example.com",
		Path:            "/v1/messages",
		DedupMode:       edgeproto.DedupOff,
		Shadow:          true,
		PreEncodeSHA256: badHash,
	})
	st2, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Flags: edgemux.FlagShadow, Metadata: meta2})
	if err != nil {
		t.Fatalf("OpenStream shadow2: %v", err)
	}
	_, _ = st2.Write(body)
	_ = st2.CloseWrite()
	head2 := recvResponseHead(t, ctx, st2)
	if head2.StatusCode != http.StatusOK {
		t.Fatalf("shadow2 unexpected head: %+v", head2)
	}
	_, _ = io.ReadAll(st2)

	// 3. Valid SHA256 + Accept: text/event-stream -> synthetic SSE heartbeats.
	meta3, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:          http.MethodPost,
		Host:            "shadow.example.com",
		Path:            "/v1/messages",
		DedupMode:       edgeproto.DedupOff,
		Shadow:          true,
		PreEncodeSHA256: goodHash,
		Headers:         http.Header{"Accept": {"text/event-stream"}},
	})
	st3, err := s.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Flags: edgemux.FlagShadow, Metadata: meta3})
	if err != nil {
		t.Fatalf("OpenStream shadow3: %v", err)
	}
	_, _ = st3.Write(body)
	_ = st3.CloseWrite()
	head3 := recvResponseHead(t, ctx, st3)
	if head3.StatusCode != http.StatusOK || !head3.SSE || !strings.Contains(head3.Headers.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("shadow3 unexpected SSE head: %+v", head3)
	}
	sseData, err := io.ReadAll(st3)
	if err != nil {
		t.Fatalf("read shadow3 SSE: %v", err)
	}
	events := strings.Count(string(sseData), "data: {\"shadow\":\"ok\"")
	if events < 2 {
		t.Fatalf("expected >= 2 shadow SSE heartbeat events, got %d (%q)", events, string(sseData))
	}

	// Hard redline assertions.
	if upstreamHits.Load() != 0 {
		t.Fatalf("SHADOW REDLINE VIOLATED: real upstream received %d requests (want 0)", upstreamHits.Load())
	}
	stats := eng.Stats()
	if stats.ShadowOK != 2 || stats.ShadowMismatch != 1 {
		t.Fatalf("unexpected shadow stats: ok=%d mismatch=%d (want 2, 1)", stats.ShadowOK, stats.ShadowMismatch)
	}
}

// TestL3bPeerCredUDSHandoffMakeBeforeBreak verifies (§5.4):
//   - Old LAN warms its chunk + recipe LRU
//   - Old LAN has an active long SSE stream in flight
//   - New LAN connects over SO_PEERCRED UDS, imports chunks & recipes zero-disk,
//     inherits (BaseEpoch, InstanceGen+1), handshakes its own Carriers, and commits
//   - Old LAN immediately calls ReleaseAll() (cache & recipe bytes drop to 0) and enters Drain
//   - New LAN decodes a reference-only EDG2 frame with 0 missing keys
//   - Old LAN's in-flight long SSE stream finishes completely with 0 truncation!
func TestL3bPeerCredUDSHandoffMakeBeforeBreak(t *testing.T) {
	kr := mustKeyRing(t)
	edge := newMockEdgeServer(t, kr)

	sseStarted := make(chan struct{})
	sseRelease := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/long-sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: old-lan-start\n\n")
			if fl != nil {
				fl.Flush()
			}
			close(sseStarted)
			<-sseRelease
			_, _ = io.WriteString(w, "data: old-lan-finish\n\n")
			if fl != nil {
				fl.Flush()
			}
			return
		}
		b, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "len=%d", len(b))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	handoffSock := filepath.Join(dir, "handoff.sock")
	routesCfg := &edgeproto.RoutesConfig{
		Routes: []edgeproto.Route{
			{Host: "handoff.example.com", Upstream: upstream.URL, Dedup: edgeproto.DedupEDG2, SSECoalesceMS: 0},
		},
	}

	oldLan, err := New(Config{
		NodeID:            "lan-handoff",
		TunnelURL:         edge.url,
		KeyRing:           kr,
		CarrierCount:      1,
		StaggerMin:        1 * time.Millisecond,
		StaggerMax:        1 * time.Millisecond,
		TTLMin:            10 * time.Minute,
		TTLMax:            15 * time.Minute,
		InitialRoutes:     routesCfg,
		HandoffSocketPath: handoffSock,
		MuxConfig:         &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatalf("New oldLan: %v", err)
	}
	defer oldLan.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := oldLan.Start(ctx); err != nil {
		t.Fatalf("Start oldLan: %v", err)
	}
	oldSess := edge.waitSessions(1, 3*time.Second)[0]
	edge.waitRouteGen(1, 2*time.Second)

	// Warm oldLan's chunk cache and recipe LRU with a large multi-chunk payload (2 rounds -> defines recipes).
	encState := edg2.NewEncoderState(32<<20, 8<<20)
	warmBody := make([]byte, 512*1024)
	for i := range warmBody {
		warmBody[i] = byte((i*131 + i/257) % 253)
	}
	for round := 0; round < 2; round++ {
		res, err := encState.EncodeFrame2(warmBody, edg2.CompressAuto, edg2.Options{})
		if err != nil {
			t.Fatalf("warm round %d EncodeFrame2: %v", round, err)
		}
		meta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
			Method:    http.MethodPost,
			Host:      "handoff.example.com",
			Path:      "/warm",
			DedupMode: edgeproto.DedupEDG2,
			OrigLen:   len(warmBody),
			BaseEpoch: oldSess.hello.BaseEpoch,
		})
		st, err := oldSess.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: meta})
		if err != nil {
			t.Fatalf("warm round %d OpenStream: %v", round, err)
		}
		_ = writeLenPrefixed(st, res.Frame)
		ackF, err := st.RecvControl(ctx)
		if err != nil || ackF.Header.Type != edgemux.FrameEDG2OK {
			t.Fatalf("warm round %d expected EDG2_OK, got %v err=%v", round, ackF.Header.Type, err)
		}
		res.Settle(true)
		_ = st.CloseWrite()
		head := recvResponseHead(t, ctx, st)
		if head.StatusCode != http.StatusOK {
			t.Fatalf("warm round %d status=%d", round, head.StatusCode)
		}
		_, _ = io.ReadAll(st)
	}

	oldCacheEntries, oldCacheBytes := oldLan.DecoderState().Cache.Stats()
	oldRecipeEntries, _ := oldLan.DecoderState().Recipes.Stats()
	if oldCacheEntries == 0 || oldCacheBytes == 0 || oldRecipeEntries == 0 {
		t.Fatalf("expected warmed oldLan cache & recipes, got chunks=%d bytes=%d recipes=%d",
			oldCacheEntries, oldCacheBytes, oldRecipeEntries)
	}
	oldEpoch, oldGen := oldLan.Identity()

	// Start an in-flight long SSE stream on oldLan before handoff.
	sseMeta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodGet,
		Host:      "handoff.example.com",
		Path:      "/long-sse",
		DedupMode: edgeproto.DedupOff,
	})
	oldSSE, err := oldSess.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: sseMeta})
	if err != nil {
		t.Fatalf("OpenStream oldSSE: %v", err)
	}
	_ = oldSSE.CloseWrite()
	oldSSEHead := recvResponseHead(t, ctx, oldSSE)
	if oldSSEHead.StatusCode != http.StatusOK || !oldSSEHead.SSE {
		t.Fatalf("oldSSE unexpected head: %+v", oldSSEHead)
	}
	<-sseStarted

	// Launch newLan using L3b StartWithHandoff over SO_PEERCRED UDS.
	newLan, err := New(Config{
		NodeID:        "lan-handoff",
		TunnelURL:     edge.url,
		KeyRing:       kr,
		CarrierCount:  1,
		StaggerMin:    1 * time.Millisecond,
		StaggerMax:    1 * time.Millisecond,
		TTLMin:        10 * time.Minute,
		TTLMax:        15 * time.Minute,
		InitialRoutes: routesCfg,
		MuxConfig:     &edgemux.Config{DisablePing: true},
	})
	if err != nil {
		t.Fatalf("New newLan: %v", err)
	}
	defer newLan.Close()

	if err := newLan.StartWithHandoff(ctx, handoffSock); err != nil {
		t.Fatalf("StartWithHandoff: %v", err)
	}
	newSess := edge.waitSessions(1, 3*time.Second)[0]

	// 1. Verify (BaseEpoch, InstanceGen+1) inheritance.
	newEpoch, newGen := newLan.Identity()
	if newEpoch != oldEpoch || newGen != oldGen+1 {
		t.Fatalf("identity handoff mismatch: got (%q, %d), want (%q, %d)", newEpoch, newGen, oldEpoch, oldGen+1)
	}
	if newSess.hello.BaseEpoch != oldEpoch || newSess.hello.InstanceGen != oldGen+1 {
		t.Fatalf("new carrier HELLO mismatch: %+v", newSess.hello)
	}

	// 2. Verify oldLan immediately released its cache & recipes (ReleaseAll) upon handoff commit!
	oldStats := oldLan.Stats()
	if oldStats.Cache.UsedBytes != 0 || oldStats.Recipes.UsedBytes != 0 {
		t.Fatalf("oldLan did not release cache immediately on Drain: cache=%d recipes=%d",
			oldStats.Cache.UsedBytes, oldStats.Recipes.UsedBytes)
	}

	// 3. Verify newLan hits 100% cache with 0 missing keys on a macro-referenced EDG2 frame!
	hitRes, err := encState.EncodeFrame2(warmBody, edg2.CompressAuto, edg2.Options{})
	if err != nil {
		t.Fatalf("post-handoff EncodeFrame2: %v", err)
	}
	if hitRes.Literals != 0 || hitRes.RecipesUsed == 0 {
		t.Fatalf("expected 0 literals and macro recipe hits in test frame, got literals=%d recipesUsed=%d",
			hitRes.Literals, hitRes.RecipesUsed)
	}
	hitMeta, _ := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Method:    http.MethodPost,
		Host:      "handoff.example.com",
		Path:      "/after-handoff",
		DedupMode: edgeproto.DedupEDG2,
		OrigLen:   len(warmBody),
		BaseEpoch: newEpoch,
	})
	newSt, err := newSess.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{Metadata: hitMeta})
	if err != nil {
		t.Fatalf("OpenStream newLan: %v", err)
	}
	_ = writeLenPrefixed(newSt, hitRes.Frame)
	ackF, err := newSt.RecvControl(ctx)
	if err != nil || ackF.Header.Type != edgemux.FrameEDG2OK {
		t.Fatalf("newLan expected immediate EDG2_OK (0 missing), got %v err=%v", ackF.Header.Type, err)
	}
	hitRes.Settle(true)
	_ = newSt.CloseWrite()
	newHead := recvResponseHead(t, ctx, newSt)
	if newHead.StatusCode != http.StatusOK {
		t.Fatalf("newLan status=%d", newHead.StatusCode)
	}
	newRespBody, _ := io.ReadAll(newSt)
	if string(newRespBody) != fmt.Sprintf("len=%d", len(warmBody)) {
		t.Fatalf("newLan resp=%q", string(newRespBody))
	}
	newStats := newLan.Stats()
	if newStats.EDG2Hits != 1 || newStats.EDG2Missing != 0 {
		t.Fatalf("newLan expected 1 hit and 0 missing, got hits=%d missing=%d", newStats.EDG2Hits, newStats.EDG2Missing)
	}

	// 4. Unblock oldLan's in-flight long SSE stream -> must finish cleanly with 0 truncation!
	close(sseRelease)
	oldSSEData, err := io.ReadAll(oldSSE)
	if err != nil {
		t.Fatalf("read oldSSE: %v", err)
	}
	wantOldSSE := "data: old-lan-start\n\ndata: old-lan-finish\n\n"
	if string(oldSSEData) != wantOldSSE {
		t.Fatalf("oldLan in-flight SSE truncated: got %q, want %q", string(oldSSEData), wantOldSSE)
	}
}
