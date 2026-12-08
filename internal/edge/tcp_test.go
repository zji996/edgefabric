package edge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
)

func TestEdgeTCPListenerBannerHalfCloseAndReadyz(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	kr, err := edgeproto.NewKeyRing(secret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	eng := New(Config{
		FrontNetwork:  "tcp",
		FrontAddr:     "127.0.0.1:0",
		TunnelNetwork: "tcp",
		TunnelAddr:    "127.0.0.1:0",
		TCPListeners: []TCPListenerConfig{
			{Name: "forgejo-ssh", Listen: "127.0.0.1:0"},
			{Name: "unmapped-tcp", Listen: "127.0.0.1:0"},
		},
		Keys:          kr,
		DrainTimeout:  3 * time.Second,
	})
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("eng.Start: %v", err)
	}
	defer eng.Close()

	// Before route sync: /readyz?tcp=forgejo-ssh should return 503.
	rec := httptest.NewRecorder()
	eng.handleReadyz(rec, httptest.NewRequest(http.MethodGet, "/readyz?tcp=forgejo-ssh", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("before sync /readyz?tcp=forgejo-ssh status = %d, want 503", rec.Code)
	}

	hello := edgeproto.HelloPayload{
		NodeID:      "lan-tcp-edge",
		BaseEpoch:   "ep-tcp-1",
		InstanceGen: 1,
		CacheBytes:  4 << 20,
		RecipeBytes: 1 << 20,
	}
	mc := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, hello, nil)
	defer mc.Close()

	// Sync TCP route (pure TCP node, no HTTP routes).
	rsBytes, err := edgeproto.EncodeRouteSync(edgeproto.RouteSyncPayload{
		NodeID: hello.NodeID,
		Gen:    1,
		TCPRoutes: []edgeproto.TCPRoute{
			{Name: "forgejo-ssh", Upstream: "127.0.0.1:12223"},
		},
	})
	if err != nil {
		t.Fatalf("EncodeRouteSync: %v", err)
	}
	if err := mc.sess.SendControl(edgemux.FrameRouteSync, rsBytes); err != nil {
		t.Fatalf("SendControl(ROUTE_SYNC): %v", err)
	}

	// Wait until route is visible in registry.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := eng.Registry().LookupTCP("forgejo-ssh"); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// /readyz?tcp=forgejo-ssh and /readyz (global) should both be 200 OK.
	rec2 := httptest.NewRecorder()
	eng.handleReadyz(rec2, httptest.NewRequest(http.MethodGet, "/readyz?tcp=forgejo-ssh", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("after sync /readyz?tcp=forgejo-ssh status = %d body=%s, want 200", rec2.Code, rec2.Body.String())
	}
	var rz readyzResponse
	if err := json.Unmarshal(rec2.Body.Bytes(), &rz); err != nil || !rz.Ready || rz.TCP != "forgejo-ssh" || rz.HealthyCarriers < 1 {
		t.Fatalf("unexpected readyz response: %+v err=%v", rz, err)
	}
	if ok, _, _ := eng.IsReady(""); !ok {
		t.Fatal("expected global IsReady(\"\") == true for pure-TCP node")
	}

	// Mock LAN stream handler: verifies Mode=="tcp", sends 0x00 ack + SSH banner, echoes until EOF, writes trailer.
	const sshBanner = "SSH-2.0-EdgeTCP-Test\r\n"
	go func() {
		for {
			st, err := mc.sess.AcceptStream(context.Background())
			if err != nil {
				return
			}
			go func(s *edgemux.Stream) {
				defer s.Close()
				meta, err := edgeproto.DecodeStreamOpenMeta(s.Metadata())
				if err != nil || meta.Mode != edgeproto.StreamModeTCP || meta.Host != "forgejo-ssh" {
					_ = s.Reset(edgemux.ErrCodeCancel)
					return
				}
				if _, err := s.Write([]byte{0x00}); err != nil {
					return
				}
				_, _ = s.Write([]byte(sshBanner))
				_, _ = io.Copy(s, s)
				_, _ = s.Write([]byte("HALFCLOSE-OK"))
				_ = s.CloseWrite()
			}(st)
		}
	}()

	// Dial mapped TCP listener: verify banner + 512 KiB bidirectional + CloseWrite half-close.
	conn, err := net.DialTimeout("tcp", eng.TCPListenerAddr("forgejo-ssh"), 3*time.Second)
	if err != nil {
		t.Fatalf("dial forgejo-ssh listener: %v", err)
	}
	defer conn.Close()

	banner := make([]byte, len(sshBanner))
	if _, err := io.ReadFull(conn, banner); err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if string(banner) != sshBanner {
		t.Fatalf("banner = %q, want %q", string(banner), sshBanner)
	}

	payload := make([]byte, 512*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	writeDone := make(chan error, 1)
	go func() {
		if _, err := conn.Write(payload); err != nil {
			writeDone <- err
			return
		}
		writeDone <- conn.(*net.TCPConn).CloseWrite()
	}()

	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if werr := <-writeDone; werr != nil {
		t.Fatalf("write+CloseWrite: %v", werr)
	}
	want := append(append([]byte(nil), payload...), []byte("HALFCLOSE-OK")...)
	if !bytes.Equal(got, want) {
		t.Fatalf("payload mismatch: got %d bytes, want %d bytes", len(got), len(want))
	}

	// Verify /stats reflects tcp_routes and tcp_connections.
	stats := eng.Stats()
	if stats.TCPRoutes != 1 {
		t.Fatalf("stats.TCPRoutes = %d, want 1", stats.TCPRoutes)
	}
	if ns := stats.Nodes[hello.NodeID]; ns.TCPConnections != 1 {
		t.Fatalf("stats.Nodes[%s].TCPConnections = %d, want 1", hello.NodeID, ns.TCPConnections)
	}

	// Dial unmapped TCP listener: must be closed immediately (EOF).
	unmappedConn, err := net.DialTimeout("tcp", eng.TCPListenerAddr("unmapped-tcp"), 3*time.Second)
	if err != nil {
		t.Fatalf("dial unmapped-tcp: %v", err)
	}
	defer unmappedConn.Close()
	_ = unmappedConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if n, err := unmappedConn.Read(b[:]); err != io.EOF || n != 0 {
		t.Fatalf("unmapped tcp listener: expected EOF, got n=%d err=%v", n, err)
	}
}

func TestEdgeTCPFailoverOnCarrierRefusedAndDrain(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	kr, err := edgeproto.NewKeyRing(secret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	eng := New(Config{
		TunnelNetwork: "tcp",
		TunnelAddr:    "127.0.0.1:0",
		TCPListeners: []TCPListenerConfig{
			{Name: "git-ssh", Listen: "127.0.0.1:0"},
		},
		Keys:         kr,
		DrainTimeout: 3 * time.Second,
	})
	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("eng.Start: %v", err)
	}
	defer eng.Close()

	hello := edgeproto.HelloPayload{
		NodeID:      "lan-failover-tcp",
		BaseEpoch:   "ep-fo-1",
		InstanceGen: 1,
		CacheBytes:  4 << 20,
		RecipeBytes: 1 << 20,
	}
	mc1 := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, hello, nil)
	defer mc1.Close()
	mc2 := dialInternalMockCarrier(t, eng.TunnelAddr(), secret, hello, nil)
	defer mc2.Close()

	rsBytes, err := edgeproto.EncodeRouteSync(edgeproto.RouteSyncPayload{
		NodeID:    hello.NodeID,
		Gen:       1,
		TCPRoutes: []edgeproto.TCPRoute{{Name: "git-ssh", Upstream: "127.0.0.1:22"}},
	})
	if err != nil {
		t.Fatalf("EncodeRouteSync: %v", err)
	}
	if err := mc1.sess.SendControl(edgemux.FrameRouteSync, rsBytes); err != nil {
		t.Fatalf("SendControl: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := eng.Registry().LookupTCP("git-ssh"); ok && eng.Pool().HealthyCount(hello.NodeID) == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// mc1 simulates L2 draining by resetting every incoming stream with ErrCodeRefusedStream.
	var mc1Refused atomic.Int32
	go func() {
		for {
			st, err := mc1.sess.AcceptStream(context.Background())
			if err != nil {
				return
			}
			mc1Refused.Add(1)
			_ = st.Reset(edgemux.ErrCodeRefusedStream)
			_ = st.Close()
		}
	}()

	// mc2 is healthy and serves TCP tunnels.
	var mc2Served atomic.Int32
	go func() {
		for {
			st, err := mc2.sess.AcceptStream(context.Background())
			if err != nil {
				return
			}
			mc2Served.Add(1)
			go func(s *edgemux.Stream) {
				defer s.Close()
				_, _ = s.Write([]byte{0x00})
				_, _ = s.Write([]byte("HEALTHY-CARRIER-2"))
				_ = s.CloseWrite()
			}(st)
		}
	}()

	// Open 6 sequential TCP connections: every single one MUST succeed with zero failures
	// even if P2C picks mc1 first (transparently failing over on ErrCodeRefusedStream).
	for i := 0; i < 6; i++ {
		conn, err := net.DialTimeout("tcp", eng.TCPListenerAddr("git-ssh"), 3*time.Second)
		if err != nil {
			t.Fatalf("attempt %d dial: %v", i, err)
		}
		data, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("attempt %d read: %v", i, err)
		}
		if string(data) != "HEALTHY-CARRIER-2" {
			t.Fatalf("attempt %d got %q, want HEALTHY-CARRIER-2", i, string(data))
		}
	}
	if mc2Served.Load() != 6 {
		t.Fatalf("mc2Served = %d, want 6", mc2Served.Load())
	}
}
