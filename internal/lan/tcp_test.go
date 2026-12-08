package lan

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
)

func TestLANTCPRouteSyncFilterAndUnauthorizedRejection(t *testing.T) {
	// Start a local TCP banner+echo server that supports half-close (CloseWrite).
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()

	const sshBanner = "SSH-2.0-Forgejo-Test\r\n"
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte(sshBanner))
				// Echo until client CloseWrite (EOF), then write trailer and close.
				_, _ = io.Copy(conn, conn)
				_, _ = conn.Write([]byte("EOF-ACK"))
			}(c)
		}
	}()

	kr := mustKeyRing(t)
	edgeSrv := newMockEdgeServer(t, kr)
	defer edgeSrv.Close()

	routesCfg := &edgeproto.RoutesConfig{
		Routes: []edgeproto.Route{
			{Host: "app.example.com", Upstream: "http://127.0.0.1:8080"},
		},
		TCPRoutes: []edgeproto.TCPRoute{
			{
				Name:       "forgejo-ssh",
				Upstream:   upLn.Addr().String(),
				Egresses:   []string{"jp-1"},
				EgressTags: []string{"prod"},
			},
			{
				Name:     "restricted-db",
				Upstream: upLn.Addr().String(),
				Egresses: []string{"other-egress"},
			},
		},
	}

	eng, err := New(Config{
		NodeID:        "lan-tcp-1",
		InitialRoutes: routesCfg,
		CacheBytes:    4 << 20,
		RecipeBytes:   1 << 20,
		DrainTimeout:  5 * time.Second,
		KeyRing:       kr,
		Egresses: []EgressConfig{
			{
				Name:         "jp-1",
				Tags:         []string{"prod"},
				Hosts:        []string{"app.example.com"}, // HTTP host allowlist must NOT block TCPRoutes
				TunnelURL:    edgeSrv.url,
				CarrierCount: 1,
			},
		},
	})
	if err != nil {
		t.Fatalf("lan.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("lan.Start: %v", err)
	}
	defer eng.Close()

	// Wait for carrier session and initial ROUTE_SYNC.
	var ms *mockEdgeSession
	select {
	case ms = <-edgeSrv.sessionCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for LAN carrier")
	}

	var synced edgeproto.RouteSyncPayload
	select {
	case synced = <-edgeSrv.routeSyncCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ROUTE_SYNC")
	}

	// Verify only forgejo-ssh was synced to jp-1 (restricted-db filtered out, and
	// HTTP Hosts allowlist did NOT filter out forgejo-ssh).
	if len(synced.TCPRoutes) != 1 || synced.TCPRoutes[0].Name != "forgejo-ssh" {
		t.Fatalf("expected only forgejo-ssh in ROUTE_SYNC, got %+v", synced.TCPRoutes)
	}

	// 1. Authorized TCP route succeeds: banner + 512 KiB payload + half-close + EOF-ACK.
	metaBytes, err := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Mode: edgeproto.StreamModeTCP,
		Host: "forgejo-ssh",
	})
	if err != nil {
		t.Fatalf("encode meta: %v", err)
	}
	st, err := ms.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{
		InitialWindow: 512 * 1024,
		Metadata:      metaBytes,
	})
	if err != nil {
		t.Fatalf("OpenStream(forgejo-ssh): %v", err)
	}

	var ack [1]byte
	if _, err := io.ReadFull(st, ack[:]); err != nil {
		t.Fatalf("read ack: %v", err)
	}
	if ack[0] != 0x00 {
		t.Fatalf("ack byte = %#x, want 0x00", ack[0])
	}

	bannerBuf := make([]byte, len(sshBanner))
	if _, err := io.ReadFull(st, bannerBuf); err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if string(bannerBuf) != sshBanner {
		t.Fatalf("banner = %q, want %q", string(bannerBuf), sshBanner)
	}

	payload := make([]byte, 256*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	writeErrCh := make(chan error, 1)
	go func() {
		if _, err := st.Write(payload); err != nil {
			writeErrCh <- err
			return
		}
		writeErrCh <- st.CloseWrite()
	}()

	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if werr := <-writeErrCh; werr != nil {
		t.Fatalf("write+CloseWrite: %v", werr)
	}
	want := append(append([]byte(nil), payload...), []byte("EOF-ACK")...)
	if !bytes.Equal(got, want) {
		t.Fatalf("echoed payload mismatch: got %d bytes, want %d bytes", len(got), len(want))
	}
	_ = st.Close()

	// 2. Undeclared TCP route name MUST be strictly rejected with ErrCodeCancel.
	for _, forbidden := range []string{"undeclared-svc", "restricted-db"} {
		badMeta, err := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
			Mode: edgeproto.StreamModeTCP,
			Host: forbidden,
		})
		if err != nil {
			t.Fatalf("encode bad meta %q: %v", forbidden, err)
		}
		badSt, err := ms.sess.OpenStreamWithOptions(ctx, edgemux.OpenOptions{
			InitialWindow: 64 * 1024,
			Metadata:      badMeta,
		})
		if err != nil {
			t.Fatalf("OpenStream(%q): %v", forbidden, err)
		}
		var b [1]byte
		_, rerr := badSt.Read(b[:])
		var resetErr *edgemux.StreamResetError
		if !errors.As(rerr, &resetErr) || resetErr.Code != edgemux.ErrCodeCancel {
			t.Fatalf("route %q: expected StreamResetError(ErrCodeCancel), got %v", forbidden, rerr)
		}
		_ = badSt.Close()
	}
}
