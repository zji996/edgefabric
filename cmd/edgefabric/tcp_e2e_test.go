package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func reserveTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve tcp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestEdgeFabricTCPTunnelE2EAndSIGUSR2HotUpgrade(t *testing.T) {
	efBin := getEdgeFabricBinary(t)
	tmp := t.TempDir()

	// 1. Start a local TCP upstream server simulating SSH banner + line-by-line interactive
	// echo + half-close trailer (so we can hold an in-flight connection across SIGUSR2).
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp upstream: %v", err)
	}
	defer upLn.Close()

	const banner = "SSH-2.0-Forgejo-E2E\r\n"
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte(banner))
				_, _ = io.Copy(conn, conn)
				_, _ = conn.Write([]byte("TRAILER-DONE"))
			}(c)
		}
	}()

	// 2. Write HMAC key, edge.yaml (with tcp_listeners), and routes.yaml (with tcp_routes).
	keyPath := filepath.Join(tmp, "hmac.key")
	if err := os.WriteFile(keyPath, []byte("current=0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	tunnelPort := reserveTCPPort(t)
	sshListenPort := reserveTCPPort(t)
	edgeAdminSock := filepath.Join(tmp, "edge-admin.sock")
	lanAdminSock := filepath.Join(tmp, "lan-admin.sock")

	edgeYAML := fmt.Sprintf(`tunnel_listen: 127.0.0.1:%d
key_file: %s
admin_sock: %s
drain_timeout: 5s
tcp_listeners:
  - name: forgejo-ssh
    listen: 127.0.0.1:%d
`, tunnelPort, keyPath, edgeAdminSock, sshListenPort)
	edgeCfgPath := filepath.Join(tmp, "edge.yaml")
	if err := os.WriteFile(edgeCfgPath, []byte(edgeYAML), 0o600); err != nil {
		t.Fatalf("write edge.yaml: %v", err)
	}

	routesYAML := fmt.Sprintf(`tcp_routes:
  - name: forgejo-ssh
    upstream: %s
`, upLn.Addr().String())
	routesPath := filepath.Join(tmp, "routes.yaml")
	if err := os.WriteFile(routesPath, []byte(routesYAML), 0o600); err != nil {
		t.Fatalf("write routes.yaml: %v", err)
	}

	// 3. Launch edgefabric edge & edgefabric lan.
	edgeProc := startManagedProc(t, "edge", efBin, "edge", "-config", edgeCfgPath)
	waitForAdminOK(t, edgeAdminSock, "/healthz", 10*time.Second)

	lanProc := startManagedProc(t, "lan", efBin, "lan",
		"-node-id", "lan-tcp-e2e",
		"-routes", routesPath,
		"-tunnel-url", fmt.Sprintf("http://127.0.0.1:%d/api/v1/_sync/carrier", tunnelPort),
		"-key-file", keyPath,
		"-carriers", "2",
		"-admin-sock", lanAdminSock,
	)
	_ = lanProc

	waitForAdminOK(t, edgeAdminSock, "/readyz?tcp=forgejo-ssh", 10*time.Second)

	sshAddr := fmt.Sprintf("127.0.0.1:%d", sshListenPort)

	// 4. Verify full TCP banner + 256 KiB payload + client CloseWrite half-close.
	{
		conn, err := net.DialTimeout("tcp", sshAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial ssh listener: %v", err)
		}
		gotBanner := make([]byte, len(banner))
		if _, err := io.ReadFull(conn, gotBanner); err != nil {
			t.Fatalf("read banner: %v", err)
		}
		if string(gotBanner) != banner {
			t.Fatalf("banner = %q, want %q", string(gotBanner), banner)
		}

		payload := make([]byte, 256*1024)
		if _, err := rand.Read(payload); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		wErrCh := make(chan error, 1)
		go func() {
			if _, err := conn.Write(payload); err != nil {
				wErrCh <- err
				return
			}
			wErrCh <- conn.(*net.TCPConn).CloseWrite()
		}()
		got, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if werr := <-wErrCh; werr != nil {
			t.Fatalf("write+CloseWrite: %v", werr)
		}
		want := append(append([]byte(nil), payload...), []byte("TRAILER-DONE")...)
		if !bytes.Equal(got, want) {
			t.Fatalf("echo mismatch: got %d bytes, want %d bytes", len(got), len(want))
		}
	}

	// 5. Open a long-lived in-flight TCP connection BEFORE SIGUSR2 hot upgrade.
	inflightConn, err := net.DialTimeout("tcp", sshAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial inflight tcp conn: %v", err)
	}
	defer inflightConn.Close()
	inflightReader := bufio.NewReader(inflightConn)
	gotBanner, err := inflightReader.ReadString('\n')
	if err != nil || gotBanner != banner {
		t.Fatalf("inflight banner = %q err=%v", gotBanner, err)
	}
	if _, err := inflightConn.Write([]byte("before-upgrade\n")); err != nil {
		t.Fatalf("write before-upgrade: %v", err)
	}
	line1, err := inflightReader.ReadString('\n')
	if err != nil || line1 != "before-upgrade\n" {
		t.Fatalf("line1 = %q err=%v", line1, err)
	}

	// 6. Trigger SIGUSR2 seamless hot upgrade on Edge!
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
	waitForAdminOK(t, edgeAdminSock, "/readyz?tcp=forgejo-ssh", 10*time.Second)

	// 7. Verify the in-flight TCP connection opened BEFORE SIGUSR2 is STILL ALIVE and unbroken!
	if _, err := inflightConn.Write([]byte("after-upgrade-still-alive\n")); err != nil {
		t.Fatalf("inflight write after SIGUSR2 failed: %v", err)
	}
	line2, err := inflightReader.ReadString('\n')
	if err != nil || line2 != "after-upgrade-still-alive\n" {
		t.Fatalf("inflight read after SIGUSR2 = %q err=%v", line2, err)
	}
	// Close the in-flight connection cleanly so the old parent finishes draining.
	_ = inflightConn.(*net.TCPConn).CloseWrite()
	trailer, err := io.ReadAll(inflightReader)
	if err != nil || string(trailer) != "TRAILER-DONE" {
		t.Fatalf("inflight trailer = %q err=%v", string(trailer), err)
	}
	_ = inflightConn.Close()

	// 8. Verify NEW TCP connections succeed on the upgraded Edge child via inherited TCP listener FD!
	{
		conn2, err := net.DialTimeout("tcp", sshAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial ssh listener after SIGUSR2: %v", err)
		}
		defer conn2.Close()
		r2 := bufio.NewReader(conn2)
		b2, err := r2.ReadString('\n')
		if err != nil || b2 != banner {
			t.Fatalf("post-upgrade banner = %q err=%v", b2, err)
		}
		if _, err := conn2.Write([]byte("new-child-conn\n")); err != nil {
			t.Fatalf("post-upgrade write: %v", err)
		}
		_ = conn2.(*net.TCPConn).CloseWrite()
		got2, err := io.ReadAll(r2)
		if err != nil || string(got2) != "new-child-conn\nTRAILER-DONE" {
			t.Fatalf("post-upgrade read = %q err=%v", string(got2), err)
		}
	}

	// 9. Verify child /stats shows tcp_routes == 1 and tcp_connections >= 1.
	clientAdm := newUnixHTTPClient(edgeAdminSock)
	resp, err := clientAdm.Get("http://unix/stats")
	if err != nil {
		t.Fatalf("GET /stats: %v", err)
	}
	defer resp.Body.Close()
	var st struct {
		TCPRoutes int `json:"tcp_routes"`
		Nodes     map[string]struct {
			TCPConnections uint64 `json:"tcp_connections"`
		} `json:"nodes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode /stats: %v", err)
	}
	if st.TCPRoutes != 1 {
		t.Fatalf("child stats.tcp_routes = %d, want 1", st.TCPRoutes)
	}
	if ns, ok := st.Nodes["lan-tcp-e2e"]; !ok || ns.TCPConnections < 1 {
		t.Fatalf("child stats.nodes[lan-tcp-e2e].tcp_connections = %+v, want >= 1", st.Nodes)
	}
}
