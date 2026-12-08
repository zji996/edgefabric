package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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

	"github.com/zji996/edgefabric/internal/edge"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"gopkg.in/yaml.v3"
)

func TestEdgeYAMLConfig_DialParsing(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeKeyFile(t, dir, "dial-keys.yaml", "dial-secret-0123456789abcdef01234567")
	keyOpts := &edgeproto.KeyFileOptions{SkipPermCheck: false}

	t.Run("positive_values_and_defaults", func(t *testing.T) {
		raw := fmt.Sprintf(`
tunnel_path: "/api/v1/_sync/carrier"
dial_path: "/api/v1/_sync/dial"
dial_key_file: %q
dial_allowed_routes:
  - "home-ssh"
  - "forgejo-ssh"
dial_rate_limit_kibps: 1024
dial_burst_kib: 2048
dial_quota_mib: 256
dial_quota_window: "30m"
dial_max_conns: 4
dial_idle_timeout: "10m"
dial_coalesce_delay: "5ms"
`, keyPath)
		var yc edgeYAMLConfig
		if err := yaml.Unmarshal([]byte(raw), &yc); err != nil {
			t.Fatalf("yaml.Unmarshal: %v", err)
		}
		got, err := parseEdgeDialConfig(&yc, keyOpts)
		if err != nil {
			t.Fatalf("parseEdgeDialConfig: %v", err)
		}
		if got.DialPath != "/api/v1/_sync/dial" {
			t.Fatalf("DialPath = %q", got.DialPath)
		}
		if got.DialKeys == nil || len(got.DialKeys.Current()) == 0 {
			t.Fatalf("expected non-empty DialKeys")
		}
		if len(got.DialAllowedRoutes) != 2 || got.DialAllowedRoutes[0] != "home-ssh" {
			t.Fatalf("DialAllowedRoutes = %v", got.DialAllowedRoutes)
		}
		if got.DialRateLimitBytesPerSec != 1024<<10 {
			t.Fatalf("DialRateLimitBytesPerSec = %d, want %d", got.DialRateLimitBytesPerSec, 1024<<10)
		}
		if got.DialBurstBytes != 2048<<10 {
			t.Fatalf("DialBurstBytes = %d, want %d", got.DialBurstBytes, 2048<<10)
		}
		if got.DialQuotaBytes != 256<<20 {
			t.Fatalf("DialQuotaBytes = %d, want %d", got.DialQuotaBytes, 256<<20)
		}
		if got.DialQuotaWindow != 30*time.Minute {
			t.Fatalf("DialQuotaWindow = %v", got.DialQuotaWindow)
		}
		if got.DialMaxConns != 4 {
			t.Fatalf("DialMaxConns = %d", got.DialMaxConns)
		}
		if got.DialIdleTimeout != 10*time.Minute {
			t.Fatalf("DialIdleTimeout = %v", got.DialIdleTimeout)
		}
		if got.DialCoalesceDelay != 5*time.Millisecond {
			t.Fatalf("DialCoalesceDelay = %v", got.DialCoalesceDelay)
		}
	})

	t.Run("negative_disables_guardrails", func(t *testing.T) {
		yc := edgeYAMLConfig{
			DialPath:           "/api/v1/_sync/dial",
			DialKeyFile:        keyPath,
			DialRateLimitKiBPS: -5,
			DialBurstKiB:       -10,
			DialQuotaMiB:       -1,
			DialMaxConns:       -1,
			DialIdleTimeout:    "-1s",
			DialCoalesceDelay:  "-1ms",
		}
		got, err := parseEdgeDialConfig(&yc, keyOpts)
		if err != nil {
			t.Fatalf("parseEdgeDialConfig: %v", err)
		}
		if got.DialRateLimitBytesPerSec != -1 || got.DialBurstBytes != -1 || got.DialQuotaBytes != -1 {
			t.Fatalf("expected -1 for negative rate/burst/quota, got %d/%d/%d",
				got.DialRateLimitBytesPerSec, got.DialBurstBytes, got.DialQuotaBytes)
		}
		if got.DialMaxConns != -1 {
			t.Fatalf("DialMaxConns = %d, want -1", got.DialMaxConns)
		}
		if got.DialIdleTimeout >= 0 || got.DialCoalesceDelay >= 0 {
			t.Fatalf("expected negative idle/coalesce durations, got %v / %v", got.DialIdleTimeout, got.DialCoalesceDelay)
		}
	})

	t.Run("paired_config_required", func(t *testing.T) {
		if _, err := parseEdgeDialConfig(&edgeYAMLConfig{DialPath: "/api/v1/_sync/dial"}, keyOpts); err == nil {
			t.Fatal("expected error when only dial_path is set")
		}
		if _, err := parseEdgeDialConfig(&edgeYAMLConfig{DialKeyFile: keyPath}, keyOpts); err == nil {
			t.Fatal("expected error when only dial_key_file is set")
		}
	})

	t.Run("dial_path_equals_tunnel_path_rejected", func(t *testing.T) {
		if _, err := parseEdgeDialConfig(&edgeYAMLConfig{
			TunnelPath:  "/api/v1/_sync/carrier",
			DialPath:    "/api/v1/_sync/carrier",
			DialKeyFile: keyPath,
		}, keyOpts); err == nil {
			t.Fatal("expected error when dial_path == tunnel_path")
		}
		if _, err := parseEdgeDialConfig(&edgeYAMLConfig{
			DialPath:    edge.DefaultTunnelPath,
			DialKeyFile: keyPath,
		}, keyOpts); err == nil {
			t.Fatal("expected error when dial_path == DefaultTunnelPath")
		}
	})

	t.Run("invalid_durations_and_route_names_rejected", func(t *testing.T) {
		cases := []edgeYAMLConfig{
			{DialPath: "/api/v1/_sync/dial", DialKeyFile: keyPath, DialQuotaWindow: "not-a-duration"},
			{DialPath: "/api/v1/_sync/dial", DialKeyFile: keyPath, DialQuotaWindow: "-5m"},
			{DialPath: "/api/v1/_sync/dial", DialKeyFile: keyPath, DialIdleTimeout: "bad"},
			{DialPath: "/api/v1/_sync/dial", DialKeyFile: keyPath, DialCoalesceDelay: "bad"},
			{DialPath: "/api/v1/_sync/dial", DialKeyFile: keyPath, DialAllowedRoutes: []string{"127.0.0.1:22"}},
		}
		for i, tc := range cases {
			if _, err := parseEdgeDialConfig(&tc, keyOpts); err == nil {
				t.Fatalf("case %d: expected validation error, got nil", i)
			}
		}
	})
}

func TestDialCLI_ConfigValidation(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeKeyFile(t, dir, "dial.key", "dial-cli-secret-0123456789abcdef")

	cfgYAML := fmt.Sprintf(`url: "https://edge.example.com/api/v1/_sync/dial"
client_id: "laptop-yaml"
target: "home-ssh"
key_file: %q
connect_timeout: "10s"
`, keyPath)
	cfgPath := filepath.Join(dir, "dial.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write dial.yaml: %v", err)
	}

	// YAML + CLI flag overlay.
	cfg, isHelp, err := parseDialConfig([]string{
		"-config", cfgPath,
		"-target", "forgejo-ssh",
		"-listen", "127.0.0.1:2222",
		"-connect-timeout", "20s",
	})
	if err != nil || isHelp {
		t.Fatalf("parseDialConfig: err=%v isHelp=%v", err, isHelp)
	}
	if cfg.URL != "https://edge.example.com/api/v1/_sync/dial" || cfg.ClientID != "laptop-yaml" {
		t.Fatalf("unexpected yaml fields: %+v", cfg)
	}
	if cfg.Target != "forgejo-ssh" || cfg.Listen != "127.0.0.1:2222" || cfg.ConnectTimeout != 20*time.Second {
		t.Fatalf("CLI overlay failed: %+v", cfg)
	}

	// Default client_id populated when omitted.
	cfg2, _, err := parseDialConfig([]string{
		"-url", "https://edge.example.com/api/v1/_sync/dial",
		"-target", "home-ssh",
		"-key-file", keyPath,
	})
	if err != nil {
		t.Fatalf("parseDialConfig without client-id: %v", err)
	}
	if cfg2.ClientID == "" || edgeproto.ValidateNodeID(cfg2.ClientID) != nil {
		t.Fatalf("invalid default client_id: %q", cfg2.ClientID)
	}

	// Prohibited schemes, arbitrary host:port targets, and invalid listens.
	badArgs := [][]string{
		{"-url", "udp://edge.example.com:443/api/v1/_sync/dial", "-target", "home-ssh", "-key-file", keyPath},
		{"-url", "quic://edge.example.com:443/api/v1/_sync/dial", "-target", "home-ssh", "-key-file", keyPath},
		{"-url", "http3://edge.example.com:443/api/v1/_sync/dial", "-target", "home-ssh", "-key-file", keyPath},
		{"-url", "https://edge.example.com/api/v1/_sync/dial", "-target", "127.0.0.1:22", "-key-file", keyPath},
		{"-url", "https://edge.example.com/api/v1/_sync/dial", "-target", "internal.example.test:22", "-key-file", keyPath},
		{"-url", "https://edge.example.com/api/v1/_sync/dial", "-key-file", keyPath},
		{"-url", "https://edge.example.com/api/v1/_sync/dial", "-target", "home-ssh", "-key-file", keyPath, "-listen", "udp://127.0.0.1:2222"},
		{"-url", "https://edge.example.com/api/v1/_sync/dial", "-target", "home-ssh", "-key-file", keyPath, "-listen", "unix:///tmp/dial.sock"},
		{"-url", "https://edge.example.com/api/v1/_sync/dial", "-target", "home-ssh", "-key-file", keyPath, "-connect-timeout", "-1s"},
	}
	for i, args := range badArgs {
		if _, _, err := parseDialConfig(args); err == nil {
			t.Fatalf("badArgs[%d] (%v): expected error, got nil", i, args)
		}
	}
}

type edgeDialStatsResp struct {
	Draining              bool   `json:"draining"`
	TotalPlainBypassBytes uint64 `json:"total_plain_bypass_bytes"`
	Nodes                 map[string]struct {
		Requests    uint64  `json:"requests"`
		EDG2Missing uint64  `json:"edg2_missing"`
		DedupRatio  float64 `json:"dedup_ratio"`
	} `json:"nodes"`
	Dial *edge.DialStats `json:"dial"`
}

func fetchEdgeDialStats(t *testing.T, adminSock string) edgeDialStatsResp {
	t.Helper()
	client := newUnixHTTPClient(adminSock)
	resp, err := client.Get("http://unix/stats")
	if err != nil {
		t.Fatalf("GET /stats: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /stats status=%d", resp.StatusCode)
	}
	var out edgeDialStatsResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode /stats: %v", err)
	}
	return out
}

func startMockSSHUpstream(t *testing.T, banner string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ssh upstream: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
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
	return ln
}

func TestEdgeFabricDialE2E_StdioListenSIGHUPAndEDG2Isolation(t *testing.T) {
	efBin := getEdgeFabricBinary(t)
	tmp := shortTempDir(t, "ef-dial-e2e-")

	const sshBanner = "SSH-2.0-HomeLab-DialE2E\r\n"
	sshUpstream := startMockSSHUpstream(t, sshBanner)

	// Local HTTP upstream echoing SHA-256 of POST body for EDG2 dedup verification.
	httpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sum := sha256.Sum256(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"len":%d,"sha256":"%s"}`, len(body), hex.EncodeToString(sum[:]))
	}))
	defer httpUpstream.Close()

	carrierKeyPath := writeKeyFile(t, tmp, "carrier.key", "carrier-secret-0123456789abcdef01234567")
	dialKeyV1 := "dial-secret-v1-0123456789abcdef01234567"
	dialKeyV2 := "dial-secret-v2-fedcba9876543210fedcba98"
	dialKeyPath := writeKeyFile(t, tmp, "dial.key", dialKeyV1)
	oldDialKeyPath := writeKeyFile(t, tmp, "dial-old.key", dialKeyV1)

	frontPort := freeTCPPort(t)
	tunnelPort := freeTCPPort(t)
	dialListenPort := freeTCPPort(t)
	edgeAdminSock := filepath.Join(tmp, "edge-admin.sock")
	lanAdminSock := filepath.Join(tmp, "lan-admin.sock")

	edgeYAML := fmt.Sprintf(`front_listen: "127.0.0.1:%d"
tunnel_listen: "127.0.0.1:%d"
tunnel_path: "/api/v1/_sync/carrier"
key_file: %q
admin_sock: %q
strict_dedup: true
drain_timeout: "5s"
dial_path: "/api/v1/_sync/dial"
dial_key_file: %q
dial_allowed_routes:
  - "home-ssh"
dial_rate_limit_kibps: -1
dial_quota_mib: -1
dial_max_conns: 16
`, frontPort, tunnelPort, carrierKeyPath, edgeAdminSock, dialKeyPath)
	edgeCfgPath := filepath.Join(tmp, "edge.yaml")
	if err := os.WriteFile(edgeCfgPath, []byte(edgeYAML), 0o600); err != nil {
		t.Fatalf("write edge.yaml: %v", err)
	}

	routesYAML := fmt.Sprintf(`routes:
  - host: "chat.example.com"
    upstream: %q
tcp_routes:
  - name: "home-ssh"
    upstream: %q
`, httpUpstream.URL, sshUpstream.Addr().String())
	routesPath := filepath.Join(tmp, "routes.yaml")
	if err := os.WriteFile(routesPath, []byte(routesYAML), 0o600); err != nil {
		t.Fatalf("write routes.yaml: %v", err)
	}

	edgeProc := startManagedProc(t, "edge", efBin, "edge", "-config", edgeCfgPath)
	waitForAdminOK(t, edgeAdminSock, "/healthz", 10*time.Second)

	_ = startManagedProc(t, "lan", efBin, "lan",
		"-node-id", "lan-dial-e2e",
		"-routes", routesPath,
		"-tunnel-url", fmt.Sprintf("http://127.0.0.1:%d/api/v1/_sync/carrier", tunnelPort),
		"-key-file", carrierKeyPath,
		"-carriers", "2",
		"-admin-sock", lanAdminSock,
	)

	waitForAdminOK(t, edgeAdminSock, "/readyz?host=chat.example.com", 10*time.Second)
	waitForAdminOK(t, edgeAdminSock, "/readyz?tcp=home-ssh", 10*time.Second)

	dialURL := fmt.Sprintf("http://127.0.0.1:%d/api/v1/_sync/dial", tunnelPort)

	// 1. Subprocess stdio ProxyCommand mode: banner + interactive payload + half-close TRAILER-DONE + exit 0.
	t.Run("stdio_proxy_command", func(t *testing.T) {
		payload := make([]byte, 64*1024)
		if _, err := rand.Read(payload); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		cmd := exec.Command(efBin, "dial",
			"-url", dialURL,
			"-client-id", "cli-stdio",
			"-target", "home-ssh",
			"-key-file", dialKeyPath,
		)
		stdinPipe, err := cmd.StdinPipe()
		if err != nil {
			t.Fatalf("StdinPipe: %v", err)
		}
		var stdoutBuf, stderrBuf bytes.Buffer
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &stderrBuf

		if err := cmd.Start(); err != nil {
			t.Fatalf("start dial stdio: %v", err)
		}
		if _, err := stdinPipe.Write(payload); err != nil {
			t.Fatalf("write stdin: %v", err)
		}
		if err := stdinPipe.Close(); err != nil {
			t.Fatalf("close stdin: %v", err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("dial stdio exited with error: %v\nstderr=%s\nedge=%s", err, stderrBuf.String(), edgeProc.Logs())
		}
		want := append(append([]byte(sshBanner), payload...), []byte("TRAILER-DONE")...)
		if !bytes.Equal(stdoutBuf.Bytes(), want) {
			t.Fatalf("stdio output mismatch: got %d bytes, want %d bytes", stdoutBuf.Len(), len(want))
		}
	})

	// 2. Local TCP listener mode (-listen): concurrent connections + half-close trailer.
	dialListenAddr := fmt.Sprintf("127.0.0.1:%d", dialListenPort)
	dialListenProc := startManagedProc(t, "dial-listen", efBin, "dial",
		"-url", dialURL,
		"-client-id", "cli-listen",
		"-target", "home-ssh",
		"-key-file", dialKeyPath,
		"-listen", dialListenAddr,
	)
	waitForTCP(t, dialListenAddr, 10*time.Second)

	t.Run("listen_concurrent_tcp", func(t *testing.T) {
		const workers = 4
		var wg sync.WaitGroup
		errCh := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				conn, err := net.DialTimeout("tcp", dialListenAddr, 5*time.Second)
				if err != nil {
					errCh <- fmt.Errorf("worker %d dial: %w", idx, err)
					return
				}
				defer conn.Close()
				gotBanner := make([]byte, len(sshBanner))
				if _, err := io.ReadFull(conn, gotBanner); err != nil {
					errCh <- fmt.Errorf("worker %d banner: %w", idx, err)
					return
				}
				if string(gotBanner) != sshBanner {
					errCh <- fmt.Errorf("worker %d banner = %q", idx, string(gotBanner))
					return
				}
				msg := []byte(fmt.Sprintf("concurrent-worker-%d-payload-%s\n", idx, strings.Repeat("X", 4096)))
				if _, err := conn.Write(msg); err != nil {
					errCh <- fmt.Errorf("worker %d write: %w", idx, err)
					return
				}
				if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
					errCh <- fmt.Errorf("worker %d CloseWrite: %w", idx, err)
					return
				}
				got, err := io.ReadAll(conn)
				if err != nil {
					errCh <- fmt.Errorf("worker %d ReadAll: %w", idx, err)
					return
				}
				want := append(append([]byte(nil), msg...), []byte("TRAILER-DONE")...)
				if !bytes.Equal(got, want) {
					errCh <- fmt.Errorf("worker %d mismatch: got %d bytes, want %d bytes", idx, len(got), len(want))
					return
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
	})

	// 3. SIGHUP independent dial_key_file rotation: old key returns 404, new key succeeds immediately.
	t.Run("sighup_dial_key_rotation", func(t *testing.T) {
		if err := os.WriteFile(dialKeyPath, []byte("current: "+dialKeyV2+"\n"), 0o600); err != nil {
			t.Fatalf("rotate dial.key: %v", err)
		}
		if err := edgeProc.cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("SIGHUP edge: %v", err)
		}
		// Wait for old key to be rejected with HTTP 404.
		waitForCondition(t, 10*time.Second, "old dial key rejected with 404 after SIGHUP", func() bool {
			cmd := exec.Command(efBin, "dial",
				"-url", dialURL,
				"-client-id", "cli-old-key",
				"-target", "home-ssh",
				"-key-file", oldDialKeyPath,
			)
			cmd.Stdin = bytes.NewReader(nil)
			out, err := cmd.CombinedOutput()
			return err != nil && strings.Contains(string(out), "HTTP 404")
		})

		// New key succeeds immediately.
		cmd := exec.Command(efBin, "dial",
			"-url", dialURL,
			"-client-id", "cli-new-key",
			"-target", "home-ssh",
			"-key-file", dialKeyPath,
		)
		cmd.Stdin = strings.NewReader("after-sighup-ok\n")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("dial with rotated key failed: %v\nout=%s", err, string(out))
		}
		want := sshBanner + "after-sighup-ok\nTRAILER-DONE"
		if string(out) != want {
			t.Fatalf("rotated key output = %q, want %q", string(out), want)
		}

		// Also SIGHUP the dial -listen daemon so it reloads dialKeyV2 for step 5.
		if err := dialListenProc.cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("SIGHUP dial-listen: %v", err)
		}
		waitForCondition(t, 5*time.Second, "dial-listen reloaded keyring", func() bool {
			return strings.Contains(dialListenProc.Logs(), "dial keyring reloaded")
		})
	})

	// 4. Concurrent EDG2_STREAM coexistence & zero interference verification.
	t.Run("edg2_concurrent_isolation", func(t *testing.T) {
		stopDial := make(chan struct{})
		dialDone := make(chan error, 1)
		go func() {
			conn, err := net.DialTimeout("tcp", dialListenAddr, 5*time.Second)
			if err != nil {
				dialDone <- err
				return
			}
			defer conn.Close()
			r := bufio.NewReader(conn)
			if b, err := r.ReadString('\n'); err != nil || b != sshBanner {
				dialDone <- fmt.Errorf("banner=%q err=%v", b, err)
				return
			}
			for i := 0; ; i++ {
				select {
				case <-stopDial:
					_ = conn.(*net.TCPConn).CloseWrite()
					_, err := io.ReadAll(r)
					dialDone <- err
					return
				default:
				}
				line := fmt.Sprintf("dial-keep-busy-%d\n", i)
				if _, err := conn.Write([]byte(line)); err != nil {
					dialDone <- err
					return
				}
				got, err := r.ReadString('\n')
				if err != nil || got != line {
					dialDone <- fmt.Errorf("echo mismatch got=%q err=%v", got, err)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()

		baseHistory := makeBaseHistory(128 * 1024)
		frontCli := &http.Client{Timeout: 15 * time.Second}
		for turn := 0; turn < 6; turn++ {
			payload := buildConversationPayload(baseHistory, turn)
			wantSum := sha256.Sum256(payload)
			req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/chat/completions", frontPort), bytes.NewReader(payload))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Host = "chat.example.com"
			req.Header.Set("Content-Type", "application/json")
			resp, err := frontCli.Do(req)
			if err != nil {
				t.Fatalf("turn %d front POST: %v", turn, err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("turn %d status=%d err=%v body=%s", turn, resp.StatusCode, err, string(body))
			}
			var parsed struct {
				Len    int    `json:"len"`
				SHA256 string `json:"sha256"`
			}
			if err := json.Unmarshal(body, &parsed); err != nil {
				t.Fatalf("turn %d decode: %v", turn, err)
			}
			if parsed.Len != len(payload) || parsed.SHA256 != hex.EncodeToString(wantSum[:]) {
				t.Fatalf("turn %d integrity mismatch: got %+v", turn, parsed)
			}
		}

		close(stopDial)
		if err := <-dialDone; err != nil {
			t.Fatalf("concurrent dial traffic failed: %v", err)
		}

		st := fetchEdgeDialStats(t, edgeAdminSock)
		if st.TotalPlainBypassBytes != 0 {
			t.Fatalf("total_plain_bypass_bytes = %d, want 0", st.TotalPlainBypassBytes)
		}
		ns, ok := st.Nodes["lan-dial-e2e"]
		if !ok {
			t.Fatalf("missing node stats for lan-dial-e2e: %+v", st.Nodes)
		}
		if ns.EDG2Missing != 0 {
			t.Fatalf("edg2_missing = %d, want 0", ns.EDG2Missing)
		}
		if ns.DedupRatio <= 2.0 {
			t.Fatalf("dedup_ratio = %.2f, want > 2.0", ns.DedupRatio)
		}
		if st.Dial == nil || st.Dial.TotalConns < 6 || st.Dial.BytesIn == 0 || st.Dial.BytesOut == 0 {
			t.Fatalf("unexpected dial stats: %+v", st.Dial)
		}
	})

	// 5. SIGUSR2 seamless hot upgrade with in-flight dial -listen connection.
	t.Run("sigusr2_hot_upgrade_inflight_dial", func(t *testing.T) {
		inflightConn, err := net.DialTimeout("tcp", dialListenAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial inflight conn: %v", err)
		}
		defer inflightConn.Close()
		r := bufio.NewReader(inflightConn)
		if b, err := r.ReadString('\n'); err != nil || b != sshBanner {
			t.Fatalf("inflight banner = %q err=%v", b, err)
		}
		if _, err := inflightConn.Write([]byte("before-sigusr2\n")); err != nil {
			t.Fatalf("write before-sigusr2: %v", err)
		}
		if line, err := r.ReadString('\n'); err != nil || line != "before-sigusr2\n" {
			t.Fatalf("read before-sigusr2 = %q err=%v", line, err)
		}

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
		waitForAdminOK(t, edgeAdminSock, "/readyz?tcp=home-ssh", 10*time.Second)

		// In-flight dial connection opened BEFORE SIGUSR2 remains alive and finishes half-close cleanly.
		if _, err := inflightConn.Write([]byte("after-sigusr2\n")); err != nil {
			t.Fatalf("write after-sigusr2: %v", err)
		}
		if line, err := r.ReadString('\n'); err != nil || line != "after-sigusr2\n" {
			t.Fatalf("read after-sigusr2 = %q err=%v", line, err)
		}
		if err := inflightConn.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatalf("inflight CloseWrite: %v", err)
		}
		trailer, err := io.ReadAll(r)
		if err != nil || string(trailer) != "TRAILER-DONE" {
			t.Fatalf("inflight trailer = %q err=%v", string(trailer), err)
		}
		_ = inflightConn.Close()

		// New connection through dial -listen is seamlessly served by the upgraded child process.
		waitForCondition(t, 10*time.Second, "new dial conn succeeds on upgraded edge child", func() bool {
			c2, err := net.DialTimeout("tcp", dialListenAddr, 3*time.Second)
			if err != nil {
				return false
			}
			defer c2.Close()
			_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
			r2 := bufio.NewReader(c2)
			b2, err := r2.ReadString('\n')
			if err != nil || b2 != sshBanner {
				return false
			}
			if _, err := c2.Write([]byte("post-upgrade-new-conn\n")); err != nil {
				return false
			}
			_ = c2.(*net.TCPConn).CloseWrite()
			got2, err := io.ReadAll(r2)
			return err == nil && string(got2) == "post-upgrade-new-conn\nTRAILER-DONE"
		})

		childStats := fetchEdgeDialStats(t, edgeAdminSock)
		if childStats.Dial == nil || childStats.Dial.TotalConns < 1 {
			t.Fatalf("upgraded child dial stats = %+v, want total_conns >= 1", childStats.Dial)
		}
	})
}

func TestEdgeFabricDialCaddyE2E(t *testing.T) {
	caddyBin := requireCaddy(t)
	efBin := getEdgeFabricBinary(t)
	tmp := shortTempDir(t, "ef-dial-caddy-")

	const sshBanner = "SSH-2.0-Caddy-DialE2E\r\n"
	sshUpstream := startMockSSHUpstream(t, sshBanner)

	certPath, keyPath := writeSelfSignedCert(t, tmp)
	carrierKeyPath := writeKeyFile(t, tmp, "carrier.key", "caddy-carrier-secret-0123456789abcdef")
	dialKeyPath := writeKeyFile(t, tmp, "dial.key", "caddy-dial-secret-fedcba9876543210abcd")
	wrongKeyPath := writeKeyFile(t, tmp, "wrong.key", "wrong-dial-secret-00000000000000000000")

	caddyAdminPort := freeTCPPort(t)
	httpsPort := freeTCPPort(t)
	frontSock := filepath.Join(tmp, "front.sock")
	tunnelSock := filepath.Join(tmp, "tunnel.sock")
	edgeAdminSock := filepath.Join(tmp, "edge-admin.sock")
	lanAdminSock := filepath.Join(tmp, "lan-admin.sock")

	edgeYAML := fmt.Sprintf(`front_listen: "unix://%s"
tunnel_listen: "unix://%s"
tunnel_path: "/api/v1/_sync/carrier"
key_file: %q
admin_sock: %q
dial_path: "/api/v1/_sync/dial"
dial_key_file: %q
dial_allowed_routes:
  - "home-ssh"
  - "unregistered-ssh"
dial_rate_limit_kibps: -1
dial_quota_mib: 1
dial_max_conns: 1
`, frontSock, tunnelSock, carrierKeyPath, edgeAdminSock, dialKeyPath)
	edgeCfgPath := filepath.Join(tmp, "edge.yaml")
	if err := os.WriteFile(edgeCfgPath, []byte(edgeYAML), 0o600); err != nil {
		t.Fatalf("write edge.yaml: %v", err)
	}

	routesYAML := fmt.Sprintf(`tcp_routes:
  - name: "home-ssh"
    upstream: %q
`, sshUpstream.Addr().String())
	routesPath := filepath.Join(tmp, "routes.yaml")
	if err := os.WriteFile(routesPath, []byte(routesYAML), 0o600); err != nil {
		t.Fatalf("write routes.yaml: %v", err)
	}

	caddyfile := fmt.Sprintf(`{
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

	handle /api/v1/_sync/dial {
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
`, caddyAdminPort, httpsPort, certPath, keyPath, tunnelSock, tunnelSock, frontSock)
	caddyfilePath := filepath.Join(tmp, "Caddyfile")
	if err := os.WriteFile(caddyfilePath, []byte(caddyfile), 0o600); err != nil {
		t.Fatalf("write Caddyfile: %v", err)
	}

	edgeProc := startManagedProc(t, "edge", efBin, "edge", "-config", edgeCfgPath)
	waitForAdminOK(t, edgeAdminSock, "/healthz", 10*time.Second)

	caddyProc := startManagedProc(t, "caddy", caddyBin, "run", "--config", caddyfilePath, "--adapter", "caddyfile")
	waitForTCP(t, fmt.Sprintf("127.0.0.1:%d", httpsPort), 10*time.Second)

	lanProc := startManagedProc(t, "lan", efBin, "lan",
		"-node-id", "lan-caddy-dial",
		"-routes", routesPath,
		"-tunnel-url", fmt.Sprintf("https://127.0.0.1:%d/api/v1/_sync/carrier", httpsPort),
		"-key-file", carrierKeyPath,
		"-insecure-skip-verify",
		"-carriers", "2",
		"-admin-sock", lanAdminSock,
	)
	_ = lanProc

	waitForAdminOK(t, edgeAdminSock, "/readyz?tcp=home-ssh", 15*time.Second)

	dialHTTPSURL := fmt.Sprintf("https://127.0.0.1:%d/api/v1/_sync/dial", httpsPort)

	// 1. Authorized TLS 1.3 + HTTP/2 penetration through real Caddy.
	payload := make([]byte, 64*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	cmd := exec.Command(efBin, "dial",
		"-url", dialHTTPSURL,
		"-client-id", "caddy-client",
		"-target", "home-ssh",
		"-key-file", dialKeyPath,
		"-insecure-skip-verify",
	)
	cmd.Stdin = bytes.NewReader(payload)
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("dial over Caddy HTTPS failed: %v\nstderr=%s\ncaddy=%s\nedge=%s",
			err, stderrBuf.String(), caddyProc.Logs(), edgeProc.Logs())
	}
	want := append(append([]byte(sshBanner), payload...), []byte("TRAILER-DONE")...)
	if !bytes.Equal(stdoutBuf.Bytes(), want) {
		t.Fatalf("Caddy dial output mismatch: got %d bytes, want %d bytes", stdoutBuf.Len(), len(want))
	}

	// 2. Non-200 error responses (404 / 502 / 503 / 429) through real Caddy must return swiftly without hanging.
	assertFastDialError := func(name, target, keyFile, wantSubstr string) {
		t.Helper()
		start := time.Now()
		c := exec.Command(efBin, "dial",
			"-url", dialHTTPSURL,
			"-client-id", "caddy-err-"+name,
			"-target", target,
			"-key-file", keyFile,
			"-insecure-skip-verify",
		)
		c.Stdin = bytes.NewReader(nil)
		out, err := c.CombinedOutput()
		elapsed := time.Since(start)
		if err == nil || !strings.Contains(string(out), wantSubstr) {
			t.Fatalf("%s: expected %q, got err=%v elapsed=%v out=%s", name, wantSubstr, err, elapsed, string(out))
		}
		if elapsed > 2*time.Second {
			t.Fatalf("%s: non-200 dial took too long (%v > 2s), out=%s", name, elapsed, string(out))
		}
	}

	// 2a. 404 (wrong HMAC key)
	assertFastDialError("404-wrong-key", "home-ssh", wrongKeyPath, "HTTP 404")

	// 2b. 502 (allowlisted route not registered on LAN)
	assertFastDialError("502-missing-route", "unregistered-ssh", dialKeyPath, "HTTP 502")

	// 2c. 503 (dial_max_conns: 1 saturated by an active in-flight stream)
	{
		holdCmd := exec.Command(efBin, "dial",
			"-url", dialHTTPSURL,
			"-client-id", "caddy-hold",
			"-target", "home-ssh",
			"-key-file", dialKeyPath,
			"-insecure-skip-verify",
		)
		holdIn, err := holdCmd.StdinPipe()
		if err != nil {
			t.Fatalf("hold StdinPipe: %v", err)
		}
		holdOut, err := holdCmd.StdoutPipe()
		if err != nil {
			t.Fatalf("hold StdoutPipe: %v", err)
		}
		if err := holdCmd.Start(); err != nil {
			t.Fatalf("start hold dial: %v", err)
		}
		gotB := make([]byte, len(sshBanner))
		if _, err := io.ReadFull(holdOut, gotB); err != nil {
			t.Fatalf("hold read banner: %v", err)
		}

		assertFastDialError("503-max-conns", "home-ssh", dialKeyPath, "HTTP 503")

		_ = holdIn.Close()
		_, _ = io.Copy(io.Discard, holdOut)
		_ = holdCmd.Wait()
	}

	// 2d. 429 (exhaust 1 MiB bidirectional quota, then verify fast 429 + Retry-After)
	{
		bigPayload := make([]byte, 600*1024)
		_, _ = rand.Read(bigPayload)
		burnCmd := exec.Command(efBin, "dial",
			"-url", dialHTTPSURL,
			"-client-id", "caddy-burn-quota",
			"-target", "home-ssh",
			"-key-file", dialKeyPath,
			"-insecure-skip-verify",
		)
		burnCmd.Stdin = bytes.NewReader(bigPayload)
		_, _ = burnCmd.CombinedOutput()

		assertFastDialError("429-quota", "home-ssh", dialKeyPath, "HTTP 429 (Retry-After=")
	}
}
