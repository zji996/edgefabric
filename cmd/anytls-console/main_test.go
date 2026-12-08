package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zji996/edgefabric/pkg/anytlsconsole"
)

const (
	testCmdSYN            byte = 1
	testCmdPSH            byte = 2
	testCmdSettings       byte = 4
	testCmdUpdatePad      byte = 6
	testCmdSYNACK         byte = 7
	testCmdServerSettings byte = 10
)

func writeFrame(w io.Writer, cmd byte, sid uint32, payload []byte) error {
	var hdr [7]byte
	hdr[0] = cmd
	binary.BigEndian.PutUint32(hdr[1:5], sid)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func readFrame(r io.Reader) (byte, uint32, []byte, error) {
	var hdr [7]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	cmd := hdr[0]
	sid := binary.BigEndian.Uint32(hdr[1:5])
	n := binary.BigEndian.Uint16(hdr[5:7])
	var payload []byte
	if n > 0 {
		payload = make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, 0, nil, err
		}
	}
	return cmd, sid, payload, nil
}

func encodeSocks5IPv4(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host).To4()
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 7)
	buf[0] = 1 // IPv4
	copy(buf[1:5], ip)
	binary.BigEndian.PutUint16(buf[5:7], uint16(port))
	return buf, nil
}

func startLocalEcho(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestServeEndToEnd(t *testing.T) {
	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "state.json")
	adminFile := filepath.Join(tmpDir, "admin.json")
	legacyFile := filepath.Join(tmpDir, "server.password")
	if err := os.WriteFile(legacyFile, []byte("legacy-8443-secret-token\n"), 0o600); err != nil {
		t.Fatalf("write legacy file: %v", err)
	}

	echoAddr, stopEcho := startLocalEcho(t)
	defer stopEcho()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr bytes.Buffer
	readyCh := make(chan serveReadyInfo, 1)
	errCh := make(chan error, 1)

	args := []string{
		"-listen", "127.0.0.1:0",
		"-console-listen", "127.0.0.1:0",
		"-server-name", "console.example.test",
		"-fallback", "",
		"-state-file", stateFile,
		"-admin-file", adminFile,
		"-legacy-password-file", legacyFile,
		"-allow-loopback-outbound",
	}

	go func() {
		errCh <- runServe(ctx, args, &stdout, &stderr, readyCh)
	}()

	var ready serveReadyInfo
	select {
	case ready = <-readyCh:
	case err := <-errCh:
		t.Fatalf("serve exited early: %v (stderr=%s)", err, stderr.String())
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for serve ready")
	}

	if ready.InitPwd == "" {
		t.Fatal("expected initial random admin password on first start")
	}
	if !strings.Contains(stdout.String(), ready.InitPwd) {
		t.Fatalf("expected initial admin password to be printed to stdout")
	}
	if !strings.Contains(stdout.String(), "ssh -N -L") {
		t.Fatalf("expected SSH tunnel hint in stdout")
	}

	info, err := os.Stat(adminFile)
	if err != nil {
		t.Fatalf("stat admin file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("admin.json perms = %o, want 0600", info.Mode().Perm())
	}

	baseURL := "http://" + ready.ConsoleAddr
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}

	// 1. Verify embedded HTML and JS assets are served.
	resp, err := client.Get(baseURL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "AnyTLS Console") {
		t.Fatalf("GET / unexpected status=%d bodyLen=%d", resp.StatusCode, len(body))
	}

	for _, asset := range []string{"/app.js", "/qr.js", "/style.css"} {
		r, err := client.Get(baseURL + asset)
		if err != nil {
			t.Fatalf("GET %s: %v", asset, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d, want 200", asset, r.StatusCode)
		}
	}

	// 2. Login and obtain Session Cookie + CSRF token.
	loginPayload, _ := json.Marshal(map[string]string{"password": ready.InitPwd})
	loginResp, err := client.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(loginPayload))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	var loginData struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(loginResp.Body).Decode(&loginData); err != nil {
		t.Fatalf("decode login: %v", err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK || loginData.CSRFToken == "" {
		t.Fatalf("login failed status=%d csrf=%q", loginResp.StatusCode, loginData.CSRFToken)
	}

	doAPI := func(method, path string, payload any) (*http.Response, []byte) {
		t.Helper()
		var bodyReader io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			bodyReader = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, baseURL+path, bodyReader)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set(anytlsconsole.CSRFHeaderName, loginData.CSRFToken)
		r, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		data, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		return r, data
	}

	// 3. Create a key via REST API.
	createResp, createRaw := doAPI(http.MethodPost, "/api/v1/keys", map[string]any{
		"name": "e2e-client",
		"note": "integration test",
	})
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create key status=%d body=%s", createResp.StatusCode, string(createRaw))
	}
	var created struct {
		Key anytlsconsole.KeyRecord `json:"key"`
	}
	if err := json.Unmarshal(createRaw, &created); err != nil {
		t.Fatalf("decode created key: %v", err)
	}
	if created.Key.ID == "" || created.Key.Secret == "" {
		t.Fatalf("expected non-empty key id and secret")
	}

	// 4. Connect real AnyTLS v2 client and echo data through the server.
	tlsConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", ready.DataAddr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("tls dial data plane: %v", err)
	}
	defer tlsConn.Close()

	sum := sha256.Sum256([]byte(created.Key.Secret))
	var authHdr [34]byte
	copy(authHdr[:32], sum[:])
	binary.BigEndian.PutUint16(authHdr[32:34], 0)
	if _, err := tlsConn.Write(authHdr[:]); err != nil {
		t.Fatalf("write anytls auth: %v", err)
	}

	if err := writeFrame(tlsConn, testCmdSettings, 0, []byte("v=2\nclient=e2e/2.0\npadding-md5=test")); err != nil {
		t.Fatalf("write settings: %v", err)
	}
	_ = tlsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		cmd, _, _, err := readFrame(tlsConn)
		if err != nil {
			t.Fatalf("read server settings: %v", err)
		}
		if cmd == testCmdUpdatePad {
			continue
		}
		if cmd == testCmdServerSettings {
			break
		}
		t.Fatalf("unexpected frame cmd=%d", cmd)
	}

	// Open stream 1 to local echo server.
	socksAddr, err := encodeSocks5IPv4(echoAddr)
	if err != nil {
		t.Fatalf("encode socks5: %v", err)
	}
	if err := writeFrame(tlsConn, testCmdSYN, 1, nil); err != nil {
		t.Fatalf("write SYN: %v", err)
	}
	if err := writeFrame(tlsConn, testCmdPSH, 1, socksAddr); err != nil {
		t.Fatalf("write socks addr: %v", err)
	}
	cmd, sid, synackPayload, err := readFrame(tlsConn)
	if err != nil {
		t.Fatalf("read SYNACK: %v", err)
	}
	if cmd != testCmdSYNACK || sid != 1 || len(synackPayload) != 0 {
		t.Fatalf("unexpected SYNACK: cmd=%d sid=%d err=%q", cmd, sid, string(synackPayload))
	}

	wantMsg := []byte("hello-anytls-console-e2e")
	if err := writeFrame(tlsConn, testCmdPSH, 1, wantMsg); err != nil {
		t.Fatalf("write PSH: %v", err)
	}
	cmd, sid, echoPayload, err := readFrame(tlsConn)
	if err != nil {
		t.Fatalf("read echoed PSH: %v", err)
	}
	if cmd != testCmdPSH || sid != 1 || !bytes.Equal(echoPayload, wantMsg) {
		t.Fatalf("unexpected echo frame: cmd=%d sid=%d payload=%q", cmd, sid, string(echoPayload))
	}

	// 5. Revoke key and verify immediate session kick.
	revResp, revRaw := doAPI(http.MethodPost, "/api/v1/keys/"+created.Key.ID+"/revoke", nil)
	if revResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", revResp.StatusCode, string(revRaw))
	}
	var revResult struct {
		KickedSessions int `json:"kicked_sessions"`
	}
	_ = json.Unmarshal(revRaw, &revResult)
	if revResult.KickedSessions != 1 {
		t.Fatalf("kicked_sessions = %d, want 1", revResult.KickedSessions)
	}

	// The kicked TLS connection should return EOF/error promptly.
	_ = tlsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var probe [1]byte
	if _, err := tlsConn.Read(probe[:]); err == nil {
		t.Fatal("expected kicked AnyTLS connection to close")
	}

	// 6. Import legacy :8443 password via API (and verify idempotency).
	impResp, impRaw := doAPI(http.MethodPost, "/api/v1/keys/import-legacy", map[string]string{
		"name": "legacy-default",
	})
	if impResp.StatusCode != http.StatusCreated {
		t.Fatalf("import-legacy status=%d body=%s", impResp.StatusCode, string(impRaw))
	}
	impResp2, impRaw2 := doAPI(http.MethodPost, "/api/v1/keys/import-legacy", map[string]string{
		"name": "legacy-default",
	})
	if impResp2.StatusCode != http.StatusOK {
		t.Fatalf("second import-legacy status=%d body=%s", impResp2.StatusCode, string(impRaw2))
	}

	// 7. Graceful shutdown.
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("serve returned error on graceful shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown")
	}
}

func TestResetAdminAndImportLegacyCLI(t *testing.T) {
	tmpDir := t.TempDir()
	adminFile := filepath.Join(tmpDir, "admin.json")
	stateFile := filepath.Join(tmpDir, "state.json")
	legacyFile := filepath.Join(tmpDir, "server.password")
	if err := os.WriteFile(legacyFile, []byte("cli-legacy-secret\n"), 0o600); err != nil {
		t.Fatalf("write legacy file: %v", err)
	}

	var out bytes.Buffer
	if err := runResetAdmin([]string{"-admin-file", adminFile, "-password", "MyStrongPass!123"}, &out); err != nil {
		t.Fatalf("runResetAdmin explicit: %v", err)
	}
	raw, err := os.ReadFile(adminFile)
	if err != nil {
		t.Fatalf("read admin.json: %v", err)
	}
	var cred adminCredentialFile
	if err := json.Unmarshal(raw, &cred); err != nil {
		t.Fatalf("unmarshal admin.json: %v", err)
	}
	if !anytlsconsole.VerifyPassword("MyStrongPass!123", cred.PasswordHash) {
		t.Fatal("VerifyPassword failed for explicitly reset password")
	}

	out.Reset()
	if err := runResetAdmin([]string{"-admin-file", adminFile}, &out); err != nil {
		t.Fatalf("runResetAdmin random: %v", err)
	}
	if !strings.Contains(out.String(), "new admin password:") {
		t.Fatalf("expected generated password output, got: %s", out.String())
	}

	out.Reset()
	if err := runImportLegacy([]string{
		"-state-file", stateFile,
		"-legacy-password-file", legacyFile,
		"-name", "legacy-default",
	}, &out); err != nil {
		t.Fatalf("runImportLegacy: %v", err)
	}
	if !strings.Contains(out.String(), "imported legacy key") {
		t.Fatalf("unexpected import-legacy output: %s", out.String())
	}
}

func TestReverseDependencyIsolation(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join(".", "..", ".."))
	cmd := exec.Command("go", "list", "-f", "{{.ImportPath}} -> {{.Imports}}",
		"./cmd/edgefabric/...",
		"./internal/edge/...",
		"./internal/lan/...",
		"./internal/edgemux/...",
		"./pkg/edg2/...",
		"./pkg/webpstage/...",
	)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list failed: %v\n%s", err, string(out))
	}
	if strings.Contains(string(out), "anytlsconsole") {
		t.Fatalf("core edgefabric packages must never import anytlsconsole:\n%s", string(out))
	}
}
