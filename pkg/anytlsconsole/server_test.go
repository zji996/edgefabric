package anytlsconsole

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startEchoServer starts a local TCP echo server on 127.0.0.1:0.
func startEchoServer(t *testing.T) (string, func()) {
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

// startFallbackCaptureServer starts a TCP server that records every connection's received bytes
// and replies with "FALLBACK_OK" once the client closes its write side or after receiving expected bytes.
func startFallbackCaptureServer(t *testing.T) (string, <-chan []byte, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fallback: %v", err)
	}
	captured := make(chan []byte, 16)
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
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				data, _ := io.ReadAll(conn)
				captured <- data
			}(c)
		}
	}()
	return ln.Addr().String(), captured, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

type testV2Client struct {
	conn *tls.Conn
}

func dialAnyTLSV2(t *testing.T, serverAddr, secret string, padLen int, padMD5 string) (*testV2Client, map[string]string, bool) {
	t.Helper()
	cli, _, settings, gotUpdatePad := dialAnyTLSV2WithExtra(t, serverAddr, secret, padLen, padMD5, nil)
	return cli, settings, gotUpdatePad
}

func dialAnyTLSV2WithExtra(t *testing.T, serverAddr, secret string, padLen int, padMD5 string, extra map[string]string) (*testV2Client, []byte, map[string]string, bool) {
	t.Helper()
	tlsConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", serverAddr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}

	// Send AnyTLS auth header: [32B sha256(secret)][2B padLen][pad bytes]
	sum := sha256.Sum256([]byte(secret))
	authBuf := make([]byte, 34+padLen)
	copy(authBuf[:32], sum[:])
	binary.BigEndian.PutUint16(authBuf[32:34], uint16(padLen))
	for i := 0; i < padLen; i++ {
		authBuf[34+i] = byte(i)
	}
	if _, err := tlsConn.Write(authBuf); err != nil {
		_ = tlsConn.Close()
		t.Fatalf("write auth header: %v", err)
	}

	// Send cmdSettings (v=2)
	kv := map[string]string{
		"v":           "2",
		"client":      "anytls-test/2.0",
		"padding-md5": padMD5,
	}
	for k, v := range extra {
		kv[k] = v
	}
	settingsPayload := encodeKVMap(kv)
	if err := writeTestFrame(tlsConn, cmdSettings, 0, settingsPayload); err != nil {
		_ = tlsConn.Close()
		t.Fatalf("write settings: %v", err)
	}

	// Read frames until cmdServerSettings arrives (may receive cmdUpdatePad first if md5 differs).
	_ = tlsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var gotUpdatePad bool
	var rawServerSettings []byte
	var serverSettings map[string]string
	for {
		cmd, _, payload, err := readTestFrame(tlsConn)
		if err != nil {
			_ = tlsConn.Close()
			t.Fatalf("read server settings: %v", err)
		}
		if cmd == cmdUpdatePad {
			gotUpdatePad = true
			continue
		}
		if cmd == cmdServerSettings {
			rawServerSettings = append([]byte(nil), payload...)
			serverSettings = parseKVMap(payload)
			break
		}
		_ = tlsConn.Close()
		t.Fatalf("unexpected frame cmd=%d while awaiting server settings", cmd)
	}
	_ = tlsConn.SetReadDeadline(time.Time{})
	return &testV2Client{conn: tlsConn}, rawServerSettings, serverSettings, gotUpdatePad
}

func (c *testV2Client) Close() error { return c.conn.Close() }

func (c *testV2Client) Heartbeat(t *testing.T, seq uint32) {
	t.Helper()
	if err := writeTestFrame(c.conn, cmdHeartRequest, seq, nil); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	cmd, sid, payload, err := readTestFrame(c.conn)
	_ = c.conn.SetReadDeadline(time.Time{})
	if err != nil {
		t.Fatalf("read heartbeat response: %v", err)
	}
	if cmd != cmdHeartResponse || sid != seq || len(payload) != 0 {
		t.Fatalf("unexpected heartbeat response: cmd=%d sid=%d len=%d", cmd, sid, len(payload))
	}
}

func (c *testV2Client) OpenStream(t *testing.T, sid uint32, destAddr string) {
	t.Helper()
	socksAddr, err := encodeSocksAddr(destAddr)
	if err != nil {
		t.Fatalf("encode socks addr: %v", err)
	}
	if err := writeTestFrame(c.conn, cmdSYN, sid, nil); err != nil {
		t.Fatalf("write SYN: %v", err)
	}
	if err := writeTestFrame(c.conn, cmdPSH, sid, socksAddr); err != nil {
		t.Fatalf("write socks addr PSH: %v", err)
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	cmd, rsid, payload, err := readTestFrame(c.conn)
	_ = c.conn.SetReadDeadline(time.Time{})
	if err != nil {
		t.Fatalf("read SYNACK: %v", err)
	}
	if cmd != cmdSYNACK || rsid != sid || len(payload) != 0 {
		t.Fatalf("unexpected SYNACK: cmd=%d sid=%d err=%q", cmd, rsid, string(payload))
	}
}

func (c *testV2Client) Echo(t *testing.T, sid uint32, msg []byte) []byte {
	t.Helper()
	if err := writeTestFrame(c.conn, cmdPSH, sid, msg); err != nil {
		t.Fatalf("write PSH: %v", err)
	}
	var got bytes.Buffer
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer c.conn.SetReadDeadline(time.Time{})
	for got.Len() < len(msg) {
		cmd, rsid, payload, err := readTestFrame(c.conn)
		if err != nil {
			t.Fatalf("read PSH echo: %v", err)
		}
		if cmd != cmdPSH || rsid != sid {
			t.Fatalf("unexpected frame during echo: cmd=%d sid=%d", cmd, rsid)
		}
		got.Write(payload)
	}
	return got.Bytes()
}

func writeTestFrame(w io.Writer, cmd byte, sid uint32, payload []byte) error {
	buf := make([]byte, frameHeaderSize+len(payload))
	encodeFrameHeader(buf, cmd, sid, uint16(len(payload)))
	copy(buf[frameHeaderSize:], payload)
	_, err := w.Write(buf)
	return err
}

func readTestFrame(r io.Reader) (byte, uint32, []byte, error) {
	var hdr rawFrameHeader
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	var payload []byte
	if hdr.length() > 0 {
		payload = make([]byte, hdr.length())
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, 0, nil, err
		}
	}
	return hdr.cmd(), hdr.sid(), payload, nil
}

func TestAnyTLSV2EndToEndMultiKeyRevokeAndFallback(t *testing.T) {
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	fbAddr, fbCaptured, stopFB := startFallbackCaptureServer(t)
	defer stopFB()

	statePath := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(StoreConfig{StatePath: statePath, FlushInterval: 50 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	srv, err := NewServer(store, ServerConfig{
		ListenAddr:            "127.0.0.1:0",
		FallbackAddr:          fbAddr,
		AllowLoopbackOutbound: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ln)
	}()
	defer func() {
		_ = srv.Close()
		<-serveDone
	}()

	srvAddr := ln.Addr().String()

	// 1. Dynamically add Key A and Key B without restarting the server.
	keyA, err := store.CreateKey(CreateKeyRequest{Name: "user-a", Secret: "secret-key-alpha-12345"}, "admin")
	if err != nil {
		t.Fatalf("CreateKey A: %v", err)
	}
	keyB, err := store.CreateKey(CreateKeyRequest{Name: "user-b", Secret: "secret-key-beta-67890"}, "admin")
	if err != nil {
		t.Fatalf("CreateKey B: %v", err)
	}

	// Client A connects with mismatched pad md5 (verifies cmdUpdatePad + cmdServerSettings).
	clientA, settingsA, gotUpdatePad := dialAnyTLSV2(t, srvAddr, keyA.Secret, 30, "00000000000000000000000000000000")
	defer clientA.Close()
	if !gotUpdatePad {
		t.Fatalf("expected server to send cmdUpdatePad on mismatched padding-md5")
	}
	if settingsA["v"] != "2" {
		t.Fatalf("expected server v=2, got %v", settingsA)
	}
	clientA.Heartbeat(t, 42)
	clientA.OpenStream(t, 1, echoAddr)

	// Client B connects with matching pad md5.
	clientB, settingsB, gotUpdatePadB := dialAnyTLSV2(t, srvAddr, keyB.Secret, 16, defaultPktPadRulesMD5)
	defer clientB.Close()
	if gotUpdatePadB {
		t.Fatalf("did not expect cmdUpdatePad when padding-md5 matches")
	}
	if settingsB["v"] != "2" {
		t.Fatalf("expected server v=2 for client B, got %v", settingsB)
	}
	clientB.OpenStream(t, 1, echoAddr)

	// Send bidirectional data on both A and B.
	payloadA := []byte("hello-from-key-a-bidirectional-test")
	if got := clientA.Echo(t, 1, payloadA); !bytes.Equal(got, payloadA) {
		t.Fatalf("echo A mismatch: got %q want %q", got, payloadA)
	}
	payloadB := []byte("hello-from-key-b-still-alive")
	if got := clientB.Echo(t, 1, payloadB); !bytes.Equal(got, payloadB) {
		t.Fatalf("echo B mismatch: got %q want %q", got, payloadB)
	}

	// Verify live stats: ActiveConns, BytesUp, BytesDown, LastSeenAt.
	snapA, ok := store.GetKey(keyA.ID)
	if !ok {
		t.Fatalf("GetKey A not found")
	}
	if snapA.ActiveConns != 1 {
		t.Fatalf("expected Key A ActiveConns=1, got %d", snapA.ActiveConns)
	}
	if snapA.BytesUp < int64(len(payloadA)) || snapA.BytesDown < int64(len(payloadA)) {
		t.Fatalf("expected Key A traffic >= %d, got up=%d down=%d", len(payloadA), snapA.BytesUp, snapA.BytesDown)
	}
	if snapA.LastSeenAt == nil {
		t.Fatalf("expected Key A LastSeenAt to be set")
	}

	// 2. Revoke Key A online and kick active sessions -> clientA must disconnect within <200ms.
	readErrCh := make(chan error, 1)
	go func() {
		var buf [64]byte
		_, err := clientA.conn.Read(buf[:])
		readErrCh <- err
	}()

	startKick := time.Now()
	if _, err := store.SetKeyStatus(keyA.ID, KeyStatusRevoked, "admin"); err != nil {
		t.Fatalf("SetKeyStatus revoked: %v", err)
	}
	kicked := srv.Tracker().KickKey(keyA.ID)
	if kicked != 1 {
		t.Fatalf("expected kicked=1, got %d", kicked)
	}
	select {
	case err := <-readErrCh:
		if err == nil {
			t.Fatalf("expected clientA read to fail after revoke kick")
		}
		if elapsed := time.Since(startKick); elapsed > 200*time.Millisecond {
			t.Fatalf("kick disconnect took %v (>200ms)", elapsed)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("timed out waiting for clientA to be kicked")
	}

	// Reconnecting with revoked Key A must fail and fall back to fallback server.
	tlsRevoked, err := tls.Dial("tcp", srvAddr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("dial revoked tls: %v", err)
	}
	revokedSum := sha256.Sum256([]byte(keyA.Secret))
	revokedProbe := append(revokedSum[:], 0x00, 0x00)
	revokedProbe = append(revokedProbe, []byte("REVOKED_TAIL")...)
	_, _ = tlsRevoked.Write(revokedProbe)
	_ = tlsRevoked.CloseWrite()
	_ = tlsRevoked.Close()

	select {
	case fbData := <-fbCaptured:
		if !bytes.Equal(fbData, revokedProbe) {
			t.Fatalf("revoked key fallback bytes mismatch: got %x want %x", fbData, revokedProbe)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for revoked key fallback capture")
	}

	// 3. Key B must remain completely unaffected and continue echoing data.
	payloadB2 := []byte("key-b-unaffected-after-key-a-revoked")
	if got := clientB.Echo(t, 1, payloadB2); !bytes.Equal(got, payloadB2) {
		t.Fatalf("echo B after A revoke mismatch: got %q want %q", got, payloadB2)
	}

	// 4. Expired key and traffic-quota-exceeded key must be rejected and fall back.
	past := time.Now().UTC().Add(-time.Minute)
	expiredKey, err := store.CreateKey(CreateKeyRequest{
		Name:      "expired",
		Secret:    "expired-secret-key",
		ExpiresAt: &past,
	}, "admin")
	if err != nil {
		t.Fatalf("CreateKey expired: %v", err)
	}
	quotaKey, err := store.CreateKey(CreateKeyRequest{
		Name:              "quota-tight",
		Secret:            "quota-tight-secret",
		TrafficLimitBytes: 100,
	}, "admin")
	if err != nil {
		t.Fatalf("CreateKey quota: %v", err)
	}
	// Pre-exhaust quotaKey traffic via internal liveKey counter.
	store.mu.Lock()
	store.keysByID[quotaKey.ID].bytesUp.Store(100)
	store.mu.Unlock()

	for _, tc := range []struct {
		name   string
		secret string
		tail   string
	}{
		{"expired", expiredKey.Secret, "EXPIRED_TAIL"},
		{"quota", quotaKey.Secret, "QUOTA_TAIL"},
		{"wrong-password", "totally-wrong-secret", "WRONG_PWD_TAIL"},
	} {
		tcConn, err := tls.Dial("tcp", srvAddr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
		if err != nil {
			t.Fatalf("%s tls dial: %v", tc.name, err)
		}
		h := sha256.Sum256([]byte(tc.secret))
		msg := append(h[:], 0x00, 0x00)
		msg = append(msg, []byte(tc.tail)...)
		_, _ = tcConn.Write(msg)
		_ = tcConn.CloseWrite()
		_ = tcConn.Close()

		select {
		case got := <-fbCaptured:
			if !bytes.Equal(got, msg) {
				t.Fatalf("%s fallback mismatch: got %q want %q", tc.name, got, msg)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s timed out waiting for fallback", tc.name)
		}
	}

	// 5. Non-TLS (!= 0x16) raw HTTP connection transparently replays exact original bytes to fallback.
	rawConn, err := net.DialTimeout("tcp", srvAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial raw non-TLS: %v", err)
	}
	rawHTTP := []byte("GET /healthz HTTP/1.1\r\nHost: example.local\r\n\r\n")
	if _, err := rawConn.Write(rawHTTP); err != nil {
		t.Fatalf("write raw HTTP: %v", err)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_ = rawConn.Close()

	select {
	case got := <-fbCaptured:
		if !bytes.Equal(got, rawHTTP) {
			t.Fatalf("non-TLS fallback mismatch: got %q want %q", got, rawHTTP)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for non-TLS fallback")
	}

	// Ensure clean shutdown of clientB decrements ActiveConns back to 0.
	_ = clientB.Close()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		snapB, _ := store.GetKey(keyB.ID)
		if snapB.ActiveConns == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	snapB, _ := store.GetKey(keyB.ID)
	if snapB.ActiveConns != 0 {
		t.Fatalf("expected Key B ActiveConns=0 after close, got %d", snapB.ActiveConns)
	}
	if !strings.HasPrefix(snapB.SHA256Hex, "") || len(snapB.SHA256Hex) != 64 {
		t.Fatalf("invalid sha256_hex: %q", snapB.SHA256Hex)
	}
}

func TestOutboundBlocksLoopbackAndLinkLocalByDefault(t *testing.T) {
	// Start a local listener simulating the console bound to 127.0.0.1.
	consoleLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock console: %v", err)
	}
	defer consoleLn.Close()

	accepted := make(chan struct{}, 1)
	go func() {
		for {
			c, err := consoleLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
			select {
			case accepted <- struct{}{}:
			default:
			}
		}
	}()

	store, err := NewStore(StoreConfig{StatePath: filepath.Join(t.TempDir(), "state.json")})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	key, err := store.CreateKey(CreateKeyRequest{Name: "proxy-user", Secret: "normal-proxy-user-secret"}, "admin")
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	// Default ServerConfig: AllowLoopbackOutbound is false.
	srv, err := NewServer(store, ServerConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		<-done
	}()

	client, _, _ := dialAnyTLSV2(t, ln.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5)
	defer client.Close()

	_, consolePort, err := net.SplitHostPort(consoleLn.Addr().String())
	if err != nil {
		t.Fatalf("split console addr: %v", err)
	}

	blockedTargets := []string{
		consoleLn.Addr().String(),
		"127.0.0.2:19443",
		"[::1]:19443",
		"localhost:" + consolePort,
		"sub.localhost:" + consolePort,
		"169.254.169.254:80",
		"0.0.0.0:19443",
	}

	for i, target := range blockedTargets {
		sid := uint32(i + 1)
		socksAddr, err := encodeSocksAddr(target)
		if err != nil {
			t.Fatalf("encodeSocksAddr(%q): %v", target, err)
		}
		if err := writeTestFrame(client.conn, cmdSYN, sid, nil); err != nil {
			t.Fatalf("write SYN for %q: %v", target, err)
		}
		if err := writeTestFrame(client.conn, cmdPSH, sid, socksAddr); err != nil {
			t.Fatalf("write PSH for %q: %v", target, err)
		}

		// Expect cmdSYNACK with non-empty blocked error message (and possibly cmdFIN after).
		_ = client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		gotBlockedErr := false
		for !gotBlockedErr {
			cmd, rsid, payload, err := readTestFrame(client.conn)
			if err != nil {
				t.Fatalf("read response for %q: %v", target, err)
			}
			if cmd == cmdFIN && rsid == sid {
				continue
			}
			if cmd == cmdSYNACK && rsid == sid {
				if !strings.Contains(string(payload), "blocked") {
					t.Fatalf("expected blocked error in SYNACK for %q, got %q", target, string(payload))
				}
				gotBlockedErr = true
			}
		}
		_ = client.conn.SetReadDeadline(time.Time{})
	}

	select {
	case <-accepted:
		t.Fatalf("mock 127.0.0.1 console listener should never have received a connection")
	case <-time.After(50 * time.Millisecond):
	}
}

func writeTestCertPair(t *testing.T, certPath, keyPath, commonName string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		DNSNames:              []string{commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

func TestServerTLSCertHotReload(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "server.crt")
	keyPath := filepath.Join(tmpDir, "server.key")
	writeTestCertPair(t, certPath, keyPath, "cert-a.example.test")

	store, err := NewStore(StoreConfig{})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	key, err := store.CreateKey(CreateKeyRequest{Name: "tls-reload"}, "test")
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	srv, err := NewServer(store, ServerConfig{
		ListenAddr: "127.0.0.1:0",
		CertFile:   certPath,
		KeyFile:    keyPath,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if srv.TLSMode() != "custom" {
		t.Fatalf("expected tls_mode=custom, got %q", srv.TLSMode())
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		<-done
	}()

	// Existing connection on cert A stays alive across reload.
	c1, _, _ := dialAnyTLSV2(t, ln.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5)
	defer c1.Close()
	if cn := c1.conn.ConnectionState().PeerCertificates[0].Subject.CommonName; cn != "cert-a.example.test" {
		t.Fatalf("expected cert-a.example.test, got %q", cn)
	}

	// Replace cert files with cert B and advance mtime so hot-reload triggers immediately.
	writeTestCertPair(t, certPath, keyPath, "cert-b.example.test")
	future := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)

	c2, _, _ := dialAnyTLSV2(t, ln.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5)
	defer c2.Close()
	if cn := c2.conn.ConnectionState().PeerCertificates[0].Subject.CommonName; cn != "cert-b.example.test" {
		t.Fatalf("expected hot-reloaded cert-b.example.test, got %q", cn)
	}

	// Existing connection c1 still works without dropping.
	c1.Heartbeat(t, 42)
}

func TestServerMaxConnsAndCounters(t *testing.T) {
	store, err := NewStore(StoreConfig{})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	key, err := store.CreateKey(CreateKeyRequest{
		Name:     "limited-conns",
		MaxConns: 1,
	}, "test")
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	srv, err := NewServer(store, ServerConfig{
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		<-done
	}()

	// Non-TLS probe increments fallback_count.
	rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial raw: %v", err)
	}
	_, _ = rawConn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	_ = rawConn.Close()

	// Invalid secret increments auth_fail_count and fallback_count.
	badTLS, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("dial bad tls: %v", err)
	}
	badSum := sha256.Sum256([]byte("wrong-secret"))
	var badHdr [34]byte
	copy(badHdr[:32], badSum[:])
	_, _ = badTLS.Write(badHdr[:])
	_ = badTLS.Close()

	// First authenticated connection succeeds.
	c1, _, _ := dialAnyTLSV2(t, ln.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5)
	c1.Heartbeat(t, 1)

	// Second concurrent connection on same key (max_conns=1) must be rejected cleanly.
	tls2, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("dial second tls: %v", err)
	}
	sum := sha256.Sum256([]byte(key.Secret))
	var hdr [34]byte
	copy(hdr[:32], sum[:])
	_, _ = tls2.Write(hdr[:])
	_ = writeTestFrame(tls2, cmdSettings, 0, encodeKVMap(map[string]string{"v": "2"}))
	_ = tls2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, _, err := readTestFrame(tls2); err == nil {
		_ = tls2.Close()
		t.Fatalf("expected second connection to be rejected by max_conns=1")
	}
	_ = tls2.Close()

	// Closing first connection allows a new connection to succeed.
	_ = c1.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.Tracker().ActiveSessions(key.ID) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	c3, _, _ := dialAnyTLSV2(t, ln.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5)
	defer c3.Close()
	c3.Heartbeat(t, 2)

	if srv.FallbackCount() < 2 {
		t.Fatalf("expected fallback_count >= 2, got %d", srv.FallbackCount())
	}
	if srv.AuthFailCount() < 1 {
		t.Fatalf("expected auth_fail_count >= 1, got %d", srv.AuthFailCount())
	}
}

func TestServerDedupArpaBackendPassthroughAndDenyWithoutDNS(t *testing.T) {
	// Case 1: Unconfigured dedup_backend must reject dedup.anytls.arpa without calling DialContext (no DNS).
	store1, _ := NewStore(StoreConfig{})
	defer store1.Close()
	key1, _ := store1.CreateKey(CreateKeyRequest{Name: "dedup-deny"}, "test")

	var dialCalled atomic.Bool
	srvDeny, err := NewServer(store1, ServerConfig{
		ListenAddr: "127.0.0.1:0",
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalled.Store(true)
			return nil, io.EOF
		},
	})
	if err != nil {
		t.Fatalf("NewServer deny: %v", err)
	}
	if srvDeny.DedupBackendEnabled() {
		t.Fatalf("expected DedupBackendEnabled=false")
	}
	lnDeny, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srvDeny.Serve(lnDeny) }()
	defer srvDeny.Close()

	cDeny, _, _ := dialAnyTLSV2(t, lnDeny.Addr().String(), key1.Secret, 8, defaultPktPadRulesMD5)
	defer cDeny.Close()
	socksAddr, err := encodeSocksAddr("DEDUP.ANYTLS.ARPA.:443")
	if err != nil {
		t.Fatalf("encodeSocksAddr: %v", err)
	}
	_ = writeTestFrame(cDeny.conn, cmdSYN, 1, nil)
	_ = writeTestFrame(cDeny.conn, cmdPSH, 1, socksAddr)
	_ = cDeny.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotErr := false
	for !gotErr {
		cmd, sid, payload, err := readTestFrame(cDeny.conn)
		if err != nil {
			t.Fatalf("read SYNACK: %v", err)
		}
		if cmd == cmdSYNACK && sid == 1 && len(payload) > 0 {
			gotErr = true
		}
	}
	if dialCalled.Load() {
		t.Fatalf("DialContext must NEVER be called for dedup.anytls.arpa when dedup_backend is unconfigured")
	}

	// Case 2: Configured unix: dedup_backend echoes traffic cleanly even with AllowLoopbackOutbound=false.
	sockPath := filepath.Join(t.TempDir(), "dedup.sock")
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer unixLn.Close()
	go func() {
		for {
			c, err := unixLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	store2, _ := NewStore(StoreConfig{})
	defer store2.Close()
	key2, _ := store2.CreateKey(CreateKeyRequest{Name: "dedup-unix"}, "test")

	srvUnix, err := NewServer(store2, ServerConfig{
		ListenAddr:            "127.0.0.1:0",
		DedupBackend:          "unix:" + sockPath,
		AllowLoopbackOutbound: false,
	})
	if err != nil {
		t.Fatalf("NewServer unix: %v", err)
	}
	if !srvUnix.DedupBackendEnabled() {
		t.Fatalf("expected DedupBackendEnabled=true")
	}
	lnUnix, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srvUnix.Serve(lnUnix) }()
	defer srvUnix.Close()

	cUnix, _, _ := dialAnyTLSV2(t, lnUnix.Addr().String(), key2.Secret, 8, defaultPktPadRulesMD5)
	defer cUnix.Close()
	socksUnix, _ := encodeSocksAddr("Dedup.AnyTLS.Arpa.:8443")
	_ = writeTestFrame(cUnix.conn, cmdSYN, 7, nil)
	_ = writeTestFrame(cUnix.conn, cmdPSH, 7, socksUnix)
	_ = cUnix.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	cmd, sid, payload, err := readTestFrame(cUnix.conn)
	if err != nil || cmd != cmdSYNACK || sid != 7 || len(payload) != 0 {
		t.Fatalf("expected empty SYNACK success for dedup unix backend, got cmd=%d sid=%d payload=%q err=%v", cmd, sid, string(payload), err)
	}
	msg := []byte("hello-dedup-unix-backend")
	_ = writeTestFrame(cUnix.conn, cmdPSH, 7, msg)
	cmd, sid, payload, err = readTestFrame(cUnix.conn)
	if err != nil || cmd != cmdPSH || sid != 7 || !bytes.Equal(payload, msg) {
		t.Fatalf("unexpected echo from unix dedup backend: cmd=%d sid=%d payload=%q err=%v", cmd, sid, string(payload), err)
	}
	_ = writeTestFrame(cUnix.conn, cmdFIN, 7, nil)

	// Verify 5s sliding window rate is populated on the key and store summary.
	snap, _ := store2.GetKey(key2.ID)
	if snap.RateUpBps <= 0 || snap.RateDownBps <= 0 {
		t.Fatalf("expected non-zero 5s sliding-window rates, got up=%d down=%d", snap.RateUpBps, snap.RateDownBps)
	}
}

func TestClientSupportsDedup(t *testing.T) {
	cases := []struct {
		name     string
		settings map[string]string
		want     bool
	}{
		{name: "nil", settings: nil, want: false},
		{name: "empty", settings: map[string]string{"v": "2"}, want: false},
		{name: "blank-caps", settings: map[string]string{"caps": "  "}, want: false},
		{name: "plain-dedup", settings: map[string]string{"caps": "dedup"}, want: true},
		{name: "dedup-protos", settings: map[string]string{"caps": "dedup:edg2,edg2_stream"}, want: true},
		{name: "mixed-caps", settings: map[string]string{"caps": "uot, dedup:edg2"}, want: true},
		{name: "unrelated-prefix", settings: map[string]string{"caps": "dedup2,my-dedup"}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClientSupportsDedup(tc.settings); got != tc.want {
				t.Fatalf("ClientSupportsDedup(%v) = %v, want %v", tc.settings, got, tc.want)
			}
		})
	}
}

func startMockDedupHealthServer(t *testing.T, network, addr string, headers map[string]string) (*atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatalf("listen mock dedup health (%s %s): %v", network, addr, err)
	}
	var hits atomic.Int32
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/health" {
				http.NotFound(w, r)
				return
			}
			hits.Add(1)
			for k, v := range headers {
				w.Header().Set(k, v)
			}
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	return &hits, func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func TestServerDedupHandshakeLegacyClientByteExact(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "dedup-legacy.sock")
	hits, stopHealth := startMockDedupHealthServer(t, "unix", sockPath, map[string]string{
		"X-Edge-Dedup-Epoch": "7",
		"Domains":            "a.example.com",
	})
	defer stopHealth()

	store, _ := NewStore(StoreConfig{})
	defer store.Close()
	key, _ := store.CreateKey(CreateKeyRequest{Name: "legacy-v2"}, "test")

	srv, err := NewServer(store, ServerConfig{
		ListenAddr:   "127.0.0.1:0",
		DedupBackend: "unix:" + sockPath,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cli, raw, parsed, _ := dialAnyTLSV2WithExtra(t, ln.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5, nil)
	defer cli.Close()

	if string(raw) != "v=2" {
		t.Fatalf("legacy client must receive exact payload %q, got %q (parsed=%v)", "v=2", string(raw), parsed)
	}
	if hits.Load() != 0 {
		t.Fatalf("legacy client handshake must not probe dedup health backend, got %d hits", hits.Load())
	}
}

func TestServerDedupHandshakeNewClientWithoutDedupBackend(t *testing.T) {
	store, _ := NewStore(StoreConfig{})
	defer store.Close()
	key, _ := store.CreateKey(CreateKeyRequest{Name: "new-no-backend"}, "test")

	srv, err := NewServer(store, ServerConfig{
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cli, raw, parsed, _ := dialAnyTLSV2WithExtra(t, ln.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5, map[string]string{
		"caps": "dedup:edg2,edg2_stream",
	})
	defer cli.Close()

	if string(raw) != "v=2" {
		t.Fatalf("server without dedup_backend must reply exact %q, got %q (parsed=%v)", "v=2", string(raw), parsed)
	}
	if _, exists := parsed["dedup"]; exists {
		t.Fatalf("unexpected dedup key in cmdServerSettings: %v", parsed)
	}
}

func TestServerDedupHandshakeNewClientWithDedupBackend(t *testing.T) {
	domains := "a.example.com,b.example.com"
	sum := sha256.Sum256([]byte(domains))
	wantHash := hex.EncodeToString(sum[:4])

	// Subcase 1: unix socket mock /health with X-Edge-Dedup-Epoch + Domains (no edg2_stream frame advertised).
	sockPath := filepath.Join(t.TempDir(), "dedup-health.sock")
	hits, stopHealth := startMockDedupHealthServer(t, "unix", sockPath, map[string]string{
		"X-Edge-Dedup-Epoch":  "42",
		"X-Edge-Dedup-Frames": "2",
		"Domains":             domains,
	})
	defer stopHealth()

	store, _ := NewStore(StoreConfig{})
	defer store.Close()
	key, _ := store.CreateKey(CreateKeyRequest{Name: "new-with-backend"}, "test")

	srv, err := NewServer(store, ServerConfig{
		ListenAddr:   "127.0.0.1:0",
		DedupBackend: "unix:" + sockPath,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cli1, _, settings1, _ := dialAnyTLSV2WithExtra(t, ln.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5, map[string]string{
		"caps": "dedup:edg2,edg2_stream",
	})
	defer cli1.Close()

	for k, want := range map[string]string{
		"v":                  "2",
		"dedup":              "1",
		"dedup-proto":        "edg2",
		"dedup-target":       "dedup.anytls.arpa",
		"dedup-epoch":        "42",
		"dedup-domains-hash": wantHash,
	} {
		if got := settings1[k]; got != want {
			t.Fatalf("settings1[%q] = %q, want %q (all=%v)", k, got, want, settings1)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 health probe on cold cache, got %d", hits.Load())
	}

	// Second handshake within TTL must hit cache without extra health probe.
	cli2, _, settings2, _ := dialAnyTLSV2WithExtra(t, ln.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5, map[string]string{
		"caps": "dedup",
	})
	defer cli2.Close()
	if settings2["dedup-epoch"] != "42" || settings2["dedup-domains-hash"] != wantHash || settings2["dedup-proto"] != "edg2" {
		t.Fatalf("expected cached dedup metadata on second handshake, got %v", settings2)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cached health metadata (hits=1), got %d", hits.Load())
	}

	// Subcase 2: unreachable external dedup_backend without builtin stream MUST NOT advertise dedup=1.
	store2, _ := NewStore(StoreConfig{})
	defer store2.Close()
	key2, _ := store2.CreateKey(CreateKeyRequest{Name: "degrade"}, "test")

	srvDegrade, err := NewServer(store2, ServerConfig{
		ListenAddr:   "127.0.0.1:0",
		DedupBackend: "unix:" + filepath.Join(t.TempDir(), "missing.sock"),
	})
	if err != nil {
		t.Fatalf("NewServer degrade: %v", err)
	}
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srvDegrade.Serve(ln2) }()
	defer srvDegrade.Close()

	cli3, raw3, settings3, _ := dialAnyTLSV2WithExtra(t, ln2.Addr().String(), key2.Secret, 8, defaultPktPadRulesMD5, map[string]string{
		"caps": "dedup:edg2,edg2_stream",
	})
	defer cli3.Close()

	if string(raw3) != "v=2" {
		t.Fatalf("unreachable external dedup_backend without builtin must reply exact %q, got %q (all=%v)", "v=2", string(raw3), settings3)
	}
	if _, hasDedup := settings3["dedup"]; hasDedup {
		t.Fatalf("must not advertise dedup=1 when external backend is down and builtin is disabled: %v", settings3)
	}

	// Subcase 3: dual mode (external unix backend + DedupBuiltinStream=true) advertises edg2,edg2_stream when healthy,
	// and falls back honestly to edg2_stream when external backend is down.
	srvDual, err := NewServer(store, ServerConfig{
		ListenAddr:         "127.0.0.1:0",
		DedupBackend:       "unix:" + sockPath,
		DedupBuiltinStream: true,
	})
	if err != nil {
		t.Fatalf("NewServer dual: %v", err)
	}
	lnDual, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srvDual.Serve(lnDual) }()
	defer srvDual.Close()

	cliDual, _, settingsDual, _ := dialAnyTLSV2WithExtra(t, lnDual.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5, map[string]string{
		"caps": "dedup:edg2,edg2_stream",
	})
	defer cliDual.Close()
	if settingsDual["dedup"] != "1" || settingsDual["dedup-proto"] != "edg2,edg2_stream" || settingsDual["dedup-epoch"] != "42" {
		t.Fatalf("unexpected dual-mode healthy settings: %v", settingsDual)
	}

	srvDualDown, err := NewServer(store2, ServerConfig{
		ListenAddr:         "127.0.0.1:0",
		DedupBackend:       "unix:" + filepath.Join(t.TempDir(), "missing2.sock"),
		DedupBuiltinStream: true,
	})
	if err != nil {
		t.Fatalf("NewServer dual down: %v", err)
	}
	lnDualDown, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srvDualDown.Serve(lnDualDown) }()
	defer srvDualDown.Close()

	cliDualDown, _, settingsDualDown, _ := dialAnyTLSV2WithExtra(t, lnDualDown.Addr().String(), key2.Secret, 8, defaultPktPadRulesMD5, map[string]string{
		"caps": "dedup:edg2,edg2_stream",
	})
	defer cliDualDown.Close()
	if settingsDualDown["dedup"] != "1" || settingsDualDown["dedup-proto"] != "edg2_stream" || settingsDualDown["dedup-epoch"] == "" {
		t.Fatalf("unexpected dual-mode external-down settings: %v", settingsDualDown)
	}
}

func TestIsBlockedOutboundIPComprehensiveSSRF(t *testing.T) {
	blocked := []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("::1"),
		netip.AddrFrom4([4]byte{10, 0, 0, 1}),
		netip.AddrFrom4([4]byte{172, 16, 0, 1}),
		netip.AddrFrom4([4]byte{192, 168, 1, 1}),
		netip.MustParseAddr("fc00::1"),
		netip.MustParseAddr("fd12:3456::1"),
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("100.64.0.1"),
		netip.MustParseAddr("100.100.100.200"),
		netip.MustParseAddr("100.127.255.254"),
		netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("0.1.2.3"),
		netip.MustParseAddr("224.0.0.1"),
		netip.MustParseAddr("ff02::1"),
		netip.MustParseAddr("::"),
	}
	for _, addr := range blocked {
		if !isBlockedOutboundIP(addr) {
			t.Fatalf("expected %s to be blocked by isBlockedOutboundIP", addr)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"100.63.255.255",
		"100.128.0.1",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if isBlockedOutboundIP(addr) {
			t.Fatalf("expected public IP %s to be allowed", s)
		}
	}

	// AllowLoopbackOutbound=true only permits loopback, still blocks private/CGNAT/metadata/unspecified.
	if isBlockedOutboundIPFor(netip.MustParseAddr("127.0.0.1"), true) {
		t.Fatalf("expected 127.0.0.1 allowed when allowLoopback=true")
	}
	if isBlockedOutboundIPFor(netip.MustParseAddr("::1"), true) {
		t.Fatalf("expected ::1 allowed when allowLoopback=true")
	}
	for _, addr := range []netip.Addr{
		netip.AddrFrom4([4]byte{10, 0, 0, 1}),
		netip.MustParseAddr("100.100.100.200"),
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("0.1.2.3"),
		netip.MustParseAddr("224.0.0.1"),
	} {
		if !isBlockedOutboundIPFor(addr, true) {
			t.Fatalf("expected %s to remain blocked even when allowLoopback=true", addr)
		}
	}
}

func TestProtoSessionSlowStreamDoesNotBlockOtherStreamsOrHeartbeat(t *testing.T) {
	store, _ := NewStore(StoreConfig{})
	defer store.Close()
	key, _ := store.CreateKey(CreateKeyRequest{Name: "slow-stream"}, "test")

	// Echo backend for fast stream 2; slow stream 1 connects to a never-reading server.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	blockCh := make(chan struct{})
	defer close(blockCh)

	srv, err := NewServer(store, ServerConfig{
		ListenAddr:            "127.0.0.1:0",
		AllowLoopbackOutbound: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "slow.example.test:443" {
				// Simulate a slow dial / stalled consumer so stream 1 never drains its receive buffer.
				select {
				case <-blockCh:
					return nil, io.EOF
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cli, _, _ := dialAnyTLSV2(t, ln.Addr().String(), key.Secret, 8, defaultPktPadRulesMD5)
	defer cli.Close()

	// Stream 1: open to slow.example.test:443 and push 64 frames (> old 32-frame recvCh limit!).
	slowAddr, _ := encodeSocksAddr("slow.example.test:443")
	_ = writeTestFrame(cli.conn, cmdSYN, 1, nil)
	_ = writeTestFrame(cli.conn, cmdPSH, 1, slowAddr)
	chunk := bytes.Repeat([]byte("A"), 4096)
	for i := 0; i < 64; i++ {
		if err := writeTestFrame(cli.conn, cmdPSH, 1, chunk); err != nil {
			t.Fatalf("write slow frame %d: %v", i, err)
		}
	}

	// Heartbeat and fast stream 2 on the SAME TLS session must NOT be blocked!
	cli.Heartbeat(t, 99)

	fastAddr, _ := encodeSocksAddr(echoLn.Addr().String())
	_ = writeTestFrame(cli.conn, cmdSYN, 2, nil)
	_ = writeTestFrame(cli.conn, cmdPSH, 2, fastAddr)
	_ = cli.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		cmd, sid, payload, err := readTestFrame(cli.conn)
		if err != nil {
			t.Fatalf("read fast SYNACK: %v", err)
		}
		if cmd == cmdSYNACK && sid == 2 {
			if len(payload) != 0 {
				t.Fatalf("fast stream SYNACK error: %q", string(payload))
			}
			break
		}
	}
	msg := []byte("fast-stream-alive")
	_ = writeTestFrame(cli.conn, cmdPSH, 2, msg)
	for {
		cmd, sid, payload, err := readTestFrame(cli.conn)
		if err != nil {
			t.Fatalf("read fast echo: %v", err)
		}
		if cmd == cmdPSH && sid == 2 {
			if !bytes.Equal(payload, msg) {
				t.Fatalf("fast echo = %q, want %q", string(payload), string(msg))
			}
			break
		}
	}

	// Now overflow slow stream 1 beyond 8 MiB: only stream 1 should be closed (cmdFIN), session stays alive.
	bigChunk := bytes.Repeat([]byte("B"), 60*1024)
	for i := 0; i < 150; i++ { // ~9 MiB > 8 MiB cap
		if err := writeTestFrame(cli.conn, cmdPSH, 1, bigChunk); err != nil {
			t.Fatalf("write overflow frame %d: %v", i, err)
		}
	}

	// Drain until we observe cmdFIN for sid=1, then verify heartbeat + stream 2 still work!
	gotFIN1 := false
	_ = cli.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for !gotFIN1 {
		cmd, sid, _, err := readTestFrame(cli.conn)
		if err != nil {
			t.Fatalf("expected cmdFIN for overflowed stream 1, got err: %v", err)
		}
		if cmd == cmdFIN && sid == 1 {
			gotFIN1 = true
		}
	}

	// Stream 2 and heartbeat must STILL work after stream 1 overflowed!
	cli.Heartbeat(t, 100)
	msg2 := []byte("still-alive-after-overflow")
	_ = writeTestFrame(cli.conn, cmdPSH, 2, msg2)
	_ = cli.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		cmd, sid, payload, err := readTestFrame(cli.conn)
		if err != nil {
			t.Fatalf("read fast echo after overflow: %v", err)
		}
		if cmd == cmdPSH && sid == 2 {
			if !bytes.Equal(payload, msg2) {
				t.Fatalf("fast echo2 = %q, want %q", string(payload), string(msg2))
			}
			break
		}
	}
}

func TestCertReloaderFailureBackoff(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	writeTestCertPair(t, certFile, keyFile, "backoff-initial.test")

	reloader, err := newCertReloader(certFile, keyFile)
	if err != nil {
		t.Fatalf("newCertReloader: %v", err)
	}
	reloader.failBackoff = 500 * time.Millisecond

	// Corrupt cert file with a newer mtime.
	if err := os.WriteFile(certFile, []byte("not-a-valid-pem"), 0o600); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(certFile, future, future)

	// First call attempts reload, fails, records lastFailAt, and returns cached cert.
	c1, err := reloader.GetCertificate(nil)
	if err != nil || c1 == nil {
		t.Fatalf("expected cached cert on reload failure, got err=%v", err)
	}
	reloader.mu.RLock()
	failAt1 := reloader.lastFailAt
	reloader.mu.RUnlock()
	if failAt1.IsZero() {
		t.Fatalf("expected lastFailAt to be set after reload failure")
	}

	// Subsequent call within backoff window must NOT update lastFailAt (no write-lock retry storm).
	c2, err := reloader.GetCertificate(nil)
	if err != nil || c2 != c1 {
		t.Fatalf("expected same cached cert during backoff, got err=%v", err)
	}
	reloader.mu.RLock()
	failAt2 := reloader.lastFailAt
	reloader.mu.RUnlock()
	if !failAt2.Equal(failAt1) {
		t.Fatalf("expected reload to be skipped during backoff window (failAt1=%v, failAt2=%v)", failAt1, failAt2)
	}
}
