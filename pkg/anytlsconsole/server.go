package anytlsconsole

import (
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
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ErrOutboundBlocked is returned when an AnyTLS stream attempts to reach a forbidden
// local target such as loopback or link-local addresses.
var ErrOutboundBlocked = errors.New("outbound destination is blocked")

const (
	// DefaultListenAddr is the default AnyTLS data-plane listen address (avoids :8443).
	DefaultListenAddr = "0.0.0.0:9443"
	// DefaultConsoleAddr is the default admin console HTTP listen address.
	DefaultConsoleAddr = "127.0.0.1:19443"

	initialHandshakeTimeout    = 10 * time.Second
	defaultOutboundDialTimeout = 10 * time.Second
	defaultFallbackDialTimeout = 5 * time.Second

	dedupHealthProbeTimeout = 300 * time.Millisecond
	dedupHealthCacheTTL     = 10 * time.Second
	dedupHealthNegCacheTTL  = 2 * time.Second
	dedupAdvertisedTarget   = "dedup.anytls.arpa"
	dedupBackendBuiltin     = "builtin"
	certReloadFailBackoff   = 2 * time.Second
)

// ConnectionInfo describes a live authenticated AnyTLS connection.
type ConnectionInfo struct {
	ConnID      string    `json:"conn_id"`
	KeyID       string    `json:"key_id"`
	KeyName     string    `json:"key_name"`
	RemoteAddr  string    `json:"remote_addr"`
	ConnectedAt time.Time `json:"connected_at"`
	BytesUp     int64     `json:"bytes_up"`
	BytesDown   int64     `json:"bytes_down"`
}

type trackedSession struct {
	connID      string
	keyID       string
	keyName     string
	remoteAddr  string
	connectedAt time.Time
	bytesUp     *atomic.Int64
	bytesDown   *atomic.Int64
	closer      io.Closer
}

func (ts *trackedSession) info() ConnectionInfo {
	var up, down int64
	if ts.bytesUp != nil {
		up = ts.bytesUp.Load()
	}
	if ts.bytesDown != nil {
		down = ts.bytesDown.Load()
	}
	return ConnectionInfo{
		ConnID:      ts.connID,
		KeyID:       ts.keyID,
		KeyName:     ts.keyName,
		RemoteAddr:  ts.remoteAddr,
		ConnectedAt: ts.connectedAt,
		BytesUp:     up,
		BytesDown:   down,
	}
}

// SessionTracker tracks active authenticated sessions grouped by keyID and connID so that
// revoking, disabling, deleting, rotating a key, or kicking a single connection disconnects immediately.
type SessionTracker struct {
	mu       sync.Mutex
	nextID   uint64
	byKey    map[string]map[string]*trackedSession
	byConnID map[string]*trackedSession
	total    atomic.Int64
}

// NewSessionTracker creates an empty SessionTracker.
func NewSessionTracker() *SessionTracker {
	return &SessionTracker{
		byKey:    make(map[string]map[string]*trackedSession),
		byConnID: make(map[string]*trackedSession),
	}
}

// Register adds an active session under keyID and returns its numeric ID and unregister callback.
func (t *SessionTracker) Register(keyID string, closer io.Closer) (uint64, func()) {
	_, untrack := t.RegisterConn(keyID, "", "", time.Now().UTC(), nil, nil, closer)
	t.mu.Lock()
	id := t.nextID
	t.mu.Unlock()
	return id, untrack
}

// RegisterConn adds a tracked authenticated connection with metadata and returns its connID and unregister callback.
func (t *SessionTracker) RegisterConn(
	keyID, keyName, remoteAddr string,
	connectedAt time.Time,
	bytesUp, bytesDown *atomic.Int64,
	closer io.Closer,
) (string, func()) {
	connID, err := generateID("conn")
	t.mu.Lock()
	t.nextID++
	if err != nil {
		connID = fmt.Sprintf("conn_%d", t.nextID)
	}
	ts := &trackedSession{
		connID:      connID,
		keyID:       keyID,
		keyName:     keyName,
		remoteAddr:  remoteAddr,
		connectedAt: connectedAt.UTC(),
		bytesUp:     bytesUp,
		bytesDown:   bytesDown,
		closer:      closer,
	}
	set := t.byKey[keyID]
	if set == nil {
		set = make(map[string]*trackedSession)
		t.byKey[keyID] = set
	}
	set[connID] = ts
	t.byConnID[connID] = ts
	t.total.Add(1)
	t.mu.Unlock()

	var once sync.Once
	return connID, func() {
		once.Do(func() {
			t.mu.Lock()
			if _, exists := t.byConnID[connID]; exists {
				delete(t.byConnID, connID)
				if set, ok := t.byKey[keyID]; ok {
					delete(set, connID)
					if len(set) == 0 {
						delete(t.byKey, keyID)
					}
				}
				t.total.Add(-1)
			}
			t.mu.Unlock()
		})
	}
}

// ListConnections returns snapshots of active connections, optionally filtered by keyID (empty returns all).
func (t *SessionTracker) ListConnections(keyID string) []ConnectionInfo {
	t.mu.Lock()
	out := make([]ConnectionInfo, 0)
	if keyID == "" {
		for _, ts := range t.byConnID {
			out = append(out, ts.info())
		}
	} else {
		for _, ts := range t.byKey[keyID] {
			out = append(out, ts.info())
		}
	}
	t.mu.Unlock()

	slices.SortFunc(out, func(a, b ConnectionInfo) int {
		if a.ConnectedAt.After(b.ConnectedAt) {
			return -1
		}
		if a.ConnectedAt.Before(b.ConnectedAt) {
			return 1
		}
		return strings.Compare(a.ConnID, b.ConnID)
	})
	return out
}

// KickConn immediately closes a single tracked connection by connID.
func (t *SessionTracker) KickConn(connID string) (*ConnectionInfo, bool) {
	t.mu.Lock()
	ts, ok := t.byConnID[connID]
	if !ok {
		t.mu.Unlock()
		return nil, false
	}
	info := ts.info()
	delete(t.byConnID, connID)
	if set, exists := t.byKey[ts.keyID]; exists {
		delete(set, connID)
		if len(set) == 0 {
			delete(t.byKey, ts.keyID)
		}
	}
	t.total.Add(-1)
	t.mu.Unlock()

	if ts.closer != nil {
		_ = ts.closer.Close()
	}
	return &info, true
}

// KickKey immediately closes all active sessions associated with keyID and returns the count closed.
func (t *SessionTracker) KickKey(keyID string) int {
	t.mu.Lock()
	set := t.byKey[keyID]
	if len(set) == 0 {
		t.mu.Unlock()
		return 0
	}
	closers := make([]io.Closer, 0, len(set))
	for connID, ts := range set {
		closers = append(closers, ts.closer)
		delete(t.byConnID, connID)
	}
	delete(t.byKey, keyID)
	t.total.Add(-int64(len(closers)))
	t.mu.Unlock()

	for _, c := range closers {
		if c != nil {
			_ = c.Close()
		}
	}
	return len(closers)
}

// ActiveSessions returns the number of active sessions for a specific keyID.
func (t *SessionTracker) ActiveSessions(keyID string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.byKey[keyID])
}

// TotalActiveSessions returns the total number of active sessions across all keys.
func (t *SessionTracker) TotalActiveSessions() int {
	return int(t.total.Load())
}

// CloseAll closes every tracked session and returns the count closed.
func (t *SessionTracker) CloseAll() int {
	t.mu.Lock()
	var closers []io.Closer
	for keyID, set := range t.byKey {
		for connID, ts := range set {
			closers = append(closers, ts.closer)
			delete(t.byConnID, connID)
		}
		delete(t.byKey, keyID)
	}
	t.total.Add(-int64(len(closers)))
	t.mu.Unlock()

	for _, c := range closers {
		if c != nil {
			_ = c.Close()
		}
	}
	return len(closers)
}

// ServerConfig configures the multi-key AnyTLS data-plane server.
type ServerConfig struct {
	ListenAddr            string
	FallbackAddr          string
	CertFile              string
	KeyFile               string
	DedupBackend          string
	DedupBuiltinStream    bool
	TLSConfig             *tls.Config
	OutboundDialTimeout   time.Duration
	AllowLoopbackOutbound bool
	// DialContext optionally overrides outbound TCP dialing (useful for tests).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Server is a multi-key AnyTLS v1/v2 compatible server backed by Store.
type Server struct {
	store        *Store
	cfg          ServerConfig
	tlsConfig    *tls.Config
	tlsMode      string
	dedupBackend string
	builtinDedup *builtinDedupHandler
	tracker      *SessionTracker
	dialFn       func(ctx context.Context, network, addr string) (net.Conn, error)

	fallbackCount atomic.Int64
	authFailCount atomic.Int64

	dedupMetaMu    sync.Mutex
	dedupMeta      dedupHealthMeta
	dedupProbing   bool
	dedupProbeDone chan struct{}

	mu      sync.Mutex
	ln      net.Listener
	running atomic.Bool
	ctx     context.Context
	cancel  context.CancelFunc
	connWg  sync.WaitGroup
}

// NewServer constructs a multi-key AnyTLS server.
func NewServer(store *Store, cfg ServerConfig) (*Server, error) {
	if store == nil {
		return nil, errors.New("store is required")
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = DefaultListenAddr
	}
	if cfg.OutboundDialTimeout <= 0 {
		cfg.OutboundDialTimeout = defaultOutboundDialTimeout
	}

	tlsCfg, tlsMode, err := buildServerTLSConfig(cfg)
	if err != nil {
		return nil, err
	}

	dialFn := cfg.DialContext
	if dialFn == nil {
		allowLoopback := cfg.AllowLoopbackOutbound
		dialer := &net.Dialer{
			Timeout: cfg.OutboundDialTimeout,
			Control: func(_ string, address string, _ syscall.RawConn) error {
				if ap, err := netip.ParseAddrPort(address); err == nil {
					if isBlockedOutboundIPFor(ap.Addr(), allowLoopback) {
						return fmt.Errorf("%w: %s", ErrOutboundBlocked, ap.Addr())
					}
				}
				return nil
			},
		}
		dialFn = dialer.DialContext
	}

	rawBackend := strings.TrimSpace(cfg.DedupBackend)
	isBuiltinOnly := strings.EqualFold(rawBackend, dedupBackendBuiltin)
	extBackend := rawBackend
	if isBuiltinOnly {
		extBackend = ""
	}
	var builtin *builtinDedupHandler
	if isBuiltinOnly || cfg.DedupBuiltinStream {
		builtin = newBuiltinDedupHandler(dialFn, cfg.AllowLoopbackOutbound, extBackend)
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		store:        store,
		cfg:          cfg,
		tlsConfig:    tlsCfg,
		tlsMode:      tlsMode,
		dedupBackend: extBackend,
		builtinDedup: builtin,
		tracker:      NewSessionTracker(),
		dialFn:       dialFn,
		ctx:          ctx,
		cancel:       cancel,
	}, nil
}

type certReloader struct {
	certFile string
	keyFile  string

	mu          sync.RWMutex
	cert        *tls.Certificate
	certMtime   time.Time
	keyMtime    time.Time
	certSize    int64
	keySize     int64
	lastFailAt  time.Time
	failBackoff time.Duration
}

func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	r := &certReloader{
		certFile:    certFile,
		keyFile:     keyFile,
		failBackoff: certReloadFailBackoff,
	}
	if err := r.reloadLocked(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) backoff() time.Duration {
	if r.failBackoff > 0 {
		return r.failBackoff
	}
	return certReloadFailBackoff
}

func (r *certReloader) reloadLocked() error {
	certInfo, err := os.Stat(r.certFile)
	if err != nil {
		return fmt.Errorf("stat tls cert %s: %w", r.certFile, err)
	}
	keyInfo, err := os.Stat(r.keyFile)
	if err != nil {
		return fmt.Errorf("stat tls key %s: %w", r.keyFile, err)
	}
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("load tls cert/key: %w", err)
	}
	r.cert = &cert
	r.certMtime = certInfo.ModTime()
	r.keyMtime = keyInfo.ModTime()
	r.certSize = certInfo.Size()
	r.keySize = keyInfo.Size()
	r.lastFailAt = time.Time{}
	return nil
}

func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	certInfo, certErr := os.Stat(r.certFile)
	keyInfo, keyErr := os.Stat(r.keyFile)
	if certErr != nil || keyErr != nil {
		r.mu.RLock()
		cached := r.cert
		r.mu.RUnlock()
		if cached != nil {
			return cached, nil
		}
		if certErr != nil {
			return nil, certErr
		}
		return nil, keyErr
	}

	now := time.Now()
	r.mu.RLock()
	if r.cert != nil {
		unchanged := r.certMtime.Equal(certInfo.ModTime()) &&
			r.keyMtime.Equal(keyInfo.ModTime()) &&
			r.certSize == certInfo.Size() &&
			r.keySize == keyInfo.Size()
		inBackoff := !r.lastFailAt.IsZero() && now.Sub(r.lastFailAt) < r.backoff()
		if unchanged || inBackoff {
			cached := r.cert
			r.mu.RUnlock()
			return cached, nil
		}
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert != nil {
		unchanged := r.certMtime.Equal(certInfo.ModTime()) &&
			r.keyMtime.Equal(keyInfo.ModTime()) &&
			r.certSize == certInfo.Size() &&
			r.keySize == keyInfo.Size()
		inBackoff := !r.lastFailAt.IsZero() && time.Since(r.lastFailAt) < r.backoff()
		if unchanged || inBackoff {
			return r.cert, nil
		}
	}
	if err := r.reloadLocked(); err != nil {
		r.lastFailAt = time.Now()
		if r.cert != nil {
			log.Printf("anytls-console: tls cert reload failed (keeping cached cert for %s): %v", r.backoff(), err)
			return r.cert, nil
		}
		return nil, err
	}
	return r.cert, nil
}

func buildServerTLSConfig(cfg ServerConfig) (*tls.Config, string, error) {
	if cfg.TLSConfig != nil {
		cloned := cfg.TLSConfig.Clone()
		if cloned.MinVersion == 0 {
			cloned.MinVersion = tls.VersionTLS13
		}
		return cloned, "custom", nil
	}
	certFile := strings.TrimSpace(cfg.CertFile)
	keyFile := strings.TrimSpace(cfg.KeyFile)
	if certFile != "" && keyFile != "" {
		reloader, err := newCertReloader(certFile, keyFile)
		if err != nil {
			return nil, "", err
		}
		return &tls.Config{
			MinVersion:     tls.VersionTLS13,
			GetCertificate: reloader.GetCertificate,
		}, "custom", nil
	}
	cert, err := generateSelfSignedCert()
	if err != nil {
		return nil, "", fmt.Errorf("generate self-signed cert: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, "self-signed", nil
}

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "anytls.local",
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// Tracker returns the server's active session tracker.
func (s *Server) Tracker() *SessionTracker {
	return s.tracker
}

// FallbackCount returns the total number of non-AnyTLS / probe connections relayed to fallback.
func (s *Server) FallbackCount() int64 {
	return s.fallbackCount.Load()
}

// AuthFailCount returns the total number of failed AnyTLS authentication attempts.
func (s *Server) AuthFailCount() int64 {
	return s.authFailCount.Load()
}

// TLSMode reports "custom" when using a user-supplied certificate or "self-signed" otherwise.
func (s *Server) TLSMode() string {
	return s.tlsMode
}

// DedupBackendEnabled reports whether a dedup.anytls.arpa backend (builtin or external) is configured.
func (s *Server) DedupBackendEnabled() bool {
	return s.dedupBackend != "" || s.builtinDedup != nil
}

// ListenAddr returns the configured or bound listener address.
func (s *Server) ListenAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return s.ln.Addr().String()
	}
	return s.cfg.ListenAddr
}

// Running reports whether the server is currently accepting connections.
func (s *Server) Running() bool {
	return s.running.Load()
}

// ListenAndServe binds cfg.ListenAddr and serves AnyTLS connections until Close is called.
func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Serve accepts incoming connections on ln until Close is called.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	s.running.Store(true)
	defer s.running.Store(false)

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.ctx.Done():
				return nil
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		s.connWg.Add(1)
		go func(c net.Conn) {
			defer s.connWg.Done()
			s.handleConn(c)
		}(conn)
	}
}

// Close stops accepting new connections, kicks all active sessions, and waits for handlers to exit.
func (s *Server) Close() error {
	s.cancel()
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	s.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	if s.builtinDedup != nil {
		s.builtinDedup.Close()
	}
	s.tracker.CloseAll()
	s.connWg.Wait()
	return err
}

func (s *Server) handleConn(raw net.Conn) {
	c := raw
	defer func() {
		if c != nil {
			_ = c.Close()
		}
	}()

	if err := c.SetDeadline(time.Now().Add(initialHandshakeTimeout)); err != nil {
		return
	}

	// Step 1: Peek first byte; non-TLS (!= 0x16) transparently replays to FallbackAddr.
	var first [1]byte
	n, err := c.Read(first[:])
	if err != nil || n == 0 {
		return
	}
	c = newCachedConn(c, first[:n])
	if first[0] != 0x16 {
		s.fallbackCount.Add(1)
		_ = c.SetDeadline(time.Time{})
		s.relayFallback(s.ctx, c)
		return
	}

	// Step 2: TLS 1.3 handshake.
	tlsConn := tls.Server(c, s.tlsConfig)
	c = tlsConn
	if err := tlsConn.HandshakeContext(s.ctx); err != nil {
		return
	}

	// Step 3: AnyTLS auth header: [32B sha256(secret)][2B big-endian padLen] + [padLen bytes].
	var header [34]byte
	n, err = io.ReadFull(c, header[:])
	if err != nil {
		if n > 0 {
			s.fallbackCount.Add(1)
			_ = c.SetDeadline(time.Time{})
			s.relayFallback(s.ctx, newCachedConn(c, header[:n]))
		}
		return
	}

	var hash [32]byte
	copy(hash[:], header[:32])
	lk, ok := s.store.authenticateLive(hash, time.Now().UTC())
	if !ok {
		s.authFailCount.Add(1)
		s.fallbackCount.Add(1)
		_ = c.SetDeadline(time.Time{})
		s.relayFallback(s.ctx, newCachedConn(c, header[:]))
		return
	}

	padLen := int(binary.BigEndian.Uint16(header[32:34]))
	if padLen > 0 {
		padBuf := make([]byte, padLen)
		pn, perr := io.ReadFull(c, padBuf)
		if perr != nil {
			s.fallbackCount.Add(1)
			replay := make([]byte, 34+pn)
			copy(replay[:34], header[:])
			copy(replay[34:], padBuf[:pn])
			_ = c.SetDeadline(time.Time{})
			s.relayFallback(s.ctx, newCachedConn(c, replay))
			return
		}
	}

	// Step 4: Clear initial handshake deadline, enforce max_conns, and attach live accounting & tracking.
	if err := c.SetDeadline(time.Time{}); err != nil {
		return
	}

	newActive := lk.activeConns.Add(1)
	if maxC := lk.maxConns.Load(); maxC > 0 && newActive > maxC {
		lk.activeConns.Add(-1)
		log.Printf("anytls-console: key %s (%s) max_conns=%d reached, rejecting %s", lk.id, lk.getName(), maxC, raw.RemoteAddr())
		return
	}
	defer lk.activeConns.Add(-1)

	connectedAt := time.Now().UTC()
	lk.lastSeenUnixNano.Store(connectedAt.UnixNano())

	var connUp, connDown atomic.Int64
	var sess *protoSession
	counted := &countingConn{
		Conn:      c,
		key:       lk,
		connUp:    &connUp,
		connDown:  &connDown,
		onLimitExceeded: func() {
			s.tracker.KickKey(lk.id)
			if sess != nil {
				_ = sess.Close()
			}
		},
	}

	sess = newProtoServerSession(counted, func(st *protoStream) {
		s.handleStream(sess, st)
	})
	sess.buildServerSettings = s.buildServerSettings
	remoteAddr := ""
	if raw.RemoteAddr() != nil {
		remoteAddr = raw.RemoteAddr().String()
	}
	_, untrack := s.tracker.RegisterConn(lk.id, lk.getName(), remoteAddr, connectedAt, &connUp, &connDown, sess)
	defer untrack()

	// Re-check right after registration to eliminate any race with a concurrent Revoke/Disable.
	if !lk.isAllowed(time.Now().UTC()) {
		_ = sess.Close()
		return
	}

	_ = sess.Run()
	_ = sess.Close()
	c = nil // closed by sess.Close()
}

func (s *Server) handleStream(sess *protoSession, st *protoStream) {
	defer st.Close()

	destAddr, err := readSocksAddr(st)
	if err != nil {
		return
	}

	if isDedupArpaTarget(destAddr) {
		if s.builtinDedup != nil {
			if err := st.HandshakeSuccess(); err != nil {
				return
			}
			s.builtinDedup.ServeConn(s.ctx, st)
			return
		}
		if s.dedupBackend == "" {
			_ = st.HandshakeFailure(errors.New("dedup backend not configured"))
			return
		}
		dialCtx, cancel := context.WithTimeout(s.ctx, s.cfg.OutboundDialTimeout)
		outConn, err := dialDedupBackend(dialCtx, s.dedupBackend)
		cancel()
		if err != nil {
			_ = st.HandshakeFailure(err)
			return
		}
		defer outConn.Close()
		if err := st.HandshakeSuccess(); err != nil {
			return
		}
		relayStream(sess, st, outConn)
		return
	}

	if err := validateOutboundTargetFor(destAddr, s.cfg.AllowLoopbackOutbound); err != nil {
		_ = st.HandshakeFailure(err)
		return
	}

	dialCtx, cancel := context.WithTimeout(s.ctx, s.cfg.OutboundDialTimeout)
	outConn, err := s.dialFn(dialCtx, "tcp", destAddr)
	cancel()
	if err != nil {
		_ = st.HandshakeFailure(err)
		return
	}
	defer outConn.Close()

	if err := st.HandshakeSuccess(); err != nil {
		return
	}

	relayStream(sess, st, outConn)
}

type closeWriter interface {
	CloseWrite() error
}

func relayStream(sess *protoSession, st *protoStream, outConn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(outConn, st)
		if cw, ok := outConn.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		if sess.isClosed() {
			_ = outConn.Close()
		}
	}()

	_, _ = io.Copy(st, outConn)
	_ = st.Close()
	_ = outConn.Close()
	wg.Wait()
}

func isDedupArpaTarget(destAddr string) bool {
	host, _, err := net.SplitHostPort(destAddr)
	if err != nil {
		return false
	}
	trimmed := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return trimmed == "dedup.anytls.arpa"
}

func dialDedupBackend(ctx context.Context, backend string) (net.Conn, error) {
	var d net.Dialer
	if sockPath, ok := strings.CutPrefix(backend, "unix:"); ok {
		return d.DialContext(ctx, "unix", sockPath)
	}
	return d.DialContext(ctx, "tcp", backend)
}

type dedupHealthMeta struct {
	healthy        bool
	epoch          string
	domainsHash    string
	supportsStream bool
	fetchedAt      time.Time
}

func (s *Server) buildServerSettings(clientSettings map[string]string) map[string]string {
	if !s.DedupBackendEnabled() || !ClientSupportsDedup(clientSettings) {
		return nil
	}

	// Pure builtin mode (dedup_backend: "builtin" or dedup_builtin_stream without external backend).
	if s.dedupBackend == "" && s.builtinDedup != nil {
		return map[string]string{
			"v":            "2",
			"dedup":        "1",
			"dedup-proto":  "edg2_stream",
			"dedup-target": dedupAdvertisedTarget,
			"dedup-epoch":  s.builtinDedup.epoch,
		}
	}

	// External backend configured (optionally with builtin edg2_stream dual-mode interception).
	meta := s.getDedupHealthMeta()
	if !meta.healthy {
		// External backend is down: only advertise dedup=1 if builtin edg2_stream is enabled!
		if s.builtinDedup != nil {
			return map[string]string{
				"v":            "2",
				"dedup":        "1",
				"dedup-proto":  "edg2_stream",
				"dedup-target": dedupAdvertisedTarget,
				"dedup-epoch":  s.builtinDedup.epoch,
			}
		}
		return nil
	}

	proto := "edg2"
	if s.builtinDedup != nil || meta.supportsStream {
		proto = "edg2,edg2_stream"
	}
	resp := map[string]string{
		"v":            "2",
		"dedup":        "1",
		"dedup-proto":  proto,
		"dedup-target": dedupAdvertisedTarget,
	}
	if meta.epoch != "" {
		resp["dedup-epoch"] = meta.epoch
	} else if s.builtinDedup != nil {
		resp["dedup-epoch"] = s.builtinDedup.epoch
	}
	if meta.domainsHash != "" {
		resp["dedup-domains-hash"] = meta.domainsHash
	}
	return resp
}

func (s *Server) getDedupHealthMeta() dedupHealthMeta {
	if s.dedupBackend == "" {
		return dedupHealthMeta{}
	}
	now := time.Now()

	s.dedupMetaMu.Lock()
	cached := s.dedupMeta
	if !cached.fetchedAt.IsZero() {
		ttl := dedupHealthNegCacheTTL
		if cached.healthy {
			ttl = dedupHealthCacheTTL
		}
		if now.Sub(cached.fetchedAt) < ttl {
			s.dedupMetaMu.Unlock()
			return cached
		}
		// Stale cache: return cached metadata immediately and refresh asynchronously.
		if !s.dedupProbing && s.ctx.Err() == nil {
			s.dedupProbing = true
			done := make(chan struct{})
			s.dedupProbeDone = done
			s.connWg.Add(1)
			go func() {
				defer s.connWg.Done()
				meta := probeDedupHealth(s.ctx, s.dedupBackend)
				s.dedupMetaMu.Lock()
				s.dedupMeta = meta
				s.dedupProbing = false
				close(done)
				s.dedupMetaMu.Unlock()
			}()
		}
		s.dedupMetaMu.Unlock()
		return cached
	}

	// Cold cache: coalesce concurrent cold probes within the bounded probe timeout.
	if s.dedupProbing {
		done := s.dedupProbeDone
		s.dedupMetaMu.Unlock()
		timer := time.NewTimer(dedupHealthProbeTimeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-s.ctx.Done():
		case <-timer.C:
		}
		s.dedupMetaMu.Lock()
		meta := s.dedupMeta
		s.dedupMetaMu.Unlock()
		return meta
	}

	s.dedupProbing = true
	done := make(chan struct{})
	s.dedupProbeDone = done
	s.dedupMetaMu.Unlock()

	meta := probeDedupHealth(s.ctx, s.dedupBackend)
	s.dedupMetaMu.Lock()
	s.dedupMeta = meta
	s.dedupProbing = false
	close(done)
	s.dedupMetaMu.Unlock()
	return meta
}

func probeDedupHealth(parentCtx context.Context, backend string) dedupHealthMeta {
	meta := dedupHealthMeta{fetchedAt: time.Now()}
	if backend == "" {
		return meta
	}

	ctx, cancel := context.WithTimeout(parentCtx, dedupHealthProbeTimeout)
	defer cancel()

	tr := &http.Transport{
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			return dialDedupBackend(dialCtx, backend)
		},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: dedupHealthProbeTimeout,
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://dedup.anytls.arpa/health", nil)
	if err != nil {
		return meta
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   dedupHealthProbeTimeout,
	}
	resp, err := client.Do(req)
	if err != nil {
		return meta
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return meta
	}
	meta.healthy = true

	epoch := strings.TrimSpace(resp.Header.Get(headerEdgeDedupEpoch))
	if epoch == "" {
		epoch = strings.TrimSpace(resp.Header.Get("Epoch"))
	}
	if !strings.ContainsAny(epoch, "\r\n") {
		meta.epoch = epoch
	}

	domains := strings.TrimSpace(resp.Header.Get("X-Edge-Dedup-Domains"))
	if domains == "" {
		domains = strings.TrimSpace(resp.Header.Get("Domains"))
	}
	if domains != "" {
		sum := sha256.Sum256([]byte(domains))
		meta.domainsHash = hex.EncodeToString(sum[:4])
	}

	if frames := strings.TrimSpace(resp.Header.Get(headerEdgeDedupFrames)); frames != "" {
		for _, tok := range strings.Split(frames, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "edg2_stream") {
				meta.supportsStream = true
				break
			}
		}
	}
	return meta
}

func (s *Server) relayFallback(ctx context.Context, clientConn net.Conn) {
	if s.cfg.FallbackAddr == "" {
		return
	}
	dialer := net.Dialer{Timeout: defaultFallbackDialTimeout}
	fbConn, err := dialer.DialContext(ctx, "tcp", s.cfg.FallbackAddr)
	if err != nil {
		return
	}
	defer fbConn.Close()

	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(fbConn, clientConn)
		if tc, ok := fbConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(clientConn, fbConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- err
	}()

	select {
	case <-ctx.Done():
	case <-errCh:
	}
}

// cachedConn replays a buffered prefix before reading from the underlying net.Conn.
type cachedConn struct {
	net.Conn
	prefix []byte
}

func newCachedConn(conn net.Conn, data []byte) *cachedConn {
	cp := make([]byte, len(data))
	copy(cp, data)
	return &cachedConn{Conn: conn, prefix: cp}
}

func (c *cachedConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// countingConn accounts uplink/downlink traffic atomically to a liveKey and per-connection counters,
// and kicks the connection if quota or expiration is exceeded mid-session.
type countingConn struct {
	net.Conn
	key             *liveKey
	connUp          *atomic.Int64
	connDown        *atomic.Int64
	onLimitExceeded func()
	exceededOnce    sync.Once
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if c.connUp != nil {
			c.connUp.Add(int64(n))
		}
		if !c.key.addTraffic(int64(n), 0, time.Now().UTC()) {
			c.triggerExceeded()
			return n, io.ErrClosedPipe
		}
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		if c.connDown != nil {
			c.connDown.Add(int64(n))
		}
		if !c.key.addTraffic(0, int64(n), time.Now().UTC()) {
			c.triggerExceeded()
			return n, io.ErrClosedPipe
		}
	}
	return n, err
}

func (c *countingConn) triggerExceeded() {
	c.exceededOnce.Do(func() {
		if c.onLimitExceeded != nil {
			go c.onLimitExceeded()
		}
	})
}

var (
	prefixCGNAT   = netip.MustParsePrefix("100.64.0.0/10")
	prefixThisNet = netip.MustParsePrefix("0.0.0.0/8")
)

func validateOutboundTarget(destAddr string) error {
	return validateOutboundTargetFor(destAddr, false)
}

func validateOutboundTargetFor(destAddr string, allowLoopback bool) error {
	host, _, err := net.SplitHostPort(destAddr)
	if err != nil {
		return fmt.Errorf("%w: invalid address", ErrOutboundBlocked)
	}
	trimmed := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if trimmed == "" {
		return fmt.Errorf("%w: empty host", ErrOutboundBlocked)
	}
	if !allowLoopback && (trimmed == "localhost" || strings.HasSuffix(trimmed, ".localhost")) {
		return fmt.Errorf("%w: loopback host %q", ErrOutboundBlocked, host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isBlockedOutboundIPFor(addr, allowLoopback) {
			return fmt.Errorf("%w: %s", ErrOutboundBlocked, addr)
		}
	}
	return nil
}

func isBlockedOutboundIP(addr netip.Addr) bool {
	return isBlockedOutboundIPFor(addr, false)
}

func isBlockedOutboundIPFor(addr netip.Addr, allowLoopback bool) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() {
		return !allowLoopback
	}
	return addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		prefixCGNAT.Contains(addr) ||
		prefixThisNet.Contains(addr)
}
