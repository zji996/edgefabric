package anytlsconsole

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
)

const (
	defaultBuiltinDedupCacheBytes  = 64 << 20 // 64 MiB chunk cache
	defaultBuiltinDedupRecipeBytes = 8 << 20  // 8 MiB recipe cache
	maxEDG2StreamFrameBytes        = 16 << 20 // 16 MiB max per-segment wire frame
	maxEDG2StreamPlainBytes        = 16 << 20 // 16 MiB max per-segment decoded payload

	headerEdgeDedup             = "X-Edge-Dedup"
	headerEdgeDedupProto        = "X-Edge-Dedup-Proto"
	headerEdgeDedupEpoch        = "X-Edge-Dedup-Epoch"
	headerEdgeDedupFrames       = "X-Edge-Dedup-Frames"
	headerEdgeDedupReset        = "X-Edge-Dedup-Reset"
	headerEdgeDedupTargetScheme = "X-Edge-Dedup-Target-Scheme"
)

var errDedupMissingChunks = errors.New("edg2_stream: missing cached chunks")

// pipeListener is an in-memory net.Listener feeding accepted AnyTLS streams into an http.Server.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return pipeAddr("dedup.anytls.arpa")
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type waitCloseConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func newWaitCloseConn(c net.Conn) *waitCloseConn {
	return &waitCloseConn{
		Conn: c,
		done: make(chan struct{}),
	}
}

func (w *waitCloseConn) Close() error {
	err := w.Conn.Close()
	w.once.Do(func() { close(w.done) })
	return err
}

// builtinDedupHandler serves dedup.anytls.arpa streams natively using internal/edg2.
// In dual mode (externalBackend != ""), edg2_stream requests are decoded locally while
// legacy single-frame edg2 requests are transparently forwarded to externalBackend.
type builtinDedupHandler struct {
	dec             *edg2.DecoderState
	epoch           string
	allowLoopback   bool
	externalBackend string

	upstreamTransport *http.Transport
	upstreamClient    *http.Client
	extTransport      *http.Transport
	extClient         *http.Client

	ln      *pipeListener
	httpSrv *http.Server
	wg      sync.WaitGroup
}

func newBuiltinDedupHandler(
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	allowLoopback bool,
	externalBackend string,
) *builtinDedupHandler {
	var epochBytes [8]byte
	if _, err := rand.Read(epochBytes[:]); err != nil {
		binary.BigEndian.PutUint64(epochBytes[:], uint64(time.Now().UnixNano()))
	}
	epoch := hex.EncodeToString(epochBytes[:])

	upTr := &http.Transport{
		DialContext:           dialFn,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          64,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	upClient := &http.Client{
		Transport: upTr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var extTr *http.Transport
	var extClient *http.Client
	if externalBackend != "" {
		extTr = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialDedupBackend(ctx, externalBackend)
			},
			DisableCompression:    true,
			MaxIdleConns:          32,
			IdleConnTimeout:       60 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
		extClient = &http.Client{
			Transport: extTr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	h := &builtinDedupHandler{
		dec:               edg2.NewDecoderState(defaultBuiltinDedupCacheBytes, defaultBuiltinDedupRecipeBytes),
		epoch:             epoch,
		allowLoopback:     allowLoopback,
		externalBackend:   externalBackend,
		upstreamTransport: upTr,
		upstreamClient:    upClient,
		extTransport:      extTr,
		extClient:         extClient,
		ln:                newPipeListener(),
	}
	h.httpSrv = &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		_ = h.httpSrv.Serve(h.ln)
	}()
	return h
}

// ServeConn hands an AnyTLS stream to the builtin HTTP server and waits until it finishes.
func (h *builtinDedupHandler) ServeConn(ctx context.Context, conn net.Conn) {
	wc := newWaitCloseConn(conn)
	select {
	case h.ln.conns <- wc:
	case <-h.ln.closed:
		_ = wc.Close()
		return
	case <-ctx.Done():
		_ = wc.Close()
		return
	}
	select {
	case <-wc.done:
	case <-h.ln.closed:
		_ = wc.Close()
	case <-ctx.Done():
		_ = wc.Close()
	}
}

func (h *builtinDedupHandler) Close() {
	_ = h.ln.Close()
	_ = h.httpSrv.Close()
	h.wg.Wait()
	if h.upstreamTransport != nil {
		h.upstreamTransport.CloseIdleConnections()
	}
	if h.extTransport != nil {
		h.extTransport.CloseIdleConnections()
	}
	if h.dec != nil {
		h.dec.ReleaseAll()
	}
}

func (h *builtinDedupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && (r.URL.Path == "/health" || r.URL.Path == "/healthz") {
		w.Header().Set(headerEdgeDedupEpoch, h.epoch)
		w.Header().Set(headerEdgeDedupFrames, "2,edg2_stream")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if isEDG2StreamRequest(r) {
		h.handleEDG2Stream(w, r)
		return
	}

	if h.extClient != nil {
		h.forwardExternal(w, r)
		return
	}

	http.Error(w, "unsupported dedup request: expected X-Edge-Dedup: 2 and X-Edge-Dedup-Proto: edg2_stream", http.StatusBadRequest)
}

func isEDG2StreamRequest(r *http.Request) bool {
	return strings.TrimSpace(r.Header.Get(headerEdgeDedup)) == "2" &&
		strings.EqualFold(strings.TrimSpace(r.Header.Get(headerEdgeDedupProto)), "edg2_stream")
}

func (h *builtinDedupHandler) handleEDG2Stream(w http.ResponseWriter, r *http.Request) {
	scheme := strings.ToLower(strings.TrimSpace(r.Header.Get(headerEdgeDedupTargetScheme)))
	if scheme == "" {
		scheme = "https"
	}
	if scheme != "http" && scheme != "https" {
		http.Error(w, "invalid X-Edge-Dedup-Target-Scheme", http.StatusBadRequest)
		return
	}

	host := strings.TrimSpace(r.Host)
	if host == "" {
		http.Error(w, "missing Host header", http.StatusBadRequest)
		return
	}

	hostPort := host
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		defaultPort := "443"
		if scheme == "http" {
			defaultPort = "80"
		}
		hostPort = net.JoinHostPort(strings.Trim(host, "[]"), defaultPort)
	}
	if err := validateOutboundTargetFor(hostPort, h.allowLoopback); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	targetURL := &url.URL{
		Scheme:   scheme,
		Host:     host,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}

	var frameBuf []byte
	var plainBuf []byte

	origLen0, frame0, eof0, err := readNextEDG2StreamSegment(r.Body, frameBuf)
	if err != nil {
		http.Error(w, "invalid edg2_stream frame: "+err.Error(), http.StatusBadRequest)
		return
	}
	frameBuf = frame0

	var (
		upstreamBody io.Reader = http.NoBody
		pr           *io.PipeReader
		decodeDone   chan struct{}
		missing      atomic.Bool
		decodeErrMu  sync.Mutex
		decodeErr    error
	)

	if !eof0 {
		res0, decErr := h.dec.DecodeSegment2(frame0, origLen0, plainBuf[:0])
		if decErr != nil {
			http.Error(w, "edg2 decode failed: "+decErr.Error(), http.StatusBadRequest)
			return
		}
		if res0.HasMissing() {
			w.Header().Set(headerEdgeDedupReset, "1")
			w.WriteHeader(http.StatusConflict)
			return
		}
		plainBuf = res0.Body

		var pw *io.PipeWriter
		pr, pw = io.Pipe()
		upstreamBody = pr
		decodeDone = make(chan struct{})

		go func() {
			defer close(decodeDone)
			if len(plainBuf) > 0 {
				if _, werr := pw.Write(plainBuf); werr != nil {
					_ = pw.CloseWithError(werr)
					return
				}
			}
			for {
				origLen, frame, eof, rerr := readNextEDG2StreamSegment(r.Body, frameBuf)
				if eof {
					_ = pw.Close()
					return
				}
				if rerr != nil {
					decodeErrMu.Lock()
					decodeErr = rerr
					decodeErrMu.Unlock()
					_ = pw.CloseWithError(rerr)
					return
				}
				frameBuf = frame
				res, derr := h.dec.DecodeSegment2(frame, origLen, plainBuf[:0])
				if derr != nil {
					decodeErrMu.Lock()
					decodeErr = derr
					decodeErrMu.Unlock()
					_ = pw.CloseWithError(derr)
					return
				}
				if res.HasMissing() {
					missing.Store(true)
					_ = pw.CloseWithError(errDedupMissingChunks)
					return
				}
				plainBuf = res.Body
				if len(plainBuf) > 0 {
					if _, werr := pw.Write(plainBuf); werr != nil {
						_ = pw.CloseWithError(werr)
						return
					}
				}
			}
		}()
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), upstreamBody)
	if err != nil {
		if pr != nil {
			_ = pr.Close()
			<-decodeDone
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	copyProxyHeaders(outReq.Header, r.Header, true)
	outReq.Host = host
	if !eof0 {
		outReq.Header.Del("Content-Length")
		outReq.ContentLength = -1
	} else {
		outReq.ContentLength = 0
	}

	resp, err := h.upstreamClient.Do(outReq)
	if pr != nil {
		_ = pr.Close()
		<-decodeDone
	}

	if missing.Load() {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		w.Header().Set(headerEdgeDedupReset, "1")
		w.WriteHeader(http.StatusConflict)
		return
	}
	if err != nil {
		if errors.Is(err, ErrOutboundBlocked) {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		decodeErrMu.Lock()
		derr := decodeErr
		decodeErrMu.Unlock()
		if derr != nil {
			http.Error(w, "edg2_stream decode error: "+derr.Error(), http.StatusBadRequest)
			return
		}
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyProxyHeaders(w.Header(), resp.Header, false)
	w.WriteHeader(resp.StatusCode)
	copyStreamingHTTP(w, resp.Body)
}

func (h *builtinDedupHandler) forwardExternal(w http.ResponseWriter, r *http.Request) {
	targetURL := &url.URL{
		Scheme:   "http",
		Host:     dedupAdvertisedTarget,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	copyProxyHeaders(outReq.Header, r.Header, false)
	outReq.Host = r.Host
	outReq.ContentLength = r.ContentLength

	resp, err := h.extClient.Do(outReq)
	if err != nil {
		http.Error(w, "external dedup backend error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	copyProxyHeaders(w.Header(), resp.Header, false)
	w.WriteHeader(resp.StatusCode)
	copyStreamingHTTP(w, resp.Body)
}

func readNextEDG2StreamSegment(r io.Reader, scratch []byte) (origLen int, frame []byte, eof bool, err error) {
	var hdr [8]byte
	_, err = io.ReadFull(r, hdr[:])
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, scratch, true, nil
		}
		return 0, scratch, false, err
	}
	origLen = int(binary.BigEndian.Uint32(hdr[0:4]))
	frameLen := int(binary.BigEndian.Uint32(hdr[4:8]))
	if origLen < 0 || origLen > maxEDG2StreamPlainBytes {
		return 0, scratch, false, fmt.Errorf("invalid origLen %d", origLen)
	}
	if frameLen <= 0 || frameLen > maxEDG2StreamFrameBytes {
		return 0, scratch, false, fmt.Errorf("invalid frameLen %d", frameLen)
	}
	if cap(scratch) < frameLen {
		scratch = make([]byte, frameLen)
	} else {
		scratch = scratch[:frameLen]
	}
	if _, err := io.ReadFull(r, scratch); err != nil {
		return 0, scratch, false, err
	}
	return origLen, scratch, false, nil
}

func copyProxyHeaders(dst, src http.Header, stripDedup bool) {
	// Parse Connection header tokens to strip connection-specific hop-by-hop headers.
	var connTokens map[string]struct{}
	for _, v := range src.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t != "" {
				if connTokens == nil {
					connTokens = make(map[string]struct{})
				}
				connTokens[t] = struct{}{}
			}
		}
	}
	for k, vals := range src {
		lk := strings.ToLower(k)
		if isHopByHopHTTPHeader(lk) {
			continue
		}
		if connTokens != nil {
			if _, ok := connTokens[lk]; ok {
				continue
			}
		}
		if stripDedup && strings.HasPrefix(lk, "x-edge-dedup") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isHopByHopHTTPHeader(lowerKey string) bool {
	switch lowerKey {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func copyStreamingHTTP(w http.ResponseWriter, src io.Reader) {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}
