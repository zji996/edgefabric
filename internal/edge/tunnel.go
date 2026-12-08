package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
)

func (e *Engine) newTunnelServer() *http.Server {
	srv := &http.Server{
		Handler:           http.HandlerFunc(e.serveTunnel),
		ReadTimeout:       0,
		WriteTimeout:      0,
		ReadHeaderTimeout: 15 * time.Second,
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerConnection: 32 << 20,
			MaxReceiveBufferPerStream:     16 << 20,
			SendPingTimeout:               60 * time.Second,
			PingTimeout:                   15 * time.Second,
		},
	}

	var protos http.Protocols
	if e.cfg.TunnelTLSCert != "" && e.cfg.TunnelTLSKey != "" {
		protos.SetHTTP2(true)
		protos.SetHTTP1(false)
		srv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"h2"},
		}
	} else {
		protos.SetUnencryptedHTTP2(true)
		protos.SetHTTP1(false)
	}
	srv.Protocols = &protos
	return srv
}

func (e *Engine) serveTunnel(w http.ResponseWriter, r *http.Request) {
	if e.dialEnabled() && r.URL.Path == e.cfg.DialPath {
		e.serveDial(w, r)
		return
	}
	// Any non-matching path, non-POST method, or auth failure returns a silent
	// 404 Not Found without leaking any internal tunnel information (§3, §5.1).
	if r.URL.Path != e.cfg.TunnelPath || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	if e.auth == nil {
		http.NotFound(w, r)
		return
	}
	nodeID, err := e.auth.Verify(r, time.Now())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if e.draining.Load() {
		http.Error(w, "edge draining", http.StatusServiceUnavailable)
		return
	}

	// Enable full-duplex BEFORE writing headers or reading the request body (§4.2).
	rc := http.NewResponseController(w)
	if err := rc.EnableFullDuplex(); err != nil {
		http.Error(w, "full duplex required", http.StatusHTTPVersionNotSupported)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}

	conn := newFullDuplexConn(r.Body, w, rc)
	muxCfg := &edgemux.Config{
		HandshakeTimeout: e.cfg.HandshakeTimeout,
	}
	if e.cfg.SessionConfig != nil {
		cp := *e.cfg.SessionConfig
		if cp.HandshakeTimeout <= 0 {
			cp.HandshakeTimeout = e.cfg.HandshakeTimeout
		}
		muxCfg = &cp
	}
	nodeReadyCh := make(chan struct{})
	var nodeReadyOnce sync.Once
	var nodeInitOK atomic.Bool
	markNodeReady := func() {
		nodeReadyOnce.Do(func() { close(nodeReadyCh) })
	}
	defer markNodeReady()

	muxCfg.OnControlFrame = func(f edgemux.Frame) {
		if f.Header.Type == edgemux.FrameRouteSync {
			select {
			case <-nodeReadyCh:
			case <-r.Context().Done():
				return
			}
			if !nodeInitOK.Load() {
				return
			}
			e.handleRouteSync(nodeID, f.Payload)
		}
	}

	sess := edgemux.NewServer(conn, muxCfg)
	defer sess.Close()

	// Cancel session if the underlying HTTP/2 request context is cancelled.
	ctxDone := make(chan struct{})
	go func() {
		select {
		case <-r.Context().Done():
			_ = sess.Close()
		case <-ctxDone:
		}
	}()
	defer close(ctxDone)

	localHelloBytes, err := edgeproto.EncodeHello(edgeproto.HelloPayload{
		NodeID:     "edge",
		IndexBytes: e.cfg.IndexBytes,
		Capabilities: []string{
			edgeproto.CapEDG2,
			edgeproto.CapEDG2Stream,
			edgeproto.CapZstd,
			edgeproto.CapWebP,
			edgeproto.CapShadow,
		},
	})
	if err != nil {
		return
	}

	hsStart := time.Now()
	hsCtx, hsCancel := context.WithTimeout(r.Context(), e.cfg.HandshakeTimeout)
	remoteHelloBytes, err := sess.Handshake(hsCtx, localHelloBytes)
	hsCancel()
	if err != nil {
		e.cfg.Logger.Warn("edge: carrier handshake failed", "node_id", nodeID, "err", err)
		return
	}
	hsRTT := time.Since(hsStart)

	remoteHello, err := edgeproto.DecodeHello(remoteHelloBytes)
	if err != nil {
		e.cfg.Logger.Warn("edge: invalid carrier hello payload", "node_id", nodeID, "err", err)
		return
	}
	if remoteHello.NodeID != nodeID {
		e.cfg.Logger.Warn("edge: carrier hello node_id mismatch", "auth_node", nodeID, "hello_node", remoteHello.NodeID)
		return
	}

	ns, _, err := e.getOrCreateNode(
		nodeID,
		remoteHello.BaseEpoch,
		remoteHello.InstanceGen,
		remoteHello.CacheBytes,
		remoteHello.RecipeBytes,
	)
	if err != nil {
		e.cfg.Logger.Error("edge: failed to initialize node state", "node_id", nodeID, "err", err)
		return
	}
	nodeInitOK.Store(true)
	markNodeReady()

	carrierID := fmt.Sprintf("%s-%d", nodeID, e.carrierSeq.Add(1))
	carrier := &edgeproto.Carrier{
		Session:     sess,
		NodeID:      nodeID,
		CarrierID:   carrierID,
		BaseEpoch:   remoteHello.BaseEpoch,
		InstanceGen: remoteHello.InstanceGen,
		ConnectedAt: time.Now(),
	}
	carrier.SetCapabilities(remoteHello.Capabilities)
	if err := e.pool.Add(carrier); err != nil {
		e.markNodeDisconnectedIfIdle(nodeID, time.Now())
		return
	}
	ns.clearDisconnected()
	e.trackCarrier(carrier)
	e.notifyCarrierReady()
	if hsRTT > 0 {
		e.pool.RecordRTT(nodeID, carrierID, hsRTT)
	}
	defer func() {
		carrier.SetClosed(true)
		e.pool.Remove(nodeID, carrierID)
		e.untrackCarrier(carrierID)
		e.markNodeDisconnectedIfIdle(nodeID, time.Now())
	}()

	// Periodically sync heartbeat EWMA RTT into CarrierPool degradation detector,
	// and immediately mark carrier draining when peer sends FrameDrain.
	rttStop := make(chan struct{})
	defer close(rttStop)
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		var lastRTT time.Duration
		remoteDrainCh := sess.RemoteDrainNotify()
		for {
			select {
			case <-rttStop:
				return
			case <-r.Context().Done():
				return
			case <-remoteDrainCh:
				carrier.SetDraining(true)
				remoteDrainCh = nil
			case <-ticker.C:
				if ewma := sess.Stats().EWMARTT; ewma > 0 && ewma != lastRTT {
					lastRTT = ewma
					e.pool.RecordRTT(nodeID, carrierID, ewma)
				}
			}
		}
	}()

	// Block without polling until the session closes or request context ends.
	// On the edge server side, streams are opened outbound to LAN; any unexpected
	// inbound stream from LAN is reset with ErrCodeProtocol.
	for {
		st, err := sess.AcceptStream(r.Context())
		if err != nil {
			if errors.Is(err, edgemux.ErrSessionDraining) {
				carrier.SetDraining(true)
				// Wait for Drain() to finish and close the session.
				e.waitCarrierClosed(r.Context(), sess)
			}
			return
		}
		_ = st.Reset(edgemux.ErrCodeProtocol)
	}
}

func (e *Engine) waitCarrierClosed(ctx context.Context, sess *edgemux.Session) {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if sess.Stats().Closed {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (e *Engine) handleRouteSync(authNodeID string, payload []byte) {
	syncMsg, err := edgeproto.DecodeRouteSync(payload)
	if err != nil {
		e.cfg.Logger.Warn("edge: invalid ROUTE_SYNC payload", "node_id", authNodeID, "err", err)
		return
	}
	if syncMsg.NodeID != authNodeID {
		e.cfg.Logger.Warn("edge: ROUTE_SYNC node_id mismatch", "auth_node", authNodeID, "sync_node", syncMsg.NodeID)
		return
	}

	e.routeSyncMu.Lock()
	defer e.routeSyncMu.Unlock()

	if prev, exists := e.routeGens[authNodeID]; exists && syncMsg.Gen < prev {
		e.cfg.Logger.Warn("edge: ignored stale ROUTE_SYNC", "node_id", authNodeID, "got_gen", syncMsg.Gen, "cur_gen", prev)
		return
	}
	isOwnerOffline := func(oldNodeID string) bool {
		return len(e.pool.List(oldNodeID)) == 0
	}
	if err := e.registry.ApplySyncWithTakeover(syncMsg, isOwnerOffline); err != nil {
		e.cfg.Logger.Warn("edge: ROUTE_SYNC rejected", "node_id", authNodeID, "gen", syncMsg.Gen, "err", err)
		return
	}
	e.routeGens[authNodeID] = syncMsg.Gen
	if ns, ok := e.GetNodeState(authNodeID); ok {
		ns.acceptRouteGen(syncMsg.Gen)
	}
}

// fullDuplexConn adapts an HTTP/2 full-duplex server request body and response
// writer into an io.ReadWriteCloser with Flush() for edgemux.Session.
type fullDuplexConn struct {
	r  io.ReadCloser
	w  http.ResponseWriter
	rc *http.ResponseController

	mu     sync.Mutex
	closed bool
}

func newFullDuplexConn(r io.ReadCloser, w http.ResponseWriter, rc *http.ResponseController) *fullDuplexConn {
	return &fullDuplexConn{r: r, w: w, rc: rc}
}

func (c *fullDuplexConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *fullDuplexConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	return c.w.Write(p)
}

func (c *fullDuplexConn) Flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	_ = c.rc.Flush()
}

func (c *fullDuplexConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	return c.r.Close()
}
