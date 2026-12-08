package edge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/internal/hotreload"
)

// Engine is the core egress-side EdgeFabric data-plane and control-plane engine.
type Engine struct {
	cfg      Config
	auth     *edgeproto.Authenticator
	registry *edgeproto.RouteRegistry
	pool     *edgeproto.CarrierPool
	budget   *edg2.InflightBudget

	dialAuth    *edgeproto.Authenticator
	dialAllowed map[string]struct{}
	dialGuard   *dialGuard

	nodesMu sync.RWMutex
	nodes   map[string]*NodeEncoderState

	routeSyncMu sync.Mutex
	routeGens   map[string]uint64

	carriersMu     sync.Mutex
	activeCarriers map[string]*edgeproto.Carrier
	carrierSeq     atomic.Uint64

	fallbackMu      sync.RWMutex
	fallbackProxies map[string]*httputil.ReverseProxy

	// Shadow UDS receiver state.
	shadowCh      chan *edgeproto.ShadowEnvelope
	shadowUsed    atomic.Int64
	shadowSent    atomic.Uint64
	shadowDropped atomic.Uint64
	shadowErrors  atomic.Uint64

	// Listeners, HTTP servers, and hotreload managers.
	mu        sync.Mutex
	started   bool
	hrMgr     *hotreload.Manager
	adminMgr  *hotreload.AdminSocketManager
	frontLn      net.Listener
	tunnelLn     net.Listener
	shadowLn     net.Listener
	tcpListeners []tcpListenerEntry
	frontSrv     *http.Server
	tunnelSrv    *http.Server
	adminSrv     *http.Server

	runCtx    context.Context
	runCancel context.CancelFunc
	frontWG   sync.WaitGroup
	tcpWG     sync.WaitGroup
	bgWG      sync.WaitGroup

	tcpConnsMu     sync.Mutex
	activeTCPConns map[net.Conn]struct{}

	carrierReadyCh   chan struct{}
	carrierReadyOnce sync.Once

	drainOnce         sync.Once
	drainDone         chan struct{}
	upgradeHandoverAt atomic.Int64
	drainErr     error
	upgradeDrain atomic.Bool

	draining atomic.Bool
	closed   atomic.Bool

	proactiveDrainMu sync.Mutex
	proactiveDrainAt map[string]time.Time

	reclaimedNodes atomic.Uint64
}

// New constructs an Edge Engine with cfg. Call Start to bind listeners and begin serving.
func New(cfg Config) *Engine {
	norm := cfg.normalized()
	var auth *edgeproto.Authenticator
	if norm.Keys != nil {
		auth = edgeproto.NewAuthenticator(norm.Keys, norm.AuthConfig)
	}

	var (
		dialAuth    *edgeproto.Authenticator
		dialAllowed map[string]struct{}
		dialG       *dialGuard
	)
	if norm.DialPath != "" && norm.DialKeys != nil {
		dialAuth = edgeproto.NewAuthenticator(norm.DialKeys, norm.AuthConfig)
		dialAllowed = make(map[string]struct{}, len(norm.DialAllowedRoutes))
		for _, r := range norm.DialAllowedRoutes {
			dialAllowed[r] = struct{}{}
		}
		dialG = newDialGuard(norm)
	}

	eng := &Engine{
		cfg:              norm,
		auth:             auth,
		registry:         edgeproto.NewRouteRegistry(),
		budget:           edg2.NewInflightBudget(norm.InflightLimitBytes),
		dialAuth:         dialAuth,
		dialAllowed:      dialAllowed,
		dialGuard:        dialG,
		nodes:            make(map[string]*NodeEncoderState),
		routeGens:       make(map[string]uint64),
		activeCarriers:   make(map[string]*edgeproto.Carrier),
		activeTCPConns:   make(map[net.Conn]struct{}),
		fallbackProxies:  make(map[string]*httputil.ReverseProxy),
		carrierReadyCh:   make(chan struct{}),
		drainDone:        make(chan struct{}),
		proactiveDrainAt: make(map[string]time.Time),
	}

	var poolCfg edgeproto.PoolConfig
	if norm.PoolConfig != nil {
		poolCfg = *norm.PoolConfig
	}
	if poolCfg.OnDegraded == nil {
		poolCfg.OnDegraded = eng.onCarrierDegraded
	}
	eng.pool = edgeproto.NewCarrierPool(&poolCfg)
	return eng
}

func (e *Engine) onCarrierDegraded(c *edgeproto.Carrier, reason string) {
	if c == nil || c.Session == nil || e.closed.Load() || e.draining.Load() {
		return
	}
	// Only trigger proactive L2 drain when another healthy carrier is available
	// for this node; never drain the last healthy carrier.
	if e.pool.HealthyCount(c.NodeID) <= 1 {
		e.cfg.Logger.Warn("edge: carrier degraded but is last healthy carrier",
			"node_id", c.NodeID, "carrier_id", c.CarrierID, "reason", reason)
		return
	}
	// Rate-limit RTT-triggered proactive drains per node so a shared-ISP bufferbloat
	// spike never cascades drains across all carriers at once.
	if strings.HasPrefix(reason, "ewma_rtt") {
		const rttDrainCooldown = 15 * time.Second
		now := time.Now()
		e.proactiveDrainMu.Lock()
		if last, ok := e.proactiveDrainAt[c.NodeID]; ok && now.Sub(last) < rttDrainCooldown {
			e.proactiveDrainMu.Unlock()
			return
		}
		e.proactiveDrainAt[c.NodeID] = now
		e.proactiveDrainMu.Unlock()
	}
	e.cfg.Logger.Warn("edge: carrier degraded; initiating proactive L2 drain",
		"node_id", c.NodeID, "carrier_id", c.CarrierID, "reason", reason)
	c.SetDraining(true)
	e.bgWG.Add(1)
	go func(sess *edgemux.Session) {
		defer e.bgWG.Done()
		drainCtx, cancel := context.WithTimeout(context.Background(), e.cfg.DrainTimeout)
		defer cancel()
		_ = sess.Drain(drainCtx)
	}(c.Session)
}

func (e *Engine) notifyCarrierReady() {
	e.carrierReadyOnce.Do(func() {
		close(e.carrierReadyCh)
	})
}

// Registry returns the engine's RouteRegistry.
func (e *Engine) Registry() *edgeproto.RouteRegistry { return e.registry }

// Pool returns the engine's CarrierPool.
func (e *Engine) Pool() *edgeproto.CarrierPool { return e.pool }

// InflightBudget returns the engine's global EDG2 InflightBudget.
func (e *Engine) InflightBudget() *edg2.InflightBudget { return e.budget }

// FrontAddr returns the bound front listener address, or "" if not listening.
func (e *Engine) FrontAddr() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.frontLn == nil {
		return ""
	}
	return e.frontLn.Addr().String()
}

// TunnelAddr returns the bound tunnel listener address, or "" if not listening.
func (e *Engine) TunnelAddr() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.tunnelLn == nil {
		return ""
	}
	return e.tunnelLn.Addr().String()
}

// ShadowAddr returns the bound shadow UDS path, or "" if not enabled.
func (e *Engine) ShadowAddr() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.shadowLn == nil {
		return ""
	}
	return e.shadowLn.Addr().String()
}

// AdminAddr returns the current admin UDS path, or "" if not enabled.
func (e *Engine) AdminAddr() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.adminMgr == nil {
		return ""
	}
	return e.adminMgr.Listener().Addr().String()
}

// TCPListenerAddr returns the bound address of the named static L4 TCP listener,
// or "" if not configured or not started.
func (e *Engine) TCPListenerAddr(name string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, entry := range e.tcpListeners {
		if entry.name == name && entry.ln != nil {
			return entry.ln.Addr().String()
		}
	}
	return ""
}

// Start applies memory guardrails, imports hot state if launched via SIGUSR2
// upgrade, binds or inherits all configured listeners via hotreload.Manager,
// starts all HTTP/shadow/admin servers, and signals READY to any parent process.
func (e *Engine) Start(ctx context.Context) error {
	if e.cfg.DialPath != "" && e.cfg.DialPath == e.cfg.TunnelPath {
		return fmt.Errorf("edge: dial_path %q must not equal tunnel_path", e.cfg.DialPath)
	}
	for i, route := range e.cfg.DialAllowedRoutes {
		if err := edgeproto.ValidateTCPRouteName(route); err != nil {
			return fmt.Errorf("edge: dial_allowed_routes[%d] (%q): %w", i, route, err)
		}
	}

	e.mu.Lock()
	if e.started {
		e.mu.Unlock()
		return errors.New("edge: engine already started")
	}
	e.started = true
	e.mu.Unlock()

	if e.cfg.MemLimits.MemLimitMiB > 0 || e.cfg.MemLimits.OOMScoreAdj > 0 {
		e.cfg.MemLimits.Apply()
	}

	hrMgr, err := hotreload.NewManager()
	if err != nil {
		_ = hotreload.NotifyReady(err)
		return fmt.Errorf("edge: init hotreload manager: %w", err)
	}

	if hotreload.HasStateFD() {
		if err := hotreload.ReceiveState(e.ImportHotState); err != nil {
			_ = hrMgr.Close()
			_ = hotreload.NotifyReady(err)
			return fmt.Errorf("edge: import hot state: %w", err)
		}
	}

	listenOpts := []hotreload.ListenOption{
		hotreload.WithUnixPerm(e.cfg.UnixPerm),
		hotreload.WithReplaceExisting(true),
	}

	var frontLn, tunnelLn, shadowLn net.Listener
	cleanup := func(cause error) error {
		if e.adminMgr != nil {
			_ = e.adminMgr.Close()
		}
		_ = hrMgr.Close()
		_ = hotreload.NotifyReady(cause)
		return cause
	}

	if e.cfg.FrontAddr != "" {
		netw := e.cfg.FrontNetwork
		if netw == "" {
			netw = "tcp"
		}
		frontLn, err = hrMgr.Listen("front", netw, e.cfg.FrontAddr, listenOpts...)
		if err != nil {
			return cleanup(fmt.Errorf("edge: listen front: %w", err))
		}
	}

	if e.cfg.TunnelAddr != "" {
		netw := e.cfg.TunnelNetwork
		if netw == "" {
			netw = "tcp"
		}
		tunnelLn, err = hrMgr.Listen("tunnel", netw, e.cfg.TunnelAddr, listenOpts...)
		if err != nil {
			return cleanup(fmt.Errorf("edge: listen tunnel: %w", err))
		}
	}

	if e.cfg.ShadowSocket != "" {
		shadowLn, err = hrMgr.Listen("shadow", "unix", e.cfg.ShadowSocket, listenOpts...)
		if err != nil {
			return cleanup(fmt.Errorf("edge: listen shadow: %w", err))
		}
	}

	var tcpListeners []tcpListenerEntry
	if len(e.cfg.TCPListeners) > 0 {
		seenTCP := make(map[string]struct{}, len(e.cfg.TCPListeners))
		tcpListeners = make([]tcpListenerEntry, 0, len(e.cfg.TCPListeners))
		for i, tl := range e.cfg.TCPListeners {
			if err := edgeproto.ValidateTCPRouteName(tl.Name); err != nil {
				return cleanup(fmt.Errorf("edge: tcp_listeners[%d]: %w", i, err))
			}
			if _, dup := seenTCP[tl.Name]; dup {
				return cleanup(fmt.Errorf("edge: tcp_listeners[%d]: duplicate name %q", i, tl.Name))
			}
			seenTCP[tl.Name] = struct{}{}
			addr := strings.TrimSpace(tl.Listen)
			if addr == "" {
				return cleanup(fmt.Errorf("edge: tcp_listeners[%d] (%s): empty listen address", i, tl.Name))
			}
			lower := strings.ToLower(addr)
			if strings.HasPrefix(lower, "udp://") || strings.HasPrefix(lower, "quic://") || strings.HasPrefix(lower, "http3://") {
				return cleanup(fmt.Errorf("edge: tcp_listeners[%d] (%s): unsupported transport %q", i, tl.Name, addr))
			}
			ln, lerr := hrMgr.Listen("tcp:"+tl.Name, "tcp", addr, listenOpts...)
			if lerr != nil {
				return cleanup(fmt.Errorf("edge: listen tcp %q (%s): %w", tl.Name, addr, lerr))
			}
			tcpListeners = append(tcpListeners, tcpListenerEntry{
				name: tl.Name,
				ln:   ln,
			})
		}
	}

	_ = hrMgr.CloseUnusedInherited()

	var adminMgr *hotreload.AdminSocketManager
	if e.cfg.AdminSocket != "" {
		adminMgr, err = hotreload.NewAdminSocketManager(e.cfg.AdminSocket, e.cfg.UnixPerm)
		if err != nil {
			return cleanup(fmt.Errorf("edge: listen admin: %w", err))
		}
	}

	runCtx, runCancel := context.WithCancel(context.Background())

	e.mu.Lock()
	e.hrMgr = hrMgr
	e.adminMgr = adminMgr
	e.frontLn = frontLn
	e.tunnelLn = tunnelLn
	e.shadowLn = shadowLn
	e.tcpListeners = tcpListeners
	e.runCtx = runCtx
	e.runCancel = runCancel
	if frontLn != nil {
		e.frontSrv = e.newFrontServer()
	}
	if tunnelLn != nil {
		e.tunnelSrv = e.newTunnelServer()
	}
	if adminMgr != nil {
		e.adminSrv = e.newAdminServer()
	}
	e.mu.Unlock()

	if e.tunnelSrv != nil {
		e.bgWG.Add(1)
		go func() {
			defer e.bgWG.Done()
			var serr error
			if e.cfg.TunnelTLSCert != "" && e.cfg.TunnelTLSKey != "" {
				serr = e.tunnelSrv.ServeTLS(tunnelLn, e.cfg.TunnelTLSCert, e.cfg.TunnelTLSKey)
			} else {
				serr = e.tunnelSrv.Serve(tunnelLn)
			}
			if serr != nil && !errors.Is(serr, http.ErrServerClosed) && !errors.Is(serr, net.ErrClosed) {
				e.cfg.Logger.Error("edge: tunnel server stopped", "err", serr)
			}
		}()
	}

	if shadowLn != nil {
		e.startShadowWorkers(runCtx)
		e.bgWG.Add(1)
		go e.serveShadowListener(runCtx, shadowLn)
	}

	if e.adminSrv != nil {
		e.bgWG.Add(1)
		go func() {
			defer e.bgWG.Done()
			if err := e.adminSrv.Serve(adminMgr.Listener()); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				e.cfg.Logger.Error("edge: admin server stopped", "err", err)
			}
		}()
	}

	if e.cfg.NodeIdleTTL > 0 && e.cfg.NodeIdleCheckInterval > 0 {
		e.bgWG.Add(1)
		go e.runIdleReaper(runCtx)
	}

	// During an L3a SIGUSR2 upgrade where routes/nodes were inherited, notify the
	// parent READY first (so parent releases tunnelLn and sends FrameDrain to LAN
	// for 0ms reconnect into this child), and wait briefly for >=1 healthy Carrier
	// before accepting Front/TCP traffic so 404/502/reset windows stay at 0ms.
	hasFrontOrTCP := e.frontSrv != nil || len(tcpListeners) > 0
	deferFront := hrMgr.HasInherited() && hasFrontOrTCP && e.tunnelSrv != nil &&
		(len(e.registry.Snapshot()) > 0 || len(e.registry.TCPSnapshot()) > 0 || e.hasNodes())

	if e.frontSrv != nil && !deferFront {
		e.bgWG.Add(1)
		go func() {
			defer e.bgWG.Done()
			if err := e.frontSrv.Serve(frontLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				e.cfg.Logger.Error("edge: front server stopped", "err", err)
			}
		}()
	}
	if len(tcpListeners) > 0 && !deferFront {
		for _, entry := range tcpListeners {
			e.bgWG.Add(1)
			go e.serveTCPListener(runCtx, entry)
		}
	}

	if err := hotreload.NotifyReady(nil); err != nil {
		e.cfg.Logger.Warn("edge: notify ready failed", "err", err)
	}
	if !hrMgr.HasInherited() {
		if err := hotreload.SDNotifyReady(fmt.Sprintf("Serving (pid=%d)", os.Getpid())); err != nil {
			e.cfg.Logger.Warn("edge: sd_notify READY failed", "err", err)
		}
	} else {
		// Double-insurance alongside parent's MAINPID=<child>\nREADY=1 so PID 1
		// always observes the new MAINPID before the parent exits.
		if err := hotreload.SDNotifyMainPIDReady(os.Getpid(), fmt.Sprintf("Serving (pid=%d)", os.Getpid())); err != nil {
			e.cfg.Logger.Warn("edge: sd_notify child MAINPID/READY failed", "err", err)
		}
	}

	if hasFrontOrTCP && deferFront {
		e.bgWG.Add(1)
		go func() {
			defer e.bgWG.Done()
			timer := time.NewTimer(2 * time.Second)
			select {
			case <-e.carrierReadyCh:
				timer.Stop()
			case <-timer.C:
			case <-runCtx.Done():
				timer.Stop()
				return
			}
			for _, entry := range tcpListeners {
				e.bgWG.Add(1)
				go e.serveTCPListener(runCtx, entry)
			}
			if e.frontSrv != nil {
				if err := e.frontSrv.Serve(frontLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					e.cfg.Logger.Error("edge: front server stopped", "err", err)
				}
			}
		}()
	}

	// Respect caller cancellation if ctx is already done.
	if ctx != nil && ctx.Err() != nil {
		_ = e.Close()
		return ctx.Err()
	}
	return nil
}

// TriggerUpgrade performs an L3a SIGUSR2 graceful upgrade: spawns the replacement
// process with inherited listeners, streams hot encoder/WebP/route state over an
// anonymous os.Pipe(), waits for child READY, relocates admin.sock to
// edge-admin.<pid>.sock, and gracefully drains in-flight requests and Carriers (§5.4).
func (e *Engine) TriggerUpgrade(ctx context.Context, opts ...hotreload.UpgradeOption) (int, error) {
	e.mu.Lock()
	hrMgr := e.hrMgr
	adminMgr := e.adminMgr
	e.mu.Unlock()
	if hrMgr == nil {
		return 0, errors.New("edge: engine not started")
	}

	if err := hotreload.SDNotifyReloading(fmt.Sprintf("Spawning replacement process (old pid=%d)", os.Getpid())); err != nil {
		e.cfg.Logger.Warn("edge: sd_notify RELOADING failed", "err", err)
	}

	pid, err := hrMgr.Upgrade(ctx, e.ExportHotState, opts...)
	if err != nil {
		if nerr := hotreload.SDNotifyReady(fmt.Sprintf("Serving (pid=%d; upgrade aborted)", os.Getpid())); nerr != nil {
			e.cfg.Logger.Warn("edge: sd_notify READY recovery failed", "err", nerr)
		}
		return 0, err
	}

	if adminMgr != nil {
		if _, merr := adminMgr.MoveToDrainPath(); merr != nil {
			e.cfg.Logger.Warn("edge: failed to relocate admin socket to drain path", "err", merr)
		}
	}

	if err := hotreload.SDNotifyMainPIDReady(pid, fmt.Sprintf("Serving (pid=%d; old pid=%d draining)", pid, os.Getpid())); err != nil {
		e.cfg.Logger.Warn("edge: sd_notify MAINPID/READY failed", "child_pid", pid, "err", err)
	}
	e.upgradeHandoverAt.Store(time.Now().UnixNano())

	e.upgradeDrain.Store(true)
	e.draining.Store(true)

	go func() {
		drainCtx, cancel := context.WithTimeout(context.Background(), e.cfg.DrainTimeout)
		defer cancel()
		_ = e.Drain(drainCtx)
	}()

	return pid, nil
}

// Drain stops accepting new business/tunnel/shadow connections, gracefully drains
// all active Carriers and in-flight front requests until ctx expires, and closes
// the engine. Drain is idempotent and safe to call concurrently.
func (e *Engine) Drain(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	e.drainOnce.Do(func() {
		drainCtx := ctx
		go func() {
			defer close(e.drainDone)
			e.drainErr = e.doDrain(drainCtx)
		}()
	})
	select {
	case <-e.drainDone:
		return e.drainErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Engine) doDrain(ctx context.Context) error {
	e.draining.Store(true)
	if !e.upgradeDrain.Load() {
		if err := hotreload.SDNotifyStopping(fmt.Sprintf("Draining (pid=%d)", os.Getpid())); err != nil {
			e.cfg.Logger.Warn("edge: sd_notify STOPPING failed", "err", err)
		}
	}

	e.mu.Lock()
	frontSrv := e.frontSrv
	tunnelSrv := e.tunnelSrv
	shadowLn := e.shadowLn
	tcpListeners := make([]tcpListenerEntry, len(e.tcpListeners))
	copy(tcpListeners, e.tcpListeners)
	e.mu.Unlock()

	if shadowLn != nil {
		_ = shadowLn.Close()
	}

	var drainWG sync.WaitGroup
	// Shut down tunnelSrv first so tunnelLn is immediately released to the child
	// and Caddy receives HTTP/2 GOAWAY before LAN dials replacement Carriers.
	if tunnelSrv != nil {
		drainWG.Add(1)
		go func() {
			defer drainWG.Done()
			_ = tunnelSrv.Shutdown(ctx)
		}()
	}

	carriers := e.snapshotCarriers()

	// Two-phase L3a upgrade drain: notify LAN via FrameDrain while keeping
	// frontSrv, tcpListeners, and existing carriers alive until LAN establishes
	// a replacement carrier on the child (signaled by LAN's reciprocal FrameDrain)
	// or 500ms cap.
	if e.upgradeDrain.Load() && (frontSrv != nil || len(tcpListeners) > 0) && len(carriers) > 0 {
		for _, c := range carriers {
			if c.Session != nil {
				_ = c.Session.SendControl(edgemux.FrameDrain, nil)
			}
		}
		e.waitForUpgradeHandover(ctx, carriers, 500*time.Millisecond)
	}

	if frontSrv != nil {
		drainWG.Add(1)
		go func() {
			defer drainWG.Done()
			_ = frontSrv.Shutdown(ctx)
		}()
	}

	// Stop accepting new L4 TCP connections and wait for in-flight TCP tunnels
	// to drain gracefully until ctx (DrainTimeout) expires.
	if len(tcpListeners) > 0 {
		for _, entry := range tcpListeners {
			if entry.ln != nil {
				_ = entry.ln.Close()
			}
		}
		drainWG.Add(1)
		go func() {
			defer drainWG.Done()
			done := make(chan struct{})
			go func() {
				e.tcpWG.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-ctx.Done():
			}
		}()
	}

	for _, c := range carriers {
		c.SetDraining(true)
		if c.Session != nil {
			drainWG.Add(1)
			go func(carrier *edgeproto.Carrier) {
				defer drainWG.Done()
				_ = carrier.Session.Drain(ctx)
			}(c)
		}
	}
	drainWG.Wait()

	// Preserve a minimum safe handover window after SDNotifyMainPIDReady so PID 1
	// consumes MAINPID=<child> before receiving the old parent's SIGCHLD on idle drain.
	if e.upgradeDrain.Load() {
		const minUpgradeHandoverGrace = 250 * time.Millisecond
		if ts := e.upgradeHandoverAt.Load(); ts > 0 {
			if rem := minUpgradeHandoverGrace - time.Since(time.Unix(0, ts)); rem > 0 {
				timer := time.NewTimer(rem)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
				}
			}
		}
	}

	return e.Close()
}

func (e *Engine) waitForUpgradeHandover(ctx context.Context, carriers []*edgeproto.Carrier, maxWait time.Duration) {
	handoverCh := make(chan struct{}, 1)
	stopCh := make(chan struct{})
	defer close(stopCh)

	for _, c := range carriers {
		if c.Session == nil {
			continue
		}
		go func(sess *edgemux.Session) {
			select {
			case <-sess.RemoteDrainNotify():
				select {
				case handoverCh <- struct{}{}:
				default:
				}
			case <-stopCh:
			}
		}(c.Session)
	}

	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case <-handoverCh:
	case <-timer.C:
	case <-ctx.Done():
	}
}

// Close immediately shuts down all servers, listeners, carriers, shadow workers,
// and per-node WebP stages. Safe to call multiple times.
func (e *Engine) Close() error {
	if !e.closed.CompareAndSwap(false, true) {
		return nil
	}

	e.mu.Lock()
	runCancel := e.runCancel
	frontSrv := e.frontSrv
	tunnelSrv := e.tunnelSrv
	adminSrv := e.adminSrv
	hrMgr := e.hrMgr
	adminMgr := e.adminMgr
	tcpListeners := make([]tcpListenerEntry, len(e.tcpListeners))
	copy(tcpListeners, e.tcpListeners)
	e.mu.Unlock()

	if runCancel != nil {
		runCancel()
	}

	for _, entry := range tcpListeners {
		if entry.ln != nil {
			_ = entry.ln.Close()
		}
	}
	e.closeActiveTCPConns()

	for _, c := range e.snapshotCarriers() {
		c.SetClosed(true)
		if c.Session != nil {
			_ = c.Session.Close()
		}
	}

	if frontSrv != nil {
		_ = frontSrv.Close()
	}
	if tunnelSrv != nil {
		_ = tunnelSrv.Close()
	}
	if adminSrv != nil {
		_ = adminSrv.Close()
	}
	if adminMgr != nil {
		_ = adminMgr.Close()
	}
	if hrMgr != nil {
		_ = hrMgr.Close()
	}

	e.frontWG.Wait()
	e.tcpWG.Wait()
	e.bgWG.Wait()

	e.nodesMu.Lock()
	for _, ns := range e.nodes {
		ns.close()
	}
	e.nodesMu.Unlock()
	return nil
}

func (e *Engine) trackCarrier(c *edgeproto.Carrier) {
	e.carriersMu.Lock()
	e.activeCarriers[c.CarrierID] = c
	e.carriersMu.Unlock()
}

func (e *Engine) untrackCarrier(carrierID string) {
	e.carriersMu.Lock()
	delete(e.activeCarriers, carrierID)
	e.carriersMu.Unlock()
}

func (e *Engine) snapshotCarriers() []*edgeproto.Carrier {
	e.carriersMu.Lock()
	out := make([]*edgeproto.Carrier, 0, len(e.activeCarriers))
	for _, c := range e.activeCarriers {
		out = append(out, c)
	}
	e.carriersMu.Unlock()
	return out
}
