package lan

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/internal/hotreload"
)

// Engine is the LAN-side EdgeLink data-plane and control-plane engine.
// It manages independent multi-Carrier H2 pools across one or more Edge egress
// servers sharing a single EDG2 DecoderState, dynamic route and egress reloading,
// EDG2 decoding with early EDG2_OK confirmation, SSE micro-batch coalescing,
// WebSocket Upgrade bridging, Shadow Sink validation, and L3b UDS cache handoff.
type Engine struct {
	cfg            Config
	upstreamClient *http.Client

	routes  *routeTable
	decoder *edg2.DecoderState
	budget  *edg2.InflightBudget

	idMu        sync.RWMutex
	baseEpoch   string
	instanceGen uint64

	egressesMu       sync.RWMutex
	egresses         map[string]*egressManager
	drainingEgresses map[*egressManager]struct{}
	nextCarrierID    atomic.Uint64

	handoffLn         *hotreload.PeerCredListener
	adminMgr          *hotreload.AdminSocketManager
	adminSrv          *http.Server
	handoffInProgress atomic.Bool

	stateMu   sync.Mutex
	started   bool
	draining  bool
	closed    bool
	ctx       context.Context
	cancel    context.CancelFunc
	drainCh   chan struct{}
	drainOnce sync.Once
	readyCh   chan struct{}
	readyOnce sync.Once
	wg        sync.WaitGroup
	streamWG  sync.WaitGroup

	activeStreams  atomic.Int64
	shadowOK       atomic.Int64
	shadowMismatch atomic.Int64
	edg2Hits       atomic.Int64
	edg2Missing    atomic.Int64
}

// New creates a new LAN Engine with the given Config.
func New(cfg Config) (*Engine, error) {
	norm, err := cfg.normalize()
	if err != nil {
		return nil, err
	}

	upstreamClient := norm.UpstreamClient
	if upstreamClient == nil {
		upstreamClient = &http.Client{
			Transport: &http.Transport{
				Proxy: nil,
				DialContext: (&net.Dialer{
					Timeout:   15 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				MaxIdleConns:        256,
				MaxIdleConnsPerHost: 64,
				IdleConnTimeout:     90 * time.Second,
				// Preserve Content-Encoding (e.g. zstd) faithfully.
				DisableCompression: true,
			},
			// Do not follow redirects automatically; proxy upstream responses transparently.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	rt := newRouteTable()
	if norm.RoutesPath != "" {
		if _, err := rt.LoadFile(norm.RoutesPath); err != nil {
			return nil, fmt.Errorf("lan: load initial routes: %w", err)
		}
	} else if norm.InitialRoutes != nil {
		if _, err := rt.Apply(norm.InitialRoutes); err != nil {
			return nil, fmt.Errorf("lan: apply initial routes: %w", err)
		}
	}

	var budget *edg2.InflightBudget
	if norm.InflightBudgetBytes > 0 {
		budget = edg2.NewInflightBudget(norm.InflightBudgetBytes)
	} else {
		budget = edg2.NewInflightBudget(0) // unlimited
	}

	eng := &Engine{
		cfg:              norm,
		upstreamClient:   upstreamClient,
		routes:           rt,
		decoder:          edg2.NewDecoderState(norm.CacheBytes, norm.RecipeBytes),
		budget:           budget,
		baseEpoch:        norm.BaseEpoch,
		instanceGen:      norm.InstanceGen,
		egresses:         make(map[string]*egressManager, len(norm.Egresses)),
		drainingEgresses: make(map[*egressManager]struct{}),
		drainCh:          make(chan struct{}),
		readyCh:          make(chan struct{}),
	}

	for _, egCfg := range norm.Egresses {
		em, err := newEgressManager(eng, egCfg)
		if err != nil {
			return nil, err
		}
		eng.egresses[egCfg.Name] = em
	}

	return eng, nil
}

// Start launches the optional handoff UDS listener, optional admin UDS server,
// and staggered multi-Carrier dialers for all configured egresses.
func (e *Engine) Start(ctx context.Context) error {
	if err := e.startCarriersOnly(ctx); err != nil {
		return err
	}
	if err := e.startLocalSockets(); err != nil {
		_ = e.Close()
		return err
	}
	return nil
}

func (e *Engine) startCarriersOnly(ctx context.Context) error {
	e.stateMu.Lock()
	if e.closed {
		e.stateMu.Unlock()
		return ErrEngineClosed
	}
	if e.started {
		e.stateMu.Unlock()
		return ErrAlreadyStarted
	}
	e.started = true
	e.ctx, e.cancel = context.WithCancel(ctx)
	runCtx := e.ctx
	e.stateMu.Unlock()

	e.egressesMu.RLock()
	managers := make([]*egressManager, 0, len(e.egresses))
	for _, em := range e.egresses {
		managers = append(managers, em)
	}
	e.egressesMu.RUnlock()

	for _, em := range managers {
		em.start(runCtx)
	}
	return nil
}

func (e *Engine) startLocalSockets() error {
	if e.cfg.HandoffSocketPath != "" {
		if err := e.startHandoffListener(); err != nil {
			return err
		}
	}
	if e.cfg.AdminSocketPath != "" {
		if err := e.startAdminServer(); err != nil {
			return err
		}
	}
	return nil
}

const (
	handoffReadyTimeout       = 15 * time.Second
	handoffExtraEgressTimeout = 2 * time.Second
)

// StartWithHandoff performs an L3b Make-Before-Break startup:
//  1. Connects to oldHandoffSockPath (if non-empty) to stream-import the 4 GiB
//     LRU cache and inherit (BaseEpoch, oldInstanceGen+1, oldRouteGen) with zero disk I/O.
//  2. Starts egress Carriers ONLY (without binding handoff_sock or admin_sock yet
//     so identical configs never self-conflict with the old instance).
//  3. Waits up to 15s for >=1 egress to become ready, then up to 2s best-effort
//     for any remaining egresses (preventing single-egress outage from deadlocking).
//  4. Commits handoff to the old instance (old closes handoff_sock, relocates
//     admin_sock, calls ReleaseAll(), and enters Drain).
//  5. Binds this instance's own handoff_sock and admin_sock.
func (e *Engine) StartWithHandoff(ctx context.Context, oldHandoffSockPath string) error {
	if oldHandoffSockPath == "" {
		return e.Start(ctx)
	}

	hs, err := e.ImportFromPeer(ctx, oldHandoffSockPath)
	if err != nil {
		return err
	}
	if err := e.startCarriersOnly(ctx); err != nil {
		_ = hs.Abort()
		return err
	}

	readyCtx, readyCancel := context.WithTimeout(ctx, handoffReadyTimeout)
	err = e.WaitReady(readyCtx)
	if err == nil {
		e.egressesMu.RLock()
		egressCount := len(e.egresses)
		e.egressesMu.RUnlock()
		if egressCount > 1 {
			extraCtx, extraCancel := context.WithTimeout(readyCtx, handoffExtraEgressTimeout)
			if extraErr := e.WaitAllReady(extraCtx); extraErr != nil {
				e.cfg.Logger.Warn("lan handoff: proceeding with partial egress readiness", "err", extraErr)
			}
			extraCancel()
		}
	}
	readyCancel()

	if err != nil {
		_ = hs.Abort()
		_ = e.Close()
		return fmt.Errorf("lan: handoff wait ready: %w", err)
	}

	if err := hs.CommitAndDrainPeer(); err != nil {
		_ = e.Close()
		return fmt.Errorf("lan: commit handoff to peer: %w", err)
	}

	if err := e.startLocalSockets(); err != nil {
		_ = e.Close()
		return err
	}
	return nil
}

func (e *Engine) markReady() {
	e.readyOnce.Do(func() {
		close(e.readyCh)
	})
}

// WaitReady blocks until at least one Carrier on any egress has completed
// Handshake and ROUTE_SYNC, or ctx expires / engine closes.
func (e *Engine) WaitReady(ctx context.Context) error {
	select {
	case <-e.readyCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// WaitAllReady blocks until every currently configured egress has at least one
// active Carrier that completed Handshake and ROUTE_SYNC, or ctx expires.
func (e *Engine) WaitAllReady(ctx context.Context) error {
	e.egressesMu.RLock()
	managers := make([]*egressManager, 0, len(e.egresses))
	for _, em := range e.egresses {
		managers = append(managers, em)
	}
	e.egressesMu.RUnlock()

	for _, em := range managers {
		if err := em.waitReady(ctx); err != nil {
			return err
		}
	}
	return nil
}

// ReloadRoutes atomically reloads routes.yaml (from Config.RoutesPath),
// increments Gen, and pushes filtered FrameRouteSync to all active egresses.
// If parsing or validation fails, the previous route table remains intact.
func (e *Engine) ReloadRoutes() (uint64, error) {
	if e.cfg.RoutesPath == "" {
		return 0, fmt.Errorf("%w: routes_path not configured", ErrInvalidConfig)
	}
	gen, err := e.routes.LoadFile(e.cfg.RoutesPath)
	if err != nil {
		return 0, err
	}
	_ = e.pushRouteSync()
	return gen, nil
}

// UpdateRoutes atomically replaces the route table in memory, increments Gen,
// and pushes filtered FrameRouteSync to all active egresses.
func (e *Engine) UpdateRoutes(cfg *edgeproto.RoutesConfig) (uint64, error) {
	gen, err := e.routes.Apply(cfg)
	if err != nil {
		return 0, err
	}
	_ = e.pushRouteSync()
	return gen, nil
}

func (e *Engine) pushRouteSync() error {
	e.egressesMu.RLock()
	managers := make([]*egressManager, 0, len(e.egresses))
	for _, em := range e.egresses {
		managers = append(managers, em)
	}
	e.egressesMu.RUnlock()

	var firstErr error
	for _, em := range managers {
		if err := em.pushRouteSync(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ReloadEgresses dynamically adds, updates, or gracefully removes Edge egress
// targets at runtime (e.g. on SIGHUP):
//   - Added egresses immediately start staggered Carrier dials and push routes.
//   - Removed egresses are gracefully drained without interrupting in-flight
//     streams or affecting remaining egresses.
//   - Egresses whose host filter changed push an updated filtered FrameRouteSync.
//   - Egresses whose connection parameters changed are replaced Make-Before-Break.
func (e *Engine) ReloadEgresses(egresses []EgressConfig) error {
	norm, err := normalizeEgressConfigs(egresses, e.cfg)
	if err != nil {
		return err
	}

	e.stateMu.Lock()
	if e.closed {
		e.stateMu.Unlock()
		return ErrEngineClosed
	}
	if e.draining {
		e.stateMu.Unlock()
		return ErrEngineDraining
	}
	started := e.started
	runCtx := e.ctx
	e.stateMu.Unlock()

	desired := make(map[string]EgressConfig, len(norm))
	for _, cfg := range norm {
		desired[cfg.Name] = cfg
	}

	// Pre-build new egressManagers before mutating engine state so any transport
	// construction error leaves the active egress set completely untouched.
	e.egressesMu.Lock()
	toStart := make([]*egressManager, 0)
	toDrain := make([]*egressManager, 0)
	toSync := make([]*egressManager, 0)

	created := make(map[string]*egressManager)
	for name, cfg := range desired {
		cur, exists := e.egresses[name]
		if !exists || !cur.sameConnectionConfig(cfg) {
			em, err := newEgressManager(e, cfg)
			if err != nil {
				e.egressesMu.Unlock()
				return err
			}
			created[name] = em
		}
	}

	// Apply removals.
	for name, cur := range e.egresses {
		if _, keep := desired[name]; !keep {
			delete(e.egresses, name)
			e.drainingEgresses[cur] = struct{}{}
			toDrain = append(toDrain, cur)
		}
	}

	// Apply additions and updates.
	for name, cfg := range desired {
		if em, ok := created[name]; ok {
			if old, existed := e.egresses[name]; existed {
				e.drainingEgresses[old] = struct{}{}
				toDrain = append(toDrain, old)
			}
			e.egresses[name] = em
			toStart = append(toStart, em)
		} else if cur, existed := e.egresses[name]; existed {
			cur.setKeyRing(cfg.KeyRing)
			cur.setHosts(cfg.Hosts)
			toSync = append(toSync, cur)
		}
	}
	e.egressesMu.Unlock()

	if started {
		for _, em := range toStart {
			em.start(runCtx)
		}
		for _, em := range toSync {
			_ = em.pushRouteSync()
		}
		for _, oldEM := range toDrain {
			e.wg.Add(1)
			go func(target *egressManager) {
				defer e.wg.Done()
				defer e.removeDrainingEgress(target)
				drainCtx, cancel := context.WithTimeout(runCtx, e.cfg.DrainTimeout)
				defer cancel()
				_ = target.drain(drainCtx)
			}(oldEM)
		}
	} else {
		for _, oldEM := range toDrain {
			oldEM.close()
			e.removeDrainingEgress(oldEM)
		}
	}

	return nil
}

func (e *Engine) removeDrainingEgress(em *egressManager) {
	e.egressesMu.Lock()
	delete(e.drainingEgresses, em)
	e.egressesMu.Unlock()
}

// EnterDrain initiates graceful L3b drain (§5.4):
//  1. Marks the engine draining (stops dialing new carriers across all egresses).
//  2. Immediately releases the decoder's Cache + Recipes via ReleaseAll()
//     (and debug.FreeOSMemory()) since in-flight SSE responses no longer touch
//     the cache, compressing the 2x RAM peak window to ~1.5s.
//  3. Moves admin.sock to edge-admin.<pid>.sock if active.
//  4. Concurrently drains all active Carriers across all egresses.
func (e *Engine) EnterDrain(ctx context.Context) error {
	e.stateMu.Lock()
	e.draining = true
	adminMgr := e.adminMgr
	handoffLn := e.handoffLn
	e.stateMu.Unlock()

	e.drainOnce.Do(func() {
		close(e.drainCh)
	})

	// Immediately release chunk/recipe LRU memory back to the OS (§5.4).
	e.decoder.ReleaseAll()

	if adminMgr != nil {
		_, _ = adminMgr.MoveToDrainPath()
	}

	if handoffLn != nil {
		_ = handoffLn.Close()
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, e.cfg.DrainTimeout)
		defer cancel()
	}

	e.egressesMu.Lock()
	toDrain := make([]*egressManager, 0, len(e.egresses)+len(e.drainingEgresses))
	for _, em := range e.egresses {
		toDrain = append(toDrain, em)
	}
	for em := range e.drainingEgresses {
		toDrain = append(toDrain, em)
	}
	e.egressesMu.Unlock()

	var drainWG sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error
	for _, em := range toDrain {
		drainWG.Add(1)
		go func(target *egressManager) {
			defer drainWG.Done()
			if err := target.drain(ctx); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
			}
		}(em)
	}
	drainWG.Wait()

	// Wait for all in-flight stream handler goroutines to exit cleanly.
	streamDone := make(chan struct{})
	go func() {
		e.streamWG.Wait()
		close(streamDone)
	}()
	select {
	case <-streamDone:
	case <-ctx.Done():
		if firstErr == nil {
			firstErr = ctx.Err()
		}
	}

	return firstErr
}

// Close immediately terminates the engine, closing all egresses, carriers,
// listeners, and background goroutines.
func (e *Engine) Close() error {
	e.stateMu.Lock()
	if e.closed {
		e.stateMu.Unlock()
		return nil
	}
	e.closed = true
	e.draining = true
	cancel := e.cancel
	handoffLn := e.handoffLn
	adminSrv := e.adminSrv
	adminMgr := e.adminMgr
	e.stateMu.Unlock()

	e.drainOnce.Do(func() {
		close(e.drainCh)
	})
	if cancel != nil {
		cancel()
	}

	if handoffLn != nil {
		_ = handoffLn.Close()
	}
	if adminSrv != nil {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = adminSrv.Shutdown(shutdownCtx)
		shutdownCancel()
	}
	if adminMgr != nil {
		_ = adminMgr.Close()
	}

	e.egressesMu.Lock()
	all := make([]*egressManager, 0, len(e.egresses)+len(e.drainingEgresses))
	for _, em := range e.egresses {
		all = append(all, em)
	}
	for em := range e.drainingEgresses {
		all = append(all, em)
	}
	e.egressesMu.Unlock()

	for _, em := range all {
		em.close()
	}

	e.wg.Wait()
	e.streamWG.Wait()

	if tr, ok := e.upstreamClient.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
	return nil
}

// DecoderState returns the engine's EDG2 DecoderState (for inspection or testing).
func (e *Engine) DecoderState() *edg2.DecoderState {
	return e.decoder
}

// Identity returns the current (BaseEpoch, InstanceGen) tuple.
func (e *Engine) Identity() (string, uint64) {
	return e.identity()
}

func (e *Engine) identity() (string, uint64) {
	e.idMu.RLock()
	ep, gen := e.baseEpoch, e.instanceGen
	e.idMu.RUnlock()
	return ep, gen
}

func (e *Engine) setIdentity(baseEpoch string, instanceGen uint64) {
	e.idMu.Lock()
	e.baseEpoch = baseEpoch
	e.instanceGen = instanceGen
	e.idMu.Unlock()
}

func (e *Engine) isDraining() bool {
	e.stateMu.Lock()
	d := e.draining || e.closed
	e.stateMu.Unlock()
	return d
}

// Stats returns a point-in-time snapshot of engine metrics including per-egress health.
func (e *Engine) Stats() Stats {
	ep, instGen := e.identity()
	routeGen, routeCount := e.routes.SnapshotMeta()

	e.egressesMu.RLock()
	activeList := make([]*egressManager, 0, len(e.egresses))
	for _, em := range e.egresses {
		activeList = append(activeList, em)
	}
	drainingList := make([]*egressManager, 0, len(e.drainingEgresses))
	for em := range e.drainingEgresses {
		drainingList = append(drainingList, em)
	}
	e.egressesMu.RUnlock()

	egStats := make([]EgressStats, 0, len(activeList)+len(drainingList))
	activeCarriers := 0
	drainingCarriers := 0
	for _, em := range activeList {
		st := em.stats()
		activeCarriers += st.ActiveCarriers
		drainingCarriers += st.DrainingCarriers
		egStats = append(egStats, st)
	}
	for _, em := range drainingList {
		st := em.stats()
		activeCarriers += st.ActiveCarriers
		drainingCarriers += st.DrainingCarriers
		egStats = append(egStats, st)
	}
	sort.Slice(egStats, func(i, j int) bool {
		if egStats[i].Name != egStats[j].Name {
			return egStats[i].Name < egStats[j].Name
		}
		return egStats[i].Status < egStats[j].Status
	})

	cacheStats := e.decoder.Cache.Metrics()
	recipeStats := e.decoder.Recipes.Metrics()

	return Stats{
		NodeID:           e.cfg.NodeID,
		BaseEpoch:        ep,
		InstanceGen:      instGen,
		Draining:         e.isDraining(),
		RouteGen:         routeGen,
		RouteCount:       routeCount,
		ActiveCarriers:   activeCarriers,
		DrainingCarriers: drainingCarriers,
		ActiveStreams:    e.activeStreams.Load(),
		Egresses:         egStats,
		Cache:            cacheStats,
		Recipes:          recipeStats,
		CacheHitRate:     cacheStats.HitRate(),
		ShadowOK:         e.shadowOK.Load(),
		ShadowMismatch:   e.shadowMismatch.Load(),
		EDG2Hits:         e.edg2Hits.Load(),
		EDG2Missing:      e.edg2Missing.Load(),
	}
}
