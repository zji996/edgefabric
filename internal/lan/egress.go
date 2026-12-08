package lan

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
)

var errEdgeDraining = errors.New("edge draining")

// egressManager manages an independent multi-Carrier HTTP/2 pool to a single
// Edge egress server. Faults, reconnect backoffs, L2 Make-Before-Break TTL
// rotations, and graceful drains are completely isolated per egress, while all
// egressManagers share the parent Engine's DecoderState and (BaseEpoch, InstanceGen).
type egressManager struct {
	engine       *Engine
	cfg          EgressConfig
	tunnelClient *http.Client
	keyRing      atomic.Pointer[edgeproto.KeyRing]

	hostsMu      sync.RWMutex
	allowedHosts map[string]struct{}
	hosts        []string

	stateMu        sync.Mutex
	started        bool
	draining       bool
	drainStarted   bool
	closed         bool
	ctx            context.Context
	cancel         context.CancelFunc
	drainCh        chan struct{}
	drainOnce      sync.Once
	drainDone      chan struct{}
	drainDoneOnce  sync.Once
	readyCh        chan struct{}
	readyOnce      sync.Once
	wg             sync.WaitGroup

	carriersMu       sync.RWMutex
	activeCarriers   map[uint64]*carrier
	drainingCarriers map[uint64]*carrier
}

func newEgressManager(engine *Engine, cfg EgressConfig) (*egressManager, error) {
	client, err := buildTunnelClientForEgress(cfg)
	if err != nil {
		return nil, fmt.Errorf("lan: egress %q: build tunnel client: %w", cfg.Name, err)
	}
	em := &egressManager{
		engine:           engine,
		cfg:              cfg,
		tunnelClient:     client,
		allowedHosts:     buildAllowedHostsSet(cfg.Hosts),
		hosts:            normalizeHostList(cfg.Hosts),
		drainCh:          make(chan struct{}),
		drainDone:        make(chan struct{}),
		readyCh:          make(chan struct{}),
		activeCarriers:   make(map[uint64]*carrier),
		drainingCarriers: make(map[uint64]*carrier),
	}
	if cfg.KeyRing != nil {
		em.keyRing.Store(cfg.KeyRing)
	}
	return em, nil
}

func buildAllowedHostsSet(hosts []string) map[string]struct{} {
	if len(hosts) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		if nh := normalizeHostLookup(h); nh != "" {
			m[nh] = struct{}{}
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

func normalizeHostList(hosts []string) []string {
	if len(hosts) == 0 {
		return nil
	}
	out := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		nh := normalizeHostLookup(h)
		if nh == "" {
			continue
		}
		if _, ok := seen[nh]; ok {
			continue
		}
		seen[nh] = struct{}{}
		out = append(out, nh)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (em *egressManager) setHosts(hosts []string) {
	em.hostsMu.Lock()
	em.allowedHosts = buildAllowedHostsSet(hosts)
	em.hosts = normalizeHostList(hosts)
	em.hostsMu.Unlock()
}

func (em *egressManager) currentEgressPolicy() EgressConfig {
	em.hostsMu.RLock()
	hosts := em.hosts
	em.hostsMu.RUnlock()
	return EgressConfig{
		Name:  em.cfg.Name,
		Tags:  em.cfg.Tags,
		Hosts: hosts,
	}
}

func (em *egressManager) routeSyncPayload() edgeproto.RouteSyncPayload {
	pol := em.currentEgressPolicy()
	return em.engine.routes.SyncPayloadForEgress(em.engine.cfg.NodeID, pol.Name, pol.Tags, pol.Hosts)
}

func (em *egressManager) setKeyRing(kr *edgeproto.KeyRing) {
	if kr == nil {
		return
	}
	cur := em.keyRing.Load()
	if cur == kr {
		return
	}
	if cur != nil && !kr.HasNext() {
		if sec := kr.Current(); len(sec) > 0 {
			_ = cur.SetKeys(sec, nil)
			return
		}
	}
	em.keyRing.Store(kr)
}

func (em *egressManager) sameConnectionConfig(other EgressConfig) bool {
	return em.cfg.TunnelURL == other.TunnelURL &&
		em.cfg.TunnelUnixSocket == other.TunnelUnixSocket &&
		em.cfg.KeyFile == other.KeyFile &&
		em.cfg.CarrierCount == other.CarrierCount &&
		sameStringSlice(em.cfg.Tags, other.Tags) &&
		sameTLSConfig(em.cfg.TLSConfig, other.TLSConfig)
}

func sameStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameTLSConfig(a, b *tls.Config) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.InsecureSkipVerify == b.InsecureSkipVerify &&
		a.ServerName == b.ServerName &&
		a.MinVersion == b.MinVersion
}

func (em *egressManager) start(parentCtx context.Context) {
	em.stateMu.Lock()
	if em.started || em.draining || em.closed {
		em.stateMu.Unlock()
		return
	}
	em.started = true
	em.ctx, em.cancel = context.WithCancel(parentCtx)
	em.stateMu.Unlock()

	var cumulative time.Duration
	for slot := 0; slot < em.cfg.CarrierCount; slot++ {
		if slot > 0 {
			cumulative += randomDuration(em.engine.cfg.StaggerMin, em.engine.cfg.StaggerMax)
		}
		delay := cumulative
		em.wg.Add(1)
		go em.runCarrierSlot(slot, delay)
	}
}

func (em *egressManager) isDraining() bool {
	em.stateMu.Lock()
	d := em.draining || em.closed
	em.stateMu.Unlock()
	return d
}

func (em *egressManager) waitReady(ctx context.Context) error {
	select {
	case <-em.readyCh:
		return nil
	case <-em.drainCh:
		return ErrEngineDraining
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (em *egressManager) dialCarrier(ctx context.Context, slot int) (*carrier, error) {
	if em.isDraining() || em.engine.isDraining() {
		return nil, ErrEngineDraining
	}

	kr := em.keyRing.Load()
	if kr == nil {
		return nil, edgeproto.ErrAuthNoKeys
	}
	secret := kr.Current()
	if len(secret) == 0 {
		return nil, edgeproto.ErrAuthNoKeys
	}

	pr, pw := io.Pipe()
	reqCtx, cancel := context.WithCancel(em.ctx)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, em.cfg.TunnelURL, pr)
	if err != nil {
		_ = pw.Close()
		cancel()
		return nil, err
	}
	if err := edgeproto.SignRequest(req, em.engine.cfg.NodeID, secret, time.Now()); err != nil {
		_ = pw.Close()
		cancel()
		return nil, err
	}

	stopWatch := context.AfterFunc(ctx, func() {
		cancel()
	})
	resp, err := em.tunnelClient.Do(req)
	if !stopWatch() {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		_ = pw.Close()
		cancel()
		if err != nil {
			return nil, err
		}
		return nil, ctx.Err()
	}
	if err != nil {
		_ = pw.Close()
		cancel()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pw.Close()
		cancel()
		if resp.StatusCode == http.StatusServiceUnavailable {
			return nil, fmt.Errorf("lan: egress %q carrier rejected with HTTP %d: %w", em.cfg.Name, resp.StatusCode, errEdgeDraining)
		}
		return nil, fmt.Errorf("lan: egress %q carrier rejected with HTTP %d", em.cfg.Name, resp.StatusCode)
	}

	cc := newCarrierConn(pw, resp.Body, cancel)

	var muxCfg edgemux.Config
	if em.engine.cfg.MuxConfig != nil {
		muxCfg = *em.engine.cfg.MuxConfig
	}
	if muxCfg.HandshakeTimeout <= 0 {
		muxCfg.HandshakeTimeout = em.engine.cfg.HandshakeTimeout
	}

	sess := edgemux.NewClient(cc, &muxCfg)

	baseEpoch, instGen := em.engine.identity()
	helloBytes, err := edgeproto.EncodeHello(edgeproto.HelloPayload{
		NodeID:       em.engine.cfg.NodeID,
		BaseEpoch:    baseEpoch,
		InstanceGen:  instGen,
		CacheBytes:   em.engine.cfg.CacheBytes,
		RecipeBytes:  em.engine.cfg.RecipeBytes,
		Capabilities: []string{edgeproto.CapEDG2, edgeproto.CapEDG2Stream, edgeproto.CapZstd, edgeproto.CapShadow},
	})
	if err != nil {
		_ = sess.Close()
		return nil, err
	}

	hsCtx, hsCancel := context.WithTimeout(ctx, em.engine.cfg.HandshakeTimeout)
	remoteHello, err := sess.Handshake(hsCtx, helloBytes)
	hsCancel()
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("lan: egress %q carrier handshake: %w", em.cfg.Name, err)
	}
	if _, err := edgeproto.DecodeHello(remoteHello); err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("lan: egress %q invalid peer hello: %w", em.cfg.Name, err)
	}

	syncPayload := em.routeSyncPayload()
	syncBytes, err := edgeproto.EncodeRouteSync(syncPayload)
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("lan: egress %q encode route sync: %w", em.cfg.Name, err)
	}
	if err := sess.SendControl(edgemux.FrameRouteSync, syncBytes); err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("lan: egress %q send route sync: %w", em.cfg.Name, err)
	}

	c := &carrier{
		id:     em.engine.nextCarrierID.Add(1),
		slot:   slot,
		sess:   sess,
		conn:   cc,
		doneCh: make(chan struct{}),
	}
	return c, nil
}

func (em *egressManager) registerCarrier(c *carrier) {
	em.carriersMu.Lock()
	em.activeCarriers[c.id] = c
	em.carriersMu.Unlock()

	em.readyOnce.Do(func() {
		close(em.readyCh)
	})
	em.engine.markReady()
}

func (em *egressManager) unregisterActiveCarrier(id uint64) {
	em.carriersMu.Lock()
	delete(em.activeCarriers, id)
	em.carriersMu.Unlock()
}

func (em *egressManager) moveCarrierToDraining(c *carrier) bool {
	em.carriersMu.Lock()
	defer em.carriersMu.Unlock()
	if _, ok := em.activeCarriers[c.id]; !ok {
		return false
	}
	delete(em.activeCarriers, c.id)
	em.drainingCarriers[c.id] = c
	return true
}

func (em *egressManager) removeDrainingCarrier(id uint64) {
	em.carriersMu.Lock()
	delete(em.drainingCarriers, id)
	em.carriersMu.Unlock()
}

func (em *egressManager) startAcceptLoop(c *carrier) {
	em.wg.Add(1)
	go func() {
		defer em.wg.Done()
		defer close(c.doneCh)
		for {
			st, err := c.sess.AcceptStream(em.ctx)
			if err != nil {
				return
			}
			em.engine.streamWG.Add(1)
			go func(stream *edgemux.Stream) {
				defer em.engine.streamWG.Done()
				em.engine.handleStream(em.ctx, em.currentEgressPolicy(), stream)
			}(st)
		}
	}()
}

func (em *egressManager) drainCarrierAsync(c *carrier) {
	if !em.moveCarrierToDraining(c) {
		return
	}
	em.wg.Add(1)
	go func() {
		defer em.wg.Done()
		defer em.removeDrainingCarrier(c.id)
		drainCtx, cancel := context.WithTimeout(em.ctx, em.engine.cfg.DrainTimeout)
		defer cancel()
		_ = c.sess.Drain(drainCtx)
	}()
}

func (em *egressManager) runCarrierSlot(slot int, initialDelay time.Duration) {
	defer em.wg.Done()

	if initialDelay > 0 {
		if !sleepCtx(em.ctx, em.drainCh, initialDelay) {
			return
		}
	}

	var cur *carrier
	var attempt int

	for {
		if em.isDraining() || em.ctx.Err() != nil {
			return
		}

		if cur == nil {
			c, err := em.dialCarrier(em.ctx, slot)
			if err != nil {
				if em.isDraining() || em.ctx.Err() != nil {
					return
				}
				attempt++
				delay := fullJitterBackoff(em.engine.cfg.ReconnectBaseDelay, em.engine.cfg.ReconnectMaxDelay, attempt)
				if errors.Is(err, errEdgeDraining) && attempt <= 5 {
					delay = 15 * time.Millisecond
				}
				em.engine.cfg.Logger.Debug("lan carrier dial failed, retrying", "egress", em.cfg.Name, "slot", slot, "attempt", attempt, "delay", delay, "err", err)
				if !sleepCtx(em.ctx, em.drainCh, delay) {
					return
				}
				continue
			}
			attempt = 0
			em.registerCarrier(c)
			em.startAcceptLoop(c)
			cur = c
		}

		ttl := randomDuration(em.engine.cfg.TTLMin, em.engine.cfg.TTLMax)
		ttlTimer := time.NewTimer(ttl)

		select {
		case <-cur.sess.RemoteDrainNotify():
			ttlTimer.Stop()
			if em.isDraining() || em.ctx.Err() != nil {
				return
			}
			// Edge initiated graceful drain (e.g. L3a SIGUSR2 upgrade or degraded carrier):
			// dial a replacement carrier immediately with 0ms backoff (Make-Before-Break)
			// while leaving the old carrier to finish all in-flight long SSE streams.
			replacement, err := em.dialReplacementMakeBeforeBreak(slot, cur, false)
			if err != nil {
				if em.isDraining() || em.ctx.Err() != nil {
					return
				}
				em.drainCarrierAsync(cur)
				cur = nil
				continue
			}
			old := cur
			cur = replacement
			em.drainCarrierAsync(old)

		case <-cur.doneCh:
			ttlTimer.Stop()
			em.unregisterActiveCarrier(cur.id)
			_ = cur.sess.Close()
			cur = nil
			if em.isDraining() || em.ctx.Err() != nil {
				return
			}
			attempt++
			delay := fullJitterBackoff(em.engine.cfg.ReconnectBaseDelay, em.engine.cfg.ReconnectMaxDelay, attempt)
			if !sleepCtx(em.ctx, em.drainCh, delay) {
				return
			}

		case <-ttlTimer.C:
			if em.isDraining() || em.ctx.Err() != nil {
				return
			}
			replacement, err := em.dialReplacementMakeBeforeBreak(slot, cur, true)
			if err != nil {
				if em.isDraining() || em.ctx.Err() != nil {
					return
				}
				select {
				case <-cur.doneCh:
					em.unregisterActiveCarrier(cur.id)
					_ = cur.sess.Close()
					cur = nil
				default:
				}
				continue
			}
			old := cur
			cur = replacement
			em.drainCarrierAsync(old)

		case <-em.drainCh:
			ttlTimer.Stop()
			return

		case <-em.ctx.Done():
			ttlTimer.Stop()
			return
		}
	}
}

func (em *egressManager) dialReplacementMakeBeforeBreak(slot int, old *carrier, abortOnOldClose bool) (*carrier, error) {
	attempt := 0
	for {
		if em.isDraining() || em.ctx.Err() != nil {
			return nil, ErrEngineDraining
		}
		if abortOnOldClose {
			select {
			case <-old.doneCh:
				return nil, errors.New("old carrier closed during rotation")
			default:
			}
		}

		nextC, err := em.dialCarrier(em.ctx, slot)
		if err == nil {
			em.registerCarrier(nextC)
			em.startAcceptLoop(nextC)
			return nextC, nil
		}

		attempt++
		delay := fullJitterBackoff(em.engine.cfg.ReconnectBaseDelay, em.engine.cfg.ReconnectMaxDelay, attempt)
		if errors.Is(err, errEdgeDraining) && attempt <= 5 {
			delay = 15 * time.Millisecond
		}
		timer := time.NewTimer(delay)
		if abortOnOldClose {
			select {
			case <-timer.C:
			case <-old.doneCh:
				timer.Stop()
				return nil, errors.New("old carrier closed during rotation")
			case <-em.drainCh:
				timer.Stop()
				return nil, ErrEngineDraining
			case <-em.ctx.Done():
				timer.Stop()
				return nil, em.ctx.Err()
			}
		} else {
			select {
			case <-timer.C:
			case <-em.drainCh:
				timer.Stop()
				return nil, ErrEngineDraining
			case <-em.ctx.Done():
				timer.Stop()
				return nil, em.ctx.Err()
			}
		}
	}
}

func (em *egressManager) pushRouteSync() error {
	payload := em.routeSyncPayload()
	data, err := edgeproto.EncodeRouteSync(payload)
	if err != nil {
		return err
	}

	em.carriersMu.RLock()
	carriers := make([]*carrier, 0, len(em.activeCarriers))
	for _, c := range em.activeCarriers {
		carriers = append(carriers, c)
	}
	em.carriersMu.RUnlock()

	var firstErr error
	for _, c := range carriers {
		if err := c.sess.SendControl(edgemux.FrameRouteSync, data); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// drain gracefully drains all carriers of this egress without interrupting
// in-flight streams or affecting any other egress. Safe to call concurrently.
func (em *egressManager) drain(ctx context.Context) error {
	em.stateMu.Lock()
	em.draining = true
	started := em.started
	alreadyDraining := em.drainStarted
	em.drainStarted = true
	cancel := em.cancel
	em.stateMu.Unlock()

	em.drainOnce.Do(func() {
		close(em.drainCh)
	})

	if !started {
		em.stateMu.Lock()
		em.closed = true
		em.stateMu.Unlock()
		em.drainDoneOnce.Do(func() { close(em.drainDone) })
		return nil
	}

	if alreadyDraining {
		select {
		case <-em.drainDone:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	defer em.drainDoneOnce.Do(func() { close(em.drainDone) })

	em.carriersMu.Lock()
	toDrain := make([]*carrier, 0, len(em.activeCarriers)+len(em.drainingCarriers))
	for id, c := range em.activeCarriers {
		delete(em.activeCarriers, id)
		em.drainingCarriers[id] = c
		toDrain = append(toDrain, c)
	}
	for _, c := range em.drainingCarriers {
		toDrain = append(toDrain, c)
	}
	em.carriersMu.Unlock()

	var drainWG sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error
	seen := make(map[uint64]struct{}, len(toDrain))
	for _, c := range toDrain {
		if _, dup := seen[c.id]; dup {
			continue
		}
		seen[c.id] = struct{}{}
		drainWG.Add(1)
		go func(car *carrier) {
			defer drainWG.Done()
			defer em.removeDrainingCarrier(car.id)
			if err := car.sess.Drain(ctx); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
			}
		}(c)
	}
	drainWG.Wait()

	if cancel != nil {
		cancel()
	}
	em.wg.Wait()

	em.stateMu.Lock()
	em.closed = true
	em.stateMu.Unlock()

	if tr, ok := em.tunnelClient.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
	return firstErr
}

func (em *egressManager) close() {
	em.stateMu.Lock()
	em.closed = true
	em.draining = true
	cancel := em.cancel
	em.stateMu.Unlock()

	em.drainOnce.Do(func() {
		close(em.drainCh)
	})
	if cancel != nil {
		cancel()
	}

	em.carriersMu.Lock()
	all := make([]*carrier, 0, len(em.activeCarriers)+len(em.drainingCarriers))
	for id, c := range em.activeCarriers {
		delete(em.activeCarriers, id)
		all = append(all, c)
	}
	for id, c := range em.drainingCarriers {
		delete(em.drainingCarriers, id)
		all = append(all, c)
	}
	em.carriersMu.Unlock()

	for _, c := range all {
		_ = c.sess.Close()
	}

	em.wg.Wait()
	em.drainDoneOnce.Do(func() { close(em.drainDone) })

	if tr, ok := em.tunnelClient.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

func (em *egressManager) stats() EgressStats {
	em.stateMu.Lock()
	draining := em.draining
	closed := em.closed
	em.stateMu.Unlock()

	em.carriersMu.RLock()
	active := len(em.activeCarriers)
	drainingCount := len(em.drainingCarriers)
	em.carriersMu.RUnlock()

	status := "connecting"
	switch {
	case closed:
		status = "closed"
	case draining:
		status = "draining"
	case active > 0:
		status = "ready"
	}

	return EgressStats{
		Name:             em.cfg.Name,
		TunnelURL:        em.cfg.TunnelURL,
		Status:           status,
		ActiveCarriers:   active,
		DrainingCarriers: drainingCount,
		DesiredCarriers:  em.cfg.CarrierCount,
	}
}
