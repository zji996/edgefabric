package edgeproto

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/zji996/edgefabric/internal/edgemux"
)

const (
	DefaultDegradedRTTThreshold   = 600 * time.Millisecond
	DefaultDegradedSpikeFactor    = 6.0
	DefaultDegradedSpikeMinRTT    = 250 * time.Millisecond
	DefaultDegradedRTTConsecutive = 3
	DefaultDegradedErrorLimit     = 5
	DefaultDegradedErrorWindow    = 30 * time.Second
)

var (
	ErrNoHealthyCarrier = errors.New("edgeproto: no healthy carrier available for node")
	ErrInvalidCarrier   = errors.New("edgeproto: invalid carrier")
)

// Carrier wraps an edgemux.Session with node identity, lifecycle flags, and
// degradation metrics used by P2C scheduling (§4.3, §6.3).
type Carrier struct {
	Session      *edgemux.Session
	NodeID       string
	CarrierID    string
	BaseEpoch    string
	InstanceGen  uint64
	ConnectedAt  time.Time
	Capabilities map[string]struct{}

	mu             sync.RWMutex
	draining       bool
	closed         bool
	degraded       bool
	degradedReason string
	ewmaRTT          time.Duration
	baselineRTT      time.Duration
	rttDegradeStreak int
	errorTimes       []time.Time
	localActive      int
}

// SetCapabilities replaces the carrier's peer capability set from a HelloPayload.Capabilities slice.
func (c *Carrier) SetCapabilities(caps []string) {
	if c == nil {
		return
	}
	var m map[string]struct{}
	if len(caps) > 0 {
		m = make(map[string]struct{}, len(caps))
		for _, capName := range caps {
			if capName != "" {
				m[capName] = struct{}{}
			}
		}
	}
	c.mu.Lock()
	c.Capabilities = m
	c.mu.Unlock()
}

// HasCapability reports whether the peer advertised cap in HelloPayload.Capabilities.
func (c *Carrier) HasCapability(cap string) bool {
	if c == nil || cap == "" {
		return false
	}
	c.mu.RLock()
	_, ok := c.Capabilities[cap]
	c.mu.RUnlock()
	return ok
}

// IsDraining reports whether the carrier is draining either locally or at the session layer.
func (c *Carrier) IsDraining() bool {
	c.mu.RLock()
	d := c.draining
	c.mu.RUnlock()
	if d {
		return true
	}
	if c.Session != nil {
		return c.Session.Stats().Draining
	}
	return false
}

// IsClosed reports whether the carrier or its underlying session is closed.
func (c *Carrier) IsClosed() bool {
	c.mu.RLock()
	cl := c.closed
	c.mu.RUnlock()
	if cl {
		return true
	}
	if c.Session != nil {
		return c.Session.Stats().Closed
	}
	return false
}

// IsHealthy reports whether the carrier can accept new streams.
func (c *Carrier) IsHealthy() bool {
	return !c.IsDraining() && !c.IsClosed()
}

// IsDegraded reports whether the carrier has been flagged as degraded.
func (c *Carrier) IsDegraded() bool {
	c.mu.RLock()
	d := c.degraded
	c.mu.RUnlock()
	return d
}

// DegradedReason returns the reason string recorded when the carrier was marked degraded.
func (c *Carrier) DegradedReason() string {
	c.mu.RLock()
	r := c.degradedReason
	c.mu.RUnlock()
	return r
}

// SetDraining marks or clears the local draining state.
func (c *Carrier) SetDraining(v bool) {
	c.mu.Lock()
	c.draining = v
	c.mu.Unlock()
}

// SetClosed marks the carrier closed.
func (c *Carrier) SetClosed(v bool) {
	c.mu.Lock()
	c.closed = v
	c.mu.Unlock()
}

// ActiveStreams returns the current number of active streams on this carrier.
func (c *Carrier) ActiveStreams() int {
	if c.Session != nil {
		return c.Session.Stats().ActiveStreams
	}
	c.mu.RLock()
	n := c.localActive
	c.mu.RUnlock()
	return n
}

// SetActiveStreams sets the local active stream count when Session is nil (for tests/mocks).
func (c *Carrier) SetActiveStreams(n int) {
	if n < 0 {
		n = 0
	}
	c.mu.Lock()
	c.localActive = n
	c.mu.Unlock()
}

// EWMARTT returns the carrier's smoothed RTT.
func (c *Carrier) EWMARTT() time.Duration {
	c.mu.RLock()
	rtt := c.ewmaRTT
	c.mu.RUnlock()
	if rtt > 0 {
		return rtt
	}
	if c.Session != nil {
		return c.Session.Stats().EWMARTT
	}
	return 0
}

// ObserveRTT updates the carrier's EWMA RTT (alpha=0.25) and tracks the minimum
// observed baseline RTT.
func (c *Carrier) ObserveRTT(sample time.Duration) time.Duration {
	if sample <= 0 {
		return c.EWMARTT()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ewmaRTT == 0 {
		c.ewmaRTT = sample
		c.baselineRTT = sample
	} else {
		c.ewmaRTT = (c.ewmaRTT*3 + sample) / 4
		if c.baselineRTT == 0 || sample < c.baselineRTT {
			c.baselineRTT = sample
		}
	}
	return c.ewmaRTT
}

// RecordError appends an error timestamp and prunes entries older than window,
// returning the remaining recent error count.
func (c *Carrier) RecordError(now time.Time, window time.Duration) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneErrorsLocked(now, window)
	c.errorTimes = append(c.errorTimes, now)
	return len(c.errorTimes)
}

// RecentErrors returns the number of errors recorded within window ending at now.
func (c *Carrier) RecentErrors(now time.Time, window time.Duration) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneErrorsLocked(now, window)
	return len(c.errorTimes)
}

func (c *Carrier) pruneErrorsLocked(now time.Time, window time.Duration) {
	if len(c.errorTimes) == 0 {
		return
	}
	cutoff := now.Add(-window)
	keep := 0
	for _, ts := range c.errorTimes {
		if ts.After(cutoff) {
			c.errorTimes[keep] = ts
			keep++
		}
	}
	c.errorTimes = c.errorTimes[:keep]
}

// PoolConfig configures CarrierPool degradation detection and callbacks.
type PoolConfig struct {
	// RTTThreshold triggers degradation when a carrier's EWMA RTT exceeds it.
	RTTThreshold time.Duration
	// RTTSpikeFactor triggers degradation when EWMA RTT exceeds baselineRTT * RTTSpikeFactor
	// (only if EWMA RTT is at least DefaultDegradedSpikeMinRTT to ignore normal WAN bufferbloat).
	RTTSpikeFactor float64
	// RTTDegradeConsecutive is the number of consecutive degraded RTT samples required
	// before flagging the carrier degraded (defaults to 3 with default thresholds; 1 when
	// a caller sets custom RTTThreshold/RTTSpikeFactor without overriding this field).
	RTTDegradeConsecutive int
	// ErrorThreshold is the number of errors within ErrorWindow that triggers degradation.
	ErrorThreshold int
	// ErrorWindow is the sliding window for counting recent errors.
	ErrorWindow time.Duration
	// OnDegraded is an optional callback invoked (outside internal locks) when a
	// carrier transitions to degraded, allowing the caller to trigger early L2 Drain.
	OnDegraded func(c *Carrier, reason string)
	// Now optionally overrides time.Now for deterministic testing.
	Now func() time.Time
}

// CarrierPool manages multiple healthy Carriers per node_id and dispatches new
// streams using Power-of-Two-Choices (P2C) (§4.3, §6.3).
type CarrierPool struct {
	rttThreshold          time.Duration
	rttSpikeFactor        float64
	rttSpikeMinRTT        time.Duration
	rttDegradeConsecutive int
	errorThreshold        int
	errorWindow           time.Duration
	onDegraded            func(c *Carrier, reason string)
	nowFn                 func() time.Time

	mu      sync.RWMutex
	byNode  map[string]map[string]*Carrier
	ordered map[string][]*Carrier
}

// NewCarrierPool creates a new CarrierPool with optional configuration.
func NewCarrierPool(cfg *PoolConfig) *CarrierPool {
	p := &CarrierPool{
		rttThreshold:          DefaultDegradedRTTThreshold,
		rttSpikeFactor:        DefaultDegradedSpikeFactor,
		rttSpikeMinRTT:        DefaultDegradedSpikeMinRTT,
		rttDegradeConsecutive: DefaultDegradedRTTConsecutive,
		errorThreshold:        DefaultDegradedErrorLimit,
		errorWindow:           DefaultDegradedErrorWindow,
		nowFn:                 time.Now,
		byNode:                make(map[string]map[string]*Carrier),
		ordered:               make(map[string][]*Carrier),
	}
	if cfg != nil {
		customRTT := false
		if cfg.RTTThreshold > 0 {
			p.rttThreshold = cfg.RTTThreshold
			customRTT = true
		}
		if cfg.RTTSpikeFactor > 0 {
			p.rttSpikeFactor = cfg.RTTSpikeFactor
			customRTT = true
		}
		if customRTT {
			p.rttSpikeMinRTT = 30 * time.Millisecond
			p.rttDegradeConsecutive = 1
		}
		if cfg.RTTDegradeConsecutive > 0 {
			p.rttDegradeConsecutive = cfg.RTTDegradeConsecutive
		}
		if cfg.ErrorThreshold > 0 {
			p.errorThreshold = cfg.ErrorThreshold
		}
		if cfg.ErrorWindow > 0 {
			p.errorWindow = cfg.ErrorWindow
		}
		if cfg.OnDegraded != nil {
			p.onDegraded = cfg.OnDegraded
		}
		if cfg.Now != nil {
			p.nowFn = cfg.Now
		}
	}
	return p
}

// Add registers or replaces a Carrier under c.NodeID / c.CarrierID.
func (p *CarrierPool) Add(c *Carrier) error {
	if c == nil || c.NodeID == "" || c.CarrierID == "" {
		return ErrInvalidCarrier
	}
	if err := ValidateNodeID(c.NodeID); err != nil {
		return err
	}
	if c.ConnectedAt.IsZero() {
		c.ConnectedAt = p.nowFn()
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	m, ok := p.byNode[c.NodeID]
	if !ok {
		m = make(map[string]*Carrier)
		p.byNode[c.NodeID] = m
	}
	_, existed := m[c.CarrierID]
	m[c.CarrierID] = c
	if !existed {
		p.ordered[c.NodeID] = append(p.ordered[c.NodeID], c)
	} else {
		p.rebuildOrderLocked(c.NodeID)
	}
	return nil
}

// Remove deletes a Carrier from the pool.
func (p *CarrierPool) Remove(nodeID, carrierID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, ok := p.byNode[nodeID]
	if !ok {
		return false
	}
	if _, exists := m[carrierID]; !exists {
		return false
	}
	delete(m, carrierID)
	if len(m) == 0 {
		delete(p.byNode, nodeID)
		delete(p.ordered, nodeID)
	} else {
		p.rebuildOrderLocked(nodeID)
	}
	return true
}

// Drain marks a Carrier as draining so Pick will no longer assign new streams to it.
func (p *CarrierPool) Drain(nodeID, carrierID string) bool {
	c := p.get(nodeID, carrierID)
	if c == nil {
		return false
	}
	c.SetDraining(true)
	return true
}

// MarkDegraded flags a Carrier as degraded and invokes PoolConfig.OnDegraded
// on the first transition from healthy to degraded.
func (p *CarrierPool) MarkDegraded(nodeID, carrierID, reason string) bool {
	c := p.get(nodeID, carrierID)
	if c == nil {
		return false
	}
	return p.markCarrierDegraded(c, reason)
}

func (p *CarrierPool) markCarrierDegraded(c *Carrier, reason string) bool {
	c.mu.Lock()
	already := c.degraded
	c.degraded = true
	if reason != "" {
		c.degradedReason = reason
	}
	c.mu.Unlock()

	if !already && p.onDegraded != nil {
		p.onDegraded(c, reason)
	}
	return true
}

// RecordRTT updates a carrier's EWMA RTT and automatically flags degradation if
// it exceeds RTTThreshold or spikes above baselineRTT * RTTSpikeFactor.
func (p *CarrierPool) RecordRTT(nodeID, carrierID string, rtt time.Duration) bool {
	c := p.get(nodeID, carrierID)
	if c == nil {
		return false
	}
	ewma := c.ObserveRTT(rtt)
	c.mu.Lock()
	baseline := c.baselineRTT
	var reason string
	if ewma > p.rttThreshold {
		reason = fmt.Sprintf("ewma_rtt %v > threshold %v", ewma, p.rttThreshold)
	} else if baseline > 0 && ewma >= p.rttSpikeMinRTT && float64(ewma) > float64(baseline)*p.rttSpikeFactor {
		reason = fmt.Sprintf("ewma_rtt %v spiked %.1fx over baseline %v", ewma, float64(ewma)/float64(baseline), baseline)
	}
	if reason != "" {
		sampleDegraded := rtt > p.rttThreshold ||
			(baseline > 0 && rtt >= p.rttSpikeMinRTT && float64(rtt) > float64(baseline)*p.rttSpikeFactor)
		if p.rttDegradeConsecutive <= 1 || sampleDegraded {
			c.rttDegradeStreak++
			streak := c.rttDegradeStreak
			c.mu.Unlock()
			if streak >= p.rttDegradeConsecutive {
				p.markCarrierDegraded(c, reason)
				return true
			}
			return c.IsDegraded()
		}
	}
	c.rttDegradeStreak = 0
	c.mu.Unlock()
	return c.IsDegraded()
}

// RecordError records an error on a carrier and automatically flags degradation
// when the sliding-window error count reaches ErrorThreshold.
func (p *CarrierPool) RecordError(nodeID, carrierID string) bool {
	c := p.get(nodeID, carrierID)
	if c == nil {
		return false
	}
	now := p.nowFn()
	count := c.RecordError(now, p.errorWindow)
	if count >= p.errorThreshold {
		p.markCarrierDegraded(c, fmt.Sprintf("recent_errors %d >= threshold %d", count, p.errorThreshold))
		return true
	}
	return c.IsDegraded()
}

// Pick selects a healthy (non-draining, non-closed) Carrier for nodeID using
// Power-of-Two-Choices (P2C) over ActiveStreams, EWMARTT, and degradation penalties.
func (p *CarrierPool) Pick(nodeID string) (*Carrier, error) {
	p.mu.RLock()
	list := p.ordered[nodeID]
	if len(list) == 0 {
		p.mu.RUnlock()
		return nil, ErrNoHealthyCarrier
	}
	healthy := make([]*Carrier, 0, len(list))
	for _, c := range list {
		if c.IsHealthy() {
			healthy = append(healthy, c)
		}
	}
	p.mu.RUnlock()

	n := len(healthy)
	if n == 0 {
		return nil, ErrNoHealthyCarrier
	}
	if n == 1 {
		return healthy[0], nil
	}

	i := rand.IntN(n)
	j := rand.IntN(n - 1)
	if j >= i {
		j++
	}
	c1, c2 := healthy[i], healthy[j]
	now := p.nowFn()
	if p.betterCandidate(c1, c2, now) {
		return c1, nil
	}
	return c2, nil
}

// betterCandidate returns true if a is preferred over b.
func (p *CarrierPool) betterCandidate(a, b *Carrier, now time.Time) bool {
	aDeg := a.IsDegraded()
	bDeg := b.IsDegraded()
	if aDeg != bDeg {
		return !aDeg
	}
	return p.scoreCarrier(a, now) <= p.scoreCarrier(b, now)
}

func (p *CarrierPool) scoreCarrier(c *Carrier, now time.Time) float64 {
	active := float64(c.ActiveStreams() + 1)
	rttMs := float64(c.EWMARTT()) / float64(time.Millisecond)
	errs := float64(c.RecentErrors(now, p.errorWindow))
	return active*(1.0+rttMs/10.0) + errs*50.0
}

// List returns a snapshot slice of all carriers currently registered for nodeID.
func (p *CarrierPool) List(nodeID string) []*Carrier {
	p.mu.RLock()
	src := p.ordered[nodeID]
	out := make([]*Carrier, len(src))
	copy(out, src)
	p.mu.RUnlock()
	return out
}

// HealthyCount returns the number of non-draining, non-closed carriers for nodeID.
func (p *CarrierPool) HealthyCount(nodeID string) int {
	p.mu.RLock()
	src := p.ordered[nodeID]
	count := 0
	for _, c := range src {
		if c.IsHealthy() {
			count++
		}
	}
	p.mu.RUnlock()
	return count
}

// TotalHealthyCount returns the total number of non-draining, non-closed
// carriers across all registered nodes.
func (p *CarrierPool) TotalHealthyCount() int {
	p.mu.RLock()
	count := 0
	for _, list := range p.ordered {
		for _, c := range list {
			if c.IsHealthy() {
				count++
			}
		}
	}
	p.mu.RUnlock()
	return count
}

func (p *CarrierPool) get(nodeID, carrierID string) *Carrier {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if m, ok := p.byNode[nodeID]; ok {
		return m[carrierID]
	}
	return nil
}

func (p *CarrierPool) rebuildOrderLocked(nodeID string) {
	m := p.byNode[nodeID]
	list := make([]*Carrier, 0, len(m))
	for _, c := range m {
		list = append(list, c)
	}
	p.ordered[nodeID] = list
}
