package edgemux

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"math/big"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultInitialStreamWindow   = 512 * 1024      // 512 KiB
	MaxInitialStreamWindow       = 2 * 1024 * 1024 // 2 MiB (recommended upper bound for large uploads)
	DefaultHandshakeTimeout      = 1 * time.Second
	DefaultPingMinInterval       = 18 * time.Second
	DefaultPingMaxInterval       = 45 * time.Second
	DefaultPingMinPayload        = 0
	DefaultPingMaxPayload        = 64
	DefaultPongTimeout           = 60 * time.Second
	DefaultDrainGracePeriod      = 2 * time.Second
	DefaultWriteQueueSize        = 256
	DefaultAcceptBacklog         = 256
	DefaultMaxControlQueueLen    = 4096
	DefaultMaxDispatchQueueLen   = 1024
	DefaultMaxStreamControlBuf   = 64
	DefaultMaxDataQueueBytes     = 16 * 1024 * 1024 // 16 MiB
	maxStreamIDBeforeDrain       = uint32(0xFFFFFFFC)
)

// Config configures a Session. Zero values use sensible defaults.
type Config struct {
	// InitialStreamWindow is the default per-stream receive window (default 512 KiB,
	// configurable up to 2 MiB or higher; minimum 1024 B).
	InitialStreamWindow int

	// HandshakeTimeout is the default timeout for Handshake if ctx has no deadline (default 1s).
	HandshakeTimeout time.Duration

	// PingMinInterval and PingMaxInterval define the random jitter range for
	// application-level PING heartbeats (default 18s–45s).
	PingMinInterval time.Duration
	PingMaxInterval time.Duration

	// PingMinPayload and PingMaxPayload define the random payload size range for
	// application-level PING frames (default 0–64 bytes).
	PingMinPayload int
	PingMaxPayload int

	// DisablePing disables the background jittered heartbeat loop.
	DisablePing bool

	// PongTimeout is the maximum time to wait for a background PING's PONG
	// before shutting down the session with ErrPingTimeout (default 60s).
	PongTimeout time.Duration

	// DrainGracePeriod is the grace window after sending FrameDrain during which
	// in-flight remote FrameOpen frames are still accepted to prevent a 1-RTT 502
	// window (default 2s). Set to a negative value for 0ms (immediate rejection).
	DrainGracePeriod time.Duration

	// WriteQueueSize bounds the normal-priority DATA frame queue depth before
	// Stream.Write callers wait (default 256). Control frames bypass this bound.
	WriteQueueSize int

	// AcceptBacklog bounds queued incoming streams waiting for AcceptStream (default 256).
	AcceptBacklog int

	// Hard queue limits to prevent unbounded memory growth under slow/malicious peers.
	MaxControlQueueLen  int // default 4096
	MaxDispatchQueueLen int // default 1024
	MaxStreamControlBuf int // default 64
	MaxDataQueueBytes   int // default 16 MiB

	// OnControlFrame is an optional callback for connection-level control frames
	// (such as FrameRouteSync). It is invoked on a dedicated dispatch goroutine so
	// it can never block recvLoop.
	OnControlFrame func(Frame)
}

func (c *Config) normalize() Config {
	var out Config
	if c != nil {
		out = *c
	}
	if out.InitialStreamWindow <= 0 {
		out.InitialStreamWindow = DefaultInitialStreamWindow
	}
	if out.InitialStreamWindow < 1024 {
		out.InitialStreamWindow = 1024
	}
	if out.HandshakeTimeout <= 0 {
		out.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if out.PingMinInterval <= 0 {
		out.PingMinInterval = DefaultPingMinInterval
	}
	if out.PingMaxInterval <= 0 {
		out.PingMaxInterval = DefaultPingMaxInterval
	}
	if out.PingMaxInterval < out.PingMinInterval {
		out.PingMaxInterval = out.PingMinInterval
	}
	if out.PingMinPayload < 0 {
		out.PingMinPayload = 0
	}
	if out.PingMaxPayload <= 0 {
		out.PingMaxPayload = DefaultPingMaxPayload
	}
	if out.PingMaxPayload < out.PingMinPayload {
		out.PingMaxPayload = out.PingMinPayload
	}
	if out.PingMaxPayload > MaxPayloadLen {
		out.PingMaxPayload = MaxPayloadLen
	}
	if out.PongTimeout <= 0 {
		out.PongTimeout = DefaultPongTimeout
	}
	if out.DrainGracePeriod == 0 {
		out.DrainGracePeriod = DefaultDrainGracePeriod
	} else if out.DrainGracePeriod < 0 {
		out.DrainGracePeriod = 0
	}
	if out.WriteQueueSize <= 0 {
		out.WriteQueueSize = DefaultWriteQueueSize
	}
	if out.AcceptBacklog <= 0 {
		out.AcceptBacklog = DefaultAcceptBacklog
	}
	if out.MaxControlQueueLen <= 0 {
		out.MaxControlQueueLen = DefaultMaxControlQueueLen
	}
	if out.MaxDispatchQueueLen <= 0 {
		out.MaxDispatchQueueLen = DefaultMaxDispatchQueueLen
	}
	if out.MaxStreamControlBuf <= 0 {
		out.MaxStreamControlBuf = DefaultMaxStreamControlBuf
	}
	if out.MaxDataQueueBytes <= 0 {
		out.MaxDataQueueBytes = DefaultMaxDataQueueBytes
	}
	return out
}

// OpenOptions customizes a newly opened stream.
type OpenOptions struct {
	Flags         uint8
	InitialWindow int
	Metadata      []byte
}

// Stats holds a point-in-time snapshot of Session metrics.
type Stats struct {
	ActiveStreams int
	EWMARTT       time.Duration
	Draining      bool
	Closed        bool
	BytesSent     uint64
	BytesRecv     uint64
}

type callbackItem struct {
	fn    func(Frame)
	frame Frame
}

type pingWaiter struct {
	sentAt time.Time
	ch     chan time.Duration
}

// Session multiplexes bidirectional Streams over a single full-duplex stream
// connection (such as an H2 carrier or TCP/TLS conn).
type Session struct {
	conn     io.ReadWriteCloser
	flusher  func()
	isClient bool
	cfg      Config

	// Stream and lifecycle state.
	mu                sync.Mutex
	streams           map[uint32]*Stream
	nextStreamID      uint32
	peerDefaultWindow int
	acceptQueue       []*Stream
	acceptWait        chan struct{}
	streamsEmptyWait  chan struct{}
	localDraining        bool
	localDrainRejectOpen bool
	drainGraceCh         chan struct{}
	drainGraceOnce       sync.Once
	autoDrainOnce        sync.Once
	remoteDraining       bool
	remoteDrainCh        chan struct{}
	remoteDrainOnce      sync.Once
	closed               bool
	closeErrVal          error
	closedCh             chan struct{}
	closeOnce            sync.Once

	// Handshake state (protected by mu).
	helloReceived    bool
	helloAckReceived bool
	remoteHello      []byte
	handshakeWait    chan struct{}

	// Two-level priority write queue.
	writeMu          sync.Mutex
	ctrlQueue        frameQueue
	dataQueue        frameQueue
	dataQueueBytes   int
	writeWakeWait    chan struct{}
	dataSpaceWait    chan struct{}
	writeDrainedWait chan struct{}
	writing          bool

	// Ping & RTT tracking.
	pingMu        sync.Mutex
	pendingPings  map[string]*pingWaiter
	bgPingActive  bool
	bgPingPayload string
	bgPingSentAt  time.Time
	ewmaRTTNanos  atomic.Int64

	// Async control callback dispatcher (keeps recvLoop strictly non-blocking).
	ctrlHandlerMu   sync.RWMutex
	ctrlHandler     func(Frame)
	dispatchMu      sync.Mutex
	dispatchQueue   []callbackItem
	dispatchWait    chan struct{}
	dispatchStopped bool

	// Counters.
	bytesSent atomic.Uint64
	bytesRecv atomic.Uint64

	wg sync.WaitGroup
}

// NewClient creates a client-side Session (allocates odd stream IDs: 1, 3, 5, ...).
func NewClient(conn io.ReadWriteCloser, cfg *Config) *Session {
	return newSession(conn, true, cfg)
}

// NewServer creates a server-side Session (allocates even stream IDs: 2, 4, 6, ...).
func NewServer(conn io.ReadWriteCloser, cfg *Config) *Session {
	return newSession(conn, false, cfg)
}

func newSession(conn io.ReadWriteCloser, isClient bool, cfg *Config) *Session {
	norm := cfg.normalize()
	var nextID uint32 = 2
	if isClient {
		nextID = 1
	}

	var flusher func()
	if f, ok := conn.(interface{ Flush() }); ok {
		flusher = f.Flush
	} else if f, ok := conn.(interface{ Flush() error }); ok {
		flusher = func() { _ = f.Flush() }
	}

	s := &Session{
		conn:              conn,
		flusher:           flusher,
		isClient:          isClient,
		cfg:               norm,
		streams:           make(map[uint32]*Stream),
		nextStreamID:      nextID,
		peerDefaultWindow: norm.InitialStreamWindow,
		acceptWait:        make(chan struct{}),
		streamsEmptyWait:  make(chan struct{}),
		drainGraceCh:      make(chan struct{}),
		remoteDrainCh:     make(chan struct{}),
		closedCh:          make(chan struct{}),
		handshakeWait:     make(chan struct{}),
		writeWakeWait:     make(chan struct{}),
		dataSpaceWait:     make(chan struct{}),
		writeDrainedWait:  make(chan struct{}),
		pendingPings:      make(map[string]*pingWaiter),
		ctrlHandler:       norm.OnControlFrame,
		dispatchWait:      make(chan struct{}),
	}

	s.wg.Add(3)
	go s.recvLoop()
	go s.writeLoop()
	go s.ctrlDispatchLoop()

	if !norm.DisablePing {
		s.wg.Add(1)
		go s.pingLoop()
	}

	return s
}

// SetControlHandler sets the handler for connection-level control frames (e.g. FrameRouteSync).
func (s *Session) SetControlHandler(fn func(Frame)) {
	s.ctrlHandlerMu.Lock()
	s.ctrlHandler = fn
	s.ctrlHandlerMu.Unlock()
}

// RemoteDrainNotify returns a channel that is closed immediately when the
// remote peer sends FrameDrain.
func (s *Session) RemoteDrainNotify() <-chan struct{} {
	return s.remoteDrainCh
}

// Handshake performs a bidirectional HELLO / HELLO_ACK round-trip self-check
// (default 1s timeout if ctx has no deadline) and exchanges localHello payloads
// and default initial stream windows.
func (s *Session) Handshake(ctx context.Context, localHello []byte) ([]byte, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.cfg.HandshakeTimeout)
		defer cancel()
	}

	payload, err := encodeHelloPayload(uint32(s.cfg.InitialStreamWindow), localHello)
	if err != nil {
		return nil, err
	}

	if s.isClient {
		if s.isClosed() {
			return nil, s.closeErr()
		}
		s.enqueueControl(Frame{
			Header: Header{
				Type:       FrameHello,
				StreamID:   0,
				PayloadLen: uint16(len(payload)),
			},
			Payload: payload,
		})

		for {
			s.mu.Lock()
			if s.helloAckReceived {
				remote := cloneBytes(s.remoteHello)
				s.mu.Unlock()
				return remote, nil
			}
			if s.closed {
				err := s.closeErrVal
				s.mu.Unlock()
				return nil, err
			}
			waitCh := s.handshakeWait
			s.mu.Unlock()

			select {
			case <-waitCh:
			case <-s.closedCh:
			case <-ctx.Done():
				if ctx.Err() == context.DeadlineExceeded {
					return nil, ErrHandshakeTimeout
				}
				return nil, ctx.Err()
			}
		}
	}

	// Server side: wait for client HELLO, then reply with HELLO_ACK.
	for {
		s.mu.Lock()
		if s.helloReceived {
			remote := cloneBytes(s.remoteHello)
			s.mu.Unlock()

			s.enqueueControl(Frame{
				Header: Header{
					Type:       FrameHelloAck,
					StreamID:   0,
					PayloadLen: uint16(len(payload)),
				},
				Payload: payload,
			})
			return remote, nil
		}
		if s.closed {
			err := s.closeErrVal
			s.mu.Unlock()
			return nil, err
		}
		waitCh := s.handshakeWait
		s.mu.Unlock()

		select {
		case <-waitCh:
		case <-s.closedCh:
		case <-ctx.Done():
			if ctx.Err() == context.DeadlineExceeded {
				return nil, ErrHandshakeTimeout
			}
			return nil, ctx.Err()
		}
	}
}

// OpenStream opens a new bidirectional stream with default options.
func (s *Session) OpenStream(ctx context.Context) (*Stream, error) {
	return s.OpenStreamWithOptions(ctx, OpenOptions{})
}

// OpenStreamWithOptions opens a new bidirectional stream with custom flags,
// initial receive window, and metadata.
func (s *Session) OpenStreamWithOptions(ctx context.Context, opts OpenOptions) (*Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	recvWin := opts.InitialWindow
	if recvWin <= 0 {
		recvWin = s.cfg.InitialStreamWindow
	}
	if recvWin < 1024 {
		recvWin = 1024
	}

	openPayload, err := encodeOpenPayload(uint32(recvWin), opts.Metadata)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	if s.closed {
		err := s.closeErrVal
		s.mu.Unlock()
		return nil, err
	}
	if s.localDraining || s.remoteDraining {
		s.mu.Unlock()
		return nil, ErrSessionDraining
	}
	if s.nextStreamID >= maxStreamIDBeforeDrain {
		s.mu.Unlock()
		s.autoDrainOnce.Do(func() {
			go func() {
				_ = s.Drain(context.Background())
			}()
		})
		return nil, ErrSessionDraining
	}
	id := s.nextStreamID
	s.nextStreamID += 2
	peerWin := s.peerDefaultWindow
	st := newStream(s, id, opts.Flags, opts.Metadata, recvWin, peerWin)
	s.streams[id] = st
	s.mu.Unlock()

	s.enqueueControl(Frame{
		Header: Header{
			Type:       FrameOpen,
			Flags:      opts.Flags,
			StreamID:   id,
			PayloadLen: uint16(len(openPayload)),
			CreditHint: calcCreditHint(recvWin, recvWin),
		},
		Payload: openPayload,
	})
	return st, nil
}

// AcceptStream waits for and returns the next stream opened by the remote peer.
func (s *Session) AcceptStream(ctx context.Context) (*Stream, error) {
	for {
		s.mu.Lock()
		for len(s.acceptQueue) > 0 {
			st := s.acceptQueue[0]
			s.acceptQueue[0] = nil
			s.acceptQueue = s.acceptQueue[1:]
			if len(s.acceptQueue) == 0 {
				s.acceptQueue = s.acceptQueue[:0]
			}
			if st == nil || st.isReset() {
				continue
			}
			s.mu.Unlock()
			return st, nil
		}
		if s.localDrainRejectOpen {
			s.mu.Unlock()
			return nil, ErrSessionDraining
		}
		if s.closed {
			err := s.closeErrVal
			s.mu.Unlock()
			return nil, err
		}
		waitCh := s.acceptWait
		s.mu.Unlock()

		select {
		case <-waitCh:
		case <-s.closedCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// SendControl sends a connection-level control frame (StreamID = 0), such as FrameRouteSync.
func (s *Session) SendControl(frameType FrameType, payload []byte) error {
	if len(payload) > MaxPayloadLen {
		return ErrFrameTooLarge
	}
	if s.isClosed() {
		return s.closeErr()
	}
	cp := cloneBytes(payload)
	f := Frame{
		Header: Header{
			Type:       frameType,
			StreamID:   0,
			PayloadLen: uint16(len(cp)),
		},
		Payload: cp,
	}
	if IsControlFrame(frameType) {
		s.enqueueControl(f)
	} else {
		s.enqueueDataForce(f)
	}
	return nil
}

// SendStreamControl sends an in-stream control frame (EDG2_OK, EDG2_MISSING,
// REFRAME_DATA) on the specified streamID.
func (s *Session) SendStreamControl(streamID uint32, frameType FrameType, payload []byte) error {
	s.mu.Lock()
	st := s.streams[streamID]
	s.mu.Unlock()
	if st == nil {
		return ErrStreamNotFound
	}
	return st.SendControl(frameType, payload)
}

// Ping sends a PING frame immediately and waits for the matching PONG,
// updating EWMA RTT and returning the measured round-trip duration.
func (s *Session) Ping(ctx context.Context) (time.Duration, error) {
	if s.isClosed() {
		return 0, s.closeErr()
	}
	token := make([]byte, 8)
	if _, err := rand.Read(token); err != nil {
		return 0, err
	}
	key := string(token)
	waiter := &pingWaiter{
		sentAt: time.Now(),
		ch:     make(chan time.Duration, 1),
	}

	s.pingMu.Lock()
	s.pendingPings[key] = waiter
	s.pingMu.Unlock()

	s.enqueueControl(Frame{
		Header: Header{
			Type:       FramePing,
			StreamID:   0,
			PayloadLen: uint16(len(token)),
		},
		Payload: token,
	})

	select {
	case rtt := <-waiter.ch:
		return rtt, nil
	case <-s.closedCh:
		s.pingMu.Lock()
		delete(s.pendingPings, key)
		s.pingMu.Unlock()
		return 0, s.closeErr()
	case <-ctx.Done():
		s.pingMu.Lock()
		delete(s.pendingPings, key)
		s.pingMu.Unlock()
		return 0, ctx.Err()
	}
}

// Drain initiates a two-phase graceful shutdown:
// Phase 1 immediately rejects new local OpenStream calls and sends FrameDrain
// to the peer, while continuing to accept in-flight remote FrameOpen frames for
// Config.DrainGracePeriod (preventing a 1-RTT 502 window).
// Phase 2 rejects new remote FrameOpen frames, waits for all active in-flight
// streams to complete naturally (or until ctx expires), flushes pending writes,
// and closes the underlying connection.
func (s *Session) Drain(ctx context.Context) error {
	grace := s.cfg.DrainGracePeriod

	s.mu.Lock()
	alreadyClosed := s.closed
	firstDrain := !s.localDraining
	s.localDraining = true
	if firstDrain && grace <= 0 {
		s.localDrainRejectOpen = true
		s.drainGraceOnce.Do(func() { close(s.drainGraceCh) })
		close(s.acceptWait)
		s.acceptWait = make(chan struct{})
	}
	s.mu.Unlock()

	if alreadyClosed {
		s.wg.Wait()
		return nil
	}

	if firstDrain {
		s.enqueueControl(Frame{
			Header: Header{
				Type:     FrameDrain,
				StreamID: 0,
			},
		})
	}

	var drainErr error
	if grace > 0 {
		if firstDrain {
			timer := time.NewTimer(grace)
			select {
			case <-timer.C:
			case <-s.closedCh:
				timer.Stop()
			case <-ctx.Done():
				timer.Stop()
				drainErr = ctx.Err()
			}

			s.mu.Lock()
			if !s.localDrainRejectOpen {
				s.localDrainRejectOpen = true
				s.drainGraceOnce.Do(func() { close(s.drainGraceCh) })
				close(s.acceptWait)
				s.acceptWait = make(chan struct{})
			}
			s.mu.Unlock()

			if drainErr != nil {
				goto finish
			}
		} else {
			select {
			case <-s.drainGraceCh:
			case <-s.closedCh:
			case <-ctx.Done():
				drainErr = ctx.Err()
				goto finish
			}
		}
	}

	for {
		s.mu.Lock()
		if len(s.streams) == 0 || s.closed {
			s.mu.Unlock()
			break
		}
		waitCh := s.streamsEmptyWait
		s.mu.Unlock()

		select {
		case <-waitCh:
		case <-s.closedCh:
		case <-ctx.Done():
			drainErr = ctx.Err()
			goto finish
		}
	}

	// Ensure final FIN / DRAIN frames are flushed to the underlying connection
	// before closing it.
	if err := s.flushWrites(ctx); err != nil && drainErr == nil {
		drainErr = err
	}

finish:
	_ = s.Close()
	return drainErr
}

// Close immediately closes the session, terminates all internal goroutines,
// wakes all blocked streams, and closes the underlying connection.
func (s *Session) Close() error {
	s.shutdown(ErrSessionClosed)
	s.wg.Wait()
	return nil
}

// Stats returns a snapshot of session metrics.
func (s *Session) Stats() Stats {
	s.mu.Lock()
	active := len(s.streams)
	draining := s.localDraining || s.remoteDraining
	closed := s.closed
	s.mu.Unlock()

	return Stats{
		ActiveStreams: active,
		EWMARTT:       time.Duration(s.ewmaRTTNanos.Load()),
		Draining:      draining,
		Closed:        closed,
		BytesSent:     s.bytesSent.Load(),
		BytesRecv:     s.bytesRecv.Load(),
	}
}

func (s *Session) isClosed() bool {
	select {
	case <-s.closedCh:
		return true
	default:
		return false
	}
}

func (s *Session) closeErr() error {
	s.mu.Lock()
	err := s.closeErrVal
	s.mu.Unlock()
	if err == nil {
		return ErrSessionClosed
	}
	return err
}

func (s *Session) shutdown(err error) {
	s.closeOnce.Do(func() {
		if err == nil {
			err = ErrSessionClosed
		}
		s.mu.Lock()
		s.closed = true
		s.closeErrVal = err
		s.localDrainRejectOpen = true
		s.drainGraceOnce.Do(func() { close(s.drainGraceCh) })
		streams := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		clear(s.streams)
		clear(s.acceptQueue)
		s.acceptQueue = nil
		close(s.acceptWait)
		s.acceptWait = make(chan struct{})
		close(s.streamsEmptyWait)
		s.streamsEmptyWait = make(chan struct{})
		close(s.handshakeWait)
		s.handshakeWait = make(chan struct{})
		close(s.closedCh)
		s.mu.Unlock()

		for _, st := range streams {
			st.onSessionClosed()
		}

		// Wake writeLoop and any blocked enqueueData / flushWrites waiters.
		s.writeMu.Lock()
		s.ctrlQueue.reset()
		s.dataQueue.reset()
		s.dataQueueBytes = 0
		close(s.writeWakeWait)
		s.writeWakeWait = make(chan struct{})
		close(s.dataSpaceWait)
		s.dataSpaceWait = make(chan struct{})
		close(s.writeDrainedWait)
		s.writeDrainedWait = make(chan struct{})
		s.writeMu.Unlock()

		// Wake ctrlDispatchLoop.
		s.dispatchMu.Lock()
		s.dispatchStopped = true
		clear(s.dispatchQueue)
		s.dispatchQueue = nil
		close(s.dispatchWait)
		s.dispatchWait = make(chan struct{})
		s.dispatchMu.Unlock()

		_ = s.conn.Close()
	})
}

func (s *Session) removeStream(id uint32) {
	s.mu.Lock()
	if _, ok := s.streams[id]; ok {
		delete(s.streams, id)
		if len(s.streams) == 0 {
			close(s.streamsEmptyWait)
			s.streamsEmptyWait = make(chan struct{})
		}
	}
	s.mu.Unlock()
}

// --- Two-level priority write queue ---

func frameWireBytes(f Frame) int {
	return HeaderSize + len(f.Payload)
}

// enqueueControl appends a high-priority control frame without ever blocking.
// If the control queue exceeds MaxControlQueueLen, it shuts down the session
// non-blockingly with ErrQueueOverflow.
func (s *Session) enqueueControl(f Frame) {
	s.writeMu.Lock()
	if s.isClosed() {
		s.writeMu.Unlock()
		return
	}
	if s.ctrlQueue.len() >= s.cfg.MaxControlQueueLen {
		s.writeMu.Unlock()
		s.shutdown(ErrQueueOverflow)
		return
	}
	s.ctrlQueue.push(f)
	close(s.writeWakeWait)
	s.writeWakeWait = make(chan struct{})
	s.writeMu.Unlock()
}

// enqueueDataForce appends a frame to the normal data queue without blocking
// (used for 0-byte FlagFIN, tail FrameReset, and REFRAME_DATA so ordering with
// DATA is preserved). Protected by MaxDataQueueBytes to prevent OOM.
func (s *Session) enqueueDataForce(f Frame) {
	s.writeMu.Lock()
	if s.isClosed() {
		s.writeMu.Unlock()
		return
	}
	fb := frameWireBytes(f)
	if s.dataQueueBytes+fb > s.cfg.MaxDataQueueBytes {
		s.writeMu.Unlock()
		s.shutdown(ErrQueueOverflow)
		return
	}
	s.dataQueue.push(f)
	s.dataQueueBytes += fb
	close(s.writeWakeWait)
	s.writeWakeWait = make(chan struct{})
	s.writeMu.Unlock()
}

// enqueueData appends a DATA frame to the normal data queue, waiting if the
// queue is at WriteQueueSize or MaxDataQueueBytes capacity while respecting ctx,
// deadline, abortCh, and session closure. Control frames are never blocked by this queue.
func (s *Session) enqueueData(ctx context.Context, deadline time.Time, abortCh <-chan struct{}, f Frame) error {
	fb := frameWireBytes(f)
	for {
		s.writeMu.Lock()
		if s.isClosed() {
			s.writeMu.Unlock()
			return s.closeErr()
		}
		if s.dataQueue.len() < s.cfg.WriteQueueSize && (s.dataQueue.len() == 0 || s.dataQueueBytes+fb <= s.cfg.MaxDataQueueBytes) {
			s.dataQueue.push(f)
			s.dataQueueBytes += fb
			close(s.writeWakeWait)
			s.writeWakeWait = make(chan struct{})
			s.writeMu.Unlock()
			return nil
		}
		spaceCh := s.dataSpaceWait
		s.writeMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timerCh = timer.C
		}

		select {
		case <-spaceCh:
			if timer != nil {
				timer.Stop()
			}
		case <-abortCh:
			if timer != nil {
				timer.Stop()
			}
			return ErrStreamClosed
		case <-s.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return s.closeErr()
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return ctx.Err()
		case <-timerCh:
			return os.ErrDeadlineExceeded
		}
	}
}

func (s *Session) flushWrites(ctx context.Context) error {
	for {
		s.writeMu.Lock()
		if (s.ctrlQueue.len() == 0 && s.dataQueue.len() == 0 && !s.writing) || s.isClosed() {
			s.writeMu.Unlock()
			return nil
		}
		waitCh := s.writeDrainedWait
		s.writeMu.Unlock()

		select {
		case <-waitCh:
		case <-s.closedCh:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *Session) writeLoop() {
	defer s.wg.Done()
	writeBuf := make([]byte, HeaderSize+MaxPayloadLen)

	for {
		s.writeMu.Lock()
		for s.ctrlQueue.len() == 0 && s.dataQueue.len() == 0 {
			if s.isClosed() {
				s.writeMu.Unlock()
				return
			}
			wakeCh := s.writeWakeWait
			s.writeMu.Unlock()

			select {
			case <-wakeCh:
			case <-s.closedCh:
				return
			}
			s.writeMu.Lock()
		}

		var f Frame
		var fromData bool
		// Strict priority: always drain control queue before data queue.
		if cf, ok := s.ctrlQueue.pop(); ok {
			f = cf
		} else {
			f, _ = s.dataQueue.pop()
			s.dataQueueBytes -= frameWireBytes(f)
			if s.dataQueueBytes < 0 {
				s.dataQueueBytes = 0
			}
			fromData = true
			close(s.dataSpaceWait)
			s.dataSpaceWait = make(chan struct{})
		}
		s.writing = true
		s.writeMu.Unlock()

		f.Header.PayloadLen = uint16(len(f.Payload))
		if err := EncodeHeader(writeBuf[:HeaderSize], f.Header); err != nil {
			s.shutdown(err)
			return
		}
		copy(writeBuf[HeaderSize:], f.Payload)
		total := HeaderSize + len(f.Payload)

		n, err := s.conn.Write(writeBuf[:total])
		if n > 0 {
			s.bytesSent.Add(uint64(n))
		}

		s.writeMu.Lock()
		s.writing = false
		empty := s.ctrlQueue.len() == 0 && s.dataQueue.len() == 0
		if empty {
			close(s.writeDrainedWait)
			s.writeDrainedWait = make(chan struct{})
		}
		s.writeMu.Unlock()

		if err != nil {
			s.shutdown(err)
			return
		}
		if empty && s.flusher != nil {
			s.flusher()
		}
		_ = fromData
	}
}

// --- Receive loop (STRICT INVARIANT: MUST NEVER BLOCK) ---

func (s *Session) recvLoop() {
	defer s.wg.Done()
	var hdrBuf [HeaderSize]byte

	for {
		n, err := io.ReadFull(s.conn, hdrBuf[:])
		if n > 0 {
			s.bytesRecv.Add(uint64(n))
		}
		if err != nil {
			s.shutdown(err)
			return
		}

		hdr, err := DecodeHeader(hdrBuf[:])
		if err != nil {
			s.shutdown(err)
			return
		}

		var payload []byte
		if hdr.PayloadLen > 0 {
			payload = make([]byte, hdr.PayloadLen)
			pn, err := io.ReadFull(s.conn, payload)
			if pn > 0 {
				s.bytesRecv.Add(uint64(pn))
			}
			if err != nil {
				s.shutdown(err)
				return
			}
		}

		f := Frame{Header: hdr, Payload: payload}
		s.handleFrame(f)
	}
}

func (s *Session) handleFrame(f Frame) {
	switch f.Header.Type {
	case FrameHello:
		s.handleHello(f)
	case FrameHelloAck:
		s.handleHelloAck(f)
	case FramePing:
		s.enqueueControl(Frame{
			Header: Header{
				Type:       FramePong,
				StreamID:   0,
				PayloadLen: uint16(len(f.Payload)),
			},
			Payload: f.Payload,
		})
	case FramePong:
		s.handlePong(f.Payload)
	case FrameDrain:
		s.mu.Lock()
		s.remoteDraining = true
		s.mu.Unlock()
		s.remoteDrainOnce.Do(func() {
			close(s.remoteDrainCh)
		})
	case FrameRouteSync:
		s.ctrlHandlerMu.RLock()
		fn := s.ctrlHandler
		s.ctrlHandlerMu.RUnlock()
		if fn != nil {
			s.dispatchCallback(fn, f)
		}
	case FrameOpen:
		s.handleOpen(f)
	case FrameOpenAck:
		s.mu.Lock()
		st := s.streams[f.Header.StreamID]
		s.mu.Unlock()
		if st == nil {
			return
		}
		if len(f.Payload) == 4 {
			if peerWin, _, err := decodeOpenPayload(f.Payload); err == nil && st.onOpenAck(peerWin) {
				return
			}
		}
		st.onControl(f)
	case FrameData:
		s.mu.Lock()
		st := s.streams[f.Header.StreamID]
		s.mu.Unlock()
		if st != nil {
			st.onData(f.Payload, f.Header.Flags)
		}
	case FrameWindowUpdate:
		inc, err := decodeUint32Payload(f.Payload)
		s.mu.Lock()
		st := s.streams[f.Header.StreamID]
		s.mu.Unlock()
		if st != nil {
			if err != nil {
				st.onProtocolViolation()
			} else {
				st.onWindowUpdate(inc)
			}
		}
	case FrameReset:
		code := ErrCodeCancel
		if len(f.Payload) >= 4 {
			code = ErrorCode(binary.BigEndian.Uint32(f.Payload[:4]))
		}
		s.mu.Lock()
		st := s.streams[f.Header.StreamID]
		s.mu.Unlock()
		if st != nil {
			st.onReset(code)
		}
	case FrameEDG2OK, FrameEDG2Missing, FrameReframeData:
		s.mu.Lock()
		st := s.streams[f.Header.StreamID]
		s.mu.Unlock()
		if st != nil {
			st.onControl(f)
		}
	default:
		// Forward unknown connection-level control frames if a handler is registered.
		if f.Header.StreamID == 0 {
			s.ctrlHandlerMu.RLock()
			fn := s.ctrlHandler
			s.ctrlHandlerMu.RUnlock()
			if fn != nil {
				s.dispatchCallback(fn, f)
			}
		}
	}
}

func (s *Session) handleHello(f Frame) {
	_, peerWin, userPayload, err := decodeHelloPayload(f.Payload)
	if err != nil {
		s.shutdown(err)
		return
	}
	s.mu.Lock()
	if peerWin >= 1024 {
		s.peerDefaultWindow = int(peerWin)
	}
	s.remoteHello = userPayload
	s.helloReceived = true
	close(s.handshakeWait)
	s.handshakeWait = make(chan struct{})
	s.mu.Unlock()
}

func (s *Session) handleHelloAck(f Frame) {
	_, peerWin, userPayload, err := decodeHelloPayload(f.Payload)
	if err != nil {
		s.shutdown(err)
		return
	}
	s.mu.Lock()
	if peerWin >= 1024 {
		s.peerDefaultWindow = int(peerWin)
	}
	s.remoteHello = userPayload
	s.helloAckReceived = true
	close(s.handshakeWait)
	s.handshakeWait = make(chan struct{})
	s.mu.Unlock()
}

func (s *Session) compactAcceptQueueLocked() {
	if len(s.acceptQueue) == 0 {
		return
	}
	dst := 0
	for _, st := range s.acceptQueue {
		if st != nil && !st.isReset() {
			s.acceptQueue[dst] = st
			dst++
		}
	}
	clear(s.acceptQueue[dst:])
	s.acceptQueue = s.acceptQueue[:dst]
}

func (s *Session) handleOpen(f Frame) {
	id := f.Header.StreamID
	if id == 0 {
		return
	}
	// Validate StreamID parity: client opens odd IDs, server opens even IDs.
	if (s.isClient && id%2 != 0) || (!s.isClient && id%2 == 0) {
		s.enqueueControl(Frame{
			Header: Header{
				Type:       FrameReset,
				StreamID:   id,
				PayloadLen: 4,
			},
			Payload: encodeUint32Payload(uint32(ErrCodeProtocol)),
		})
		return
	}
	peerWin, meta, err := decodeOpenPayload(f.Payload)
	if err != nil {
		s.enqueueControl(Frame{
			Header: Header{
				Type:       FrameReset,
				StreamID:   id,
				PayloadLen: 4,
			},
			Payload: encodeUint32Payload(uint32(ErrCodeProtocol)),
		})
		return
	}
	if peerWin < 1024 {
		peerWin = DefaultInitialStreamWindow
	}

	s.mu.Lock()
	if s.localDrainRejectOpen || s.closed {
		s.mu.Unlock()
		s.enqueueControl(Frame{
			Header: Header{
				Type:       FrameReset,
				StreamID:   id,
				PayloadLen: 4,
			},
			Payload: encodeUint32Payload(uint32(ErrCodeRefusedStream)),
		})
		return
	}
	if _, exists := s.streams[id]; exists {
		s.mu.Unlock()
		s.enqueueControl(Frame{
			Header: Header{
				Type:       FrameReset,
				StreamID:   id,
				PayloadLen: 4,
			},
			Payload: encodeUint32Payload(uint32(ErrCodeProtocol)),
		})
		return
	}
	if len(s.acceptQueue) >= s.cfg.AcceptBacklog {
		s.compactAcceptQueueLocked()
		if len(s.acceptQueue) >= s.cfg.AcceptBacklog {
			s.mu.Unlock()
			s.enqueueControl(Frame{
				Header: Header{
					Type:       FrameReset,
					StreamID:   id,
					PayloadLen: 4,
				},
				Payload: encodeUint32Payload(uint32(ErrCodeFlowControl)),
			})
			return
		}
	}

	recvWin := s.cfg.InitialStreamWindow
	st := newStream(s, id, f.Header.Flags, meta, recvWin, int(peerWin))
	st.openAcked = true
	s.streams[id] = st
	s.acceptQueue = append(s.acceptQueue, st)
	close(s.acceptWait)
	s.acceptWait = make(chan struct{})
	s.mu.Unlock()

	ackPayload, _ := encodeOpenPayload(uint32(recvWin), nil)
	s.enqueueControl(Frame{
		Header: Header{
			Type:       FrameOpenAck,
			StreamID:   id,
			PayloadLen: uint16(len(ackPayload)),
			CreditHint: calcCreditHint(recvWin, recvWin),
		},
		Payload: ackPayload,
	})
}

func (s *Session) handlePong(payload []byte) {
	now := time.Now()
	key := string(payload)

	var rtt time.Duration
	var matched bool

	s.pingMu.Lock()
	if w, ok := s.pendingPings[key]; ok {
		delete(s.pendingPings, key)
		rtt = now.Sub(w.sentAt)
		matched = true
		select {
		case w.ch <- rtt:
		default:
		}
	} else if s.bgPingActive && s.bgPingPayload == key {
		s.bgPingActive = false
		rtt = now.Sub(s.bgPingSentAt)
		matched = true
	}
	s.pingMu.Unlock()

	if matched {
		if rtt <= 0 {
			rtt = time.Nanosecond
		}
		s.updateEWMARTT(rtt)
	}
}

func (s *Session) updateEWMARTT(sample time.Duration) {
	for {
		old := s.ewmaRTTNanos.Load()
		var next int64
		if old == 0 {
			next = int64(sample)
		} else {
			// Standard EWMA with alpha = 1/8.
			next = (7*old + int64(sample)) / 8
		}
		if s.ewmaRTTNanos.CompareAndSwap(old, next) {
			return
		}
	}
}

// --- Background jittered heartbeat loop ---

func (s *Session) pingLoop() {
	defer s.wg.Done()
	for {
		s.pingMu.Lock()
		active := s.bgPingActive
		sentAt := s.bgPingSentAt
		s.pingMu.Unlock()

		var delay time.Duration
		if active {
			elapsed := time.Since(sentAt)
			if elapsed >= s.cfg.PongTimeout {
				s.shutdown(ErrPingTimeout)
				return
			}
			rem := s.cfg.PongTimeout - elapsed
			delay = randomDuration(s.cfg.PingMinInterval, s.cfg.PingMaxInterval)
			if rem < delay {
				delay = rem
			}
		} else {
			delay = randomDuration(s.cfg.PingMinInterval, s.cfg.PingMaxInterval)
		}

		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-s.closedCh:
			timer.Stop()
			return
		}

		if s.isClosed() {
			return
		}

		s.pingMu.Lock()
		if s.bgPingActive {
			if time.Since(s.bgPingSentAt) >= s.cfg.PongTimeout {
				s.pingMu.Unlock()
				s.shutdown(ErrPingTimeout)
				return
			}
			s.pingMu.Unlock()
			continue
		}
		s.pingMu.Unlock()

		payloadLen := randomInt(s.cfg.PingMinPayload, s.cfg.PingMaxPayload)
		var payload []byte
		if payloadLen > 0 {
			payload = make([]byte, payloadLen)
			_, _ = rand.Read(payload)
		}

		s.pingMu.Lock()
		s.bgPingActive = true
		s.bgPingPayload = string(payload)
		s.bgPingSentAt = time.Now()
		s.pingMu.Unlock()

		s.enqueueControl(Frame{
			Header: Header{
				Type:       FramePing,
				StreamID:   0,
				PayloadLen: uint16(len(payload)),
			},
			Payload: payload,
		})
	}
}

// --- Async callback dispatch loop ---

func (s *Session) dispatchCallback(fn func(Frame), f Frame) {
	s.dispatchMu.Lock()
	if s.dispatchStopped {
		s.dispatchMu.Unlock()
		return
	}
	if len(s.dispatchQueue) >= s.cfg.MaxDispatchQueueLen {
		s.dispatchMu.Unlock()
		s.shutdown(ErrQueueOverflow)
		return
	}
	s.dispatchQueue = append(s.dispatchQueue, callbackItem{fn: fn, frame: f})
	close(s.dispatchWait)
	s.dispatchWait = make(chan struct{})
	s.dispatchMu.Unlock()
}

func (s *Session) ctrlDispatchLoop() {
	defer s.wg.Done()
	for {
		s.dispatchMu.Lock()
		for len(s.dispatchQueue) == 0 {
			if s.dispatchStopped {
				s.dispatchMu.Unlock()
				return
			}
			waitCh := s.dispatchWait
			s.dispatchMu.Unlock()

			select {
			case <-waitCh:
			case <-s.closedCh:
				return
			}
			s.dispatchMu.Lock()
		}

		item := s.dispatchQueue[0]
		s.dispatchQueue[0] = callbackItem{}
		s.dispatchQueue = s.dispatchQueue[1:]
		if len(s.dispatchQueue) == 0 {
			s.dispatchQueue = s.dispatchQueue[:0]
		}
		s.dispatchMu.Unlock()

		if item.fn != nil {
			item.fn(item.frame)
		}
	}
}

func randomDuration(minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return minD
	}
	diff := int64(maxD - minD)
	n, err := rand.Int(rand.Reader, big.NewInt(diff+1))
	if err != nil {
		return minD
	}
	return minD + time.Duration(n.Int64())
}

func randomInt(minV, maxV int) int {
	if maxV <= minV {
		return minV
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxV-minV+1)))
	if err != nil {
		return minV
	}
	return minV + int(n.Int64())
}

func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}
