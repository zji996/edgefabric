package edgemux

import (
	"context"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Stream represents a single multiplexed bidirectional stream over a Session.
// It implements io.ReadWriteCloser, unidirectional half-close (CloseWrite),
// stream reset, and in-stream control frames (EDG2_OK / EDG2_MISSING / REFRAME_DATA).
type Stream struct {
	id       uint32
	flags    uint8
	metadata []byte
	sess     *Session

	mu sync.Mutex

	// Receive state (protected by mu).
	initialRecvWindow     int
	windowUpdateThreshold int
	recvWindow            int
	consumedSinceUpdate   int
	recvBuf               byteQueue
	remoteClosed          bool
	readDeadline          time.Time
	readWait              chan struct{}

	// Send state (protected by mu).
	assumedSendWindow int
	sendWindow        int64
	openAcked         bool
	localClosed       bool
	writeDeadline     time.Time
	writeWait         chan struct{}
	abortWriteCh      chan struct{}
	abortWriteOnce    sync.Once

	// Reset state (protected by mu).
	reset                bool
	resetFlag            atomic.Bool
	resetCode            ErrorCode
	remoteFinBeforeReset bool
	resetNotifyCh        chan struct{}
	resetNotifyOnce      sync.Once

	// Stream-level control frames (EDG2_OK, EDG2_MISSING, REFRAME_DATA).
	ctrlBuf     frameQueue
	ctrlWait    chan struct{}
	ctrlHandler func(Frame)
}

func newStream(sess *Session, id uint32, flags uint8, metadata []byte, initialRecvWindow, initialSendWindow int) *Stream {
	if initialRecvWindow <= 0 {
		initialRecvWindow = DefaultInitialStreamWindow
	}
	if initialSendWindow <= 0 {
		initialSendWindow = DefaultInitialStreamWindow
	}
	threshold := initialRecvWindow / 2
	if threshold <= 0 {
		threshold = 1
	}
	var metaCopy []byte
	if len(metadata) > 0 {
		metaCopy = make([]byte, len(metadata))
		copy(metaCopy, metadata)
	}
	return &Stream{
		id:                    id,
		flags:                 flags,
		metadata:              metaCopy,
		sess:                  sess,
		initialRecvWindow:     initialRecvWindow,
		windowUpdateThreshold: threshold,
		recvWindow:            initialRecvWindow,
		readWait:              make(chan struct{}),
		assumedSendWindow:     initialSendWindow,
		sendWindow:            int64(initialSendWindow),
		writeWait:             make(chan struct{}),
		abortWriteCh:          make(chan struct{}),
		resetNotifyCh:         make(chan struct{}),
		ctrlWait:              make(chan struct{}),
	}
}

// ID returns the stream identifier.
func (s *Stream) ID() uint32 { return s.id }

// Flags returns the flags carried in FrameOpen for this stream.
func (s *Stream) Flags() uint8 { return s.flags }

// Metadata returns a copy of the optional metadata carried in FrameOpen.
func (s *Stream) Metadata() []byte {
	if len(s.metadata) == 0 {
		return nil
	}
	cp := make([]byte, len(s.metadata))
	copy(cp, s.metadata)
	return cp
}

// SetDeadline sets both read and write deadlines.
func (s *Stream) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.writeDeadline = t
	s.broadcastReadLocked()
	s.broadcastWriteLocked()
	s.mu.Unlock()
	return nil
}

// SetReadDeadline sets the deadline for future Read calls.
func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.broadcastReadLocked()
	s.mu.Unlock()
	return nil
}

// SetWriteDeadline sets the deadline for future Write calls.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.writeDeadline = t
	s.broadcastWriteLocked()
	s.mu.Unlock()
	return nil
}

func (s *Stream) broadcastReadLocked() {
	close(s.readWait)
	s.readWait = make(chan struct{})
}

func (s *Stream) broadcastWriteLocked() {
	close(s.writeWait)
	s.writeWait = make(chan struct{})
}

func (s *Stream) broadcastCtrlLocked() {
	close(s.ctrlWait)
	s.ctrlWait = make(chan struct{})
}

func (s *Stream) closeAbortWrite() {
	s.abortWriteOnce.Do(func() {
		close(s.abortWriteCh)
	})
}

func (s *Stream) closeResetNotify() {
	s.resetNotifyOnce.Do(func() {
		close(s.resetNotifyCh)
	})
}

// ResetNotify returns a channel that is closed when the stream is reset
// locally or remotely, released by Close after CloseWrite, or when the parent
// Session closes.
func (s *Stream) ResetNotify() <-chan struct{} {
	return s.resetNotifyCh
}

func (s *Stream) isReset() bool {
	return s.resetFlag.Load()
}

// Read implements io.Reader. It reads from the stream's credit-bounded buffer
// and automatically sends FrameWindowUpdate when >= 50% of the initial receive
// window has been consumed.
func (s *Stream) Read(p []byte) (int, error) {
	return s.ReadContext(context.Background(), p)
}

// ReadContext reads from the stream, respecting both ctx and SetReadDeadline.
func (s *Stream) ReadContext(ctx context.Context, p []byte) (int, error) {
	if len(p) == 0 {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.reset && !s.remoteFinBeforeReset {
			return 0, &StreamResetError{Code: s.resetCode}
		}
		if s.sess.isClosed() && s.recvBuf.len() == 0 {
			return 0, s.sess.closeErr()
		}
		return 0, nil
	}

	for {
		s.mu.Lock()
		if s.reset && !s.remoteFinBeforeReset {
			code := s.resetCode
			s.mu.Unlock()
			return 0, &StreamResetError{Code: code}
		}
		if s.recvBuf.len() > 0 {
			n := s.recvBuf.read(p)
			var sendInc uint32
			var hint uint8
			if !s.remoteClosed && !s.reset {
				s.consumedSinceUpdate += n
				if s.consumedSinceUpdate >= s.windowUpdateThreshold {
					sendInc = uint32(s.consumedSinceUpdate)
					s.recvWindow += s.consumedSinceUpdate
					s.consumedSinceUpdate = 0
					hint = calcCreditHint(s.recvWindow, s.initialRecvWindow)
				}
			}
			s.mu.Unlock()

			if sendInc > 0 {
				s.sess.enqueueControl(Frame{
					Header: Header{
						Type:       FrameWindowUpdate,
						StreamID:   s.id,
						PayloadLen: 4,
						CreditHint: hint,
					},
					Payload: encodeUint32Payload(sendInc),
				})
			}
			return n, nil
		}
		if s.remoteClosed {
			s.mu.Unlock()
			return 0, io.EOF
		}
		if s.sess.isClosed() {
			err := s.sess.closeErr()
			s.mu.Unlock()
			return 0, err
		}

		deadline := s.readDeadline
		waitCh := s.readWait
		s.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timerCh = timer.C
		}

		select {
		case <-waitCh:
			if timer != nil {
				timer.Stop()
			}
		case <-s.sess.closedCh:
			if timer != nil {
				timer.Stop()
			}
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return 0, ctx.Err()
		case <-timerCh:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

// Write implements io.Writer. Large payloads are automatically fragmented into
// <= 32 KiB FrameData frames. When sendWindow is exhausted, only the caller's
// goroutine blocks until credit arrives, deadline expires, or the stream closes.
func (s *Stream) Write(p []byte) (int, error) {
	return s.WriteContext(context.Background(), p)
}

// WriteContext writes p to the stream, respecting ctx and SetWriteDeadline.
func (s *Stream) WriteContext(ctx context.Context, p []byte) (int, error) {
	if len(p) == 0 {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.reset {
			return 0, &StreamResetError{Code: s.resetCode}
		}
		if s.localClosed {
			return 0, ErrStreamWriteClosed
		}
		if s.sess.isClosed() {
			return 0, s.sess.closeErr()
		}
		return 0, nil
	}

	written := 0
	rem := p
	for len(rem) > 0 {
		s.mu.Lock()
		if s.reset {
			code := s.resetCode
			s.mu.Unlock()
			return written, &StreamResetError{Code: code}
		}
		if s.localClosed {
			s.mu.Unlock()
			return written, ErrStreamWriteClosed
		}
		if s.sess.isClosed() {
			err := s.sess.closeErr()
			s.mu.Unlock()
			return written, err
		}

		deadline := s.writeDeadline
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			s.mu.Unlock()
			return written, os.ErrDeadlineExceeded
		}

		if s.sendWindow <= 0 {
			waitCh := s.writeWait
			s.mu.Unlock()

			var timer *time.Timer
			var timerCh <-chan time.Time
			if !deadline.IsZero() {
				d := time.Until(deadline)
				if d <= 0 {
					return written, os.ErrDeadlineExceeded
				}
				timer = time.NewTimer(d)
				timerCh = timer.C
			}

			select {
			case <-waitCh:
				if timer != nil {
					timer.Stop()
				}
			case <-s.sess.closedCh:
				if timer != nil {
					timer.Stop()
				}
			case <-ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return written, ctx.Err()
			case <-timerCh:
				return written, os.ErrDeadlineExceeded
			}
			continue
		}

		chunkSize := len(rem)
		if chunkSize > MaxPayloadLen {
			chunkSize = MaxPayloadLen
		}
		if int64(chunkSize) > s.sendWindow {
			chunkSize = int(s.sendWindow)
		}
		s.sendWindow -= int64(chunkSize)
		hint := calcCreditHint(s.recvWindow, s.initialRecvWindow)
		s.mu.Unlock()

		chunk := make([]byte, chunkSize)
		copy(chunk, rem[:chunkSize])
		f := Frame{
			Header: Header{
				Type:       FrameData,
				StreamID:   s.id,
				PayloadLen: uint16(chunkSize),
				CreditHint: hint,
			},
			Payload: chunk,
		}
		if err := s.sess.enqueueData(ctx, deadline, s.abortWriteCh, f); err != nil {
			// Roll back reserved sendWindow on failure to enqueue.
			s.mu.Lock()
			s.sendWindow += int64(chunkSize)
			s.broadcastWriteLocked()
			reset := s.reset
			code := s.resetCode
			s.mu.Unlock()
			if reset {
				return written, &StreamResetError{Code: code}
			}
			return written, err
		}

		written += chunkSize
		rem = rem[chunkSize:]
	}
	return written, nil
}

// CloseWrite half-closes the local write direction by sending an empty FrameData
// with FlagFIN. The remote peer may continue sending data (e.g., long SSE).
func (s *Stream) CloseWrite() error {
	s.mu.Lock()
	if s.reset {
		s.mu.Unlock()
		return nil
	}
	if s.localClosed {
		s.mu.Unlock()
		return nil
	}
	s.localClosed = true
	bothClosed := s.localClosed && s.remoteClosed
	hint := calcCreditHint(s.recvWindow, s.initialRecvWindow)
	s.broadcastWriteLocked()
	s.mu.Unlock()

	s.closeAbortWrite()

	s.sess.enqueueDataForce(Frame{
		Header: Header{
			Type:       FrameData,
			Flags:      FlagFIN,
			StreamID:   s.id,
			PayloadLen: 0,
			CreditHint: hint,
		},
	})

	if bothClosed {
		s.sess.removeStream(s.id)
	}
	return nil
}

// Reset immediately aborts both directions of the stream and sends FrameReset.
func (s *Stream) Reset(code ErrorCode) error {
	s.mu.Lock()
	if s.reset {
		s.mu.Unlock()
		return nil
	}
	s.reset = true
	s.resetFlag.Store(true)
	s.resetCode = code
	s.localClosed = true
	s.remoteClosed = true
	s.remoteFinBeforeReset = false
	s.recvBuf.reset()
	s.ctrlBuf.reset()
	s.broadcastReadLocked()
	s.broadcastWriteLocked()
	s.broadcastCtrlLocked()
	s.mu.Unlock()

	s.closeAbortWrite()
	s.closeResetNotify()
	s.sess.removeStream(s.id)
	s.sess.enqueueControl(Frame{
		Header: Header{
			Type:       FrameReset,
			StreamID:   s.id,
			PayloadLen: 4,
		},
		Payload: encodeUint32Payload(uint32(code)),
	})
	return nil
}

// Close closes the stream.
//   - If already reset, clears any retained receive/control buffers and returns nil.
//   - If both directions are already closed, returns nil.
//   - If localClosed && !remoteClosed, releases local resources immediately and
//     queues FrameReset(ErrCodeCancel) at the tail of dataQueue (never ctrlQueue)
//     so previously queued DATA+FIN frames are guaranteed to be transmitted first
//     while the peer still receives RESET to unblock writes and free stream state.
//   - If !localClosed && remoteClosed, performs a clean CloseWrite.
//   - Otherwise resets the stream with ErrCodeCancel.
func (s *Stream) Close() error {
	s.mu.Lock()
	if s.reset {
		s.recvBuf.reset()
		s.ctrlBuf.reset()
		s.mu.Unlock()
		return nil
	}
	if s.localClosed && s.remoteClosed {
		s.mu.Unlock()
		return nil
	}
	if s.localClosed && !s.remoteClosed {
		s.reset = true
		s.resetFlag.Store(true)
		s.resetCode = ErrCodeCancel
		s.remoteClosed = true
		s.remoteFinBeforeReset = false
		s.recvBuf.reset()
		s.ctrlBuf.reset()
		s.broadcastReadLocked()
		s.broadcastWriteLocked()
		s.broadcastCtrlLocked()
		s.mu.Unlock()

		s.closeAbortWrite()
		s.closeResetNotify()
		s.sess.removeStream(s.id)
		s.sess.enqueueDataForce(Frame{
			Header: Header{
				Type:       FrameReset,
				StreamID:   s.id,
				PayloadLen: 4,
			},
			Payload: encodeUint32Payload(uint32(ErrCodeCancel)),
		})
		return nil
	}
	remoteClosed := s.remoteClosed
	s.mu.Unlock()

	if remoteClosed {
		return s.CloseWrite()
	}
	return s.Reset(ErrCodeCancel)
}

// SendControl sends an in-stream control/auxiliary frame such as FrameEDG2OK,
// FrameEDG2Missing, or FrameReframeData. Control frames use the high-priority
// queue; FrameReframeData uses the normal data queue.
func (s *Stream) SendControl(frameType FrameType, payload []byte) error {
	if len(payload) > MaxPayloadLen {
		return ErrFrameTooLarge
	}
	s.mu.Lock()
	if s.reset {
		code := s.resetCode
		s.mu.Unlock()
		return &StreamResetError{Code: code}
	}
	if s.sess.isClosed() {
		err := s.sess.closeErr()
		s.mu.Unlock()
		return err
	}
	hint := calcCreditHint(s.recvWindow, s.initialRecvWindow)
	s.mu.Unlock()

	var cp []byte
	if len(payload) > 0 {
		cp = make([]byte, len(payload))
		copy(cp, payload)
	}
	f := Frame{
		Header: Header{
			Type:       frameType,
			StreamID:   s.id,
			PayloadLen: uint16(len(cp)),
			CreditHint: hint,
		},
		Payload: cp,
	}
	if IsControlFrame(frameType) {
		s.sess.enqueueControl(f)
	} else {
		s.sess.enqueueDataForce(f)
	}
	return nil
}

// SendStreamControl is an alias for SendControl.
func (s *Stream) SendStreamControl(frameType FrameType, payload []byte) error {
	return s.SendControl(frameType, payload)
}

// SetControlHandler registers a callback invoked asynchronously for incoming
// stream-level control frames (EDG2_OK, EDG2_MISSING, REFRAME_DATA).
func (s *Stream) SetControlHandler(fn func(Frame)) {
	s.mu.Lock()
	s.ctrlHandler = fn
	var pending []Frame
	if fn != nil {
		for {
			f, ok := s.ctrlBuf.pop()
			if !ok {
				break
			}
			pending = append(pending, f)
		}
	}
	s.mu.Unlock()

	for _, f := range pending {
		s.sess.dispatchCallback(fn, f)
	}
}

// RecvControl waits for and returns the next incoming stream-level control frame
// (EDG2_OK, EDG2_MISSING, REFRAME_DATA).
func (s *Stream) RecvControl(ctx context.Context) (Frame, error) {
	for {
		s.mu.Lock()
		if f, ok := s.ctrlBuf.pop(); ok {
			s.mu.Unlock()
			return f, nil
		}
		if s.reset && !s.remoteFinBeforeReset {
			code := s.resetCode
			s.mu.Unlock()
			return Frame{}, &StreamResetError{Code: code}
		}
		if s.remoteClosed {
			s.mu.Unlock()
			return Frame{}, io.EOF
		}
		if s.sess.isClosed() {
			err := s.sess.closeErr()
			s.mu.Unlock()
			return Frame{}, err
		}
		waitCh := s.ctrlWait
		s.mu.Unlock()

		select {
		case <-waitCh:
		case <-s.sess.closedCh:
		case <-ctx.Done():
			return Frame{}, ctx.Err()
		}
	}
}

// --- Internal callbacks invoked by Session.recvLoop (MUST NEVER BLOCK) ---

func (s *Stream) onData(payload []byte, flags uint8) {
	s.mu.Lock()
	if s.reset {
		s.mu.Unlock()
		return
	}
	if s.remoteClosed {
		if len(payload) > 0 {
			s.reset = true
			s.resetFlag.Store(true)
			s.resetCode = ErrCodeProtocol
			s.localClosed = true
			s.remoteFinBeforeReset = false
			s.recvBuf.reset()
			s.ctrlBuf.reset()
			s.broadcastReadLocked()
			s.broadcastWriteLocked()
			s.broadcastCtrlLocked()
			s.mu.Unlock()
			s.closeAbortWrite()
			s.closeResetNotify()
			s.sess.removeStream(s.id)
			s.sess.enqueueControl(Frame{
				Header: Header{
					Type:       FrameReset,
					StreamID:   s.id,
					PayloadLen: 4,
				},
				Payload: encodeUint32Payload(uint32(ErrCodeProtocol)),
			})
			return
		}
		s.mu.Unlock()
		return
	}

	// Strict per-stream credit check: NEVER block recvLoop on overflow.
	if len(payload) > s.recvWindow {
		s.reset = true
		s.resetFlag.Store(true)
		s.resetCode = ErrCodeFlowControl
		s.localClosed = true
		s.remoteClosed = true
		s.remoteFinBeforeReset = false
		s.recvBuf.reset()
		s.ctrlBuf.reset()
		s.broadcastReadLocked()
		s.broadcastWriteLocked()
		s.broadcastCtrlLocked()
		s.mu.Unlock()

		s.closeAbortWrite()
		s.closeResetNotify()
		s.sess.removeStream(s.id)
		s.sess.enqueueControl(Frame{
			Header: Header{
				Type:       FrameReset,
				StreamID:   s.id,
				PayloadLen: 4,
			},
			Payload: encodeUint32Payload(uint32(ErrCodeFlowControl)),
		})
		return
	}

	if len(payload) > 0 {
		s.recvWindow -= len(payload)
		s.recvBuf.push(payload)
	}
	if flags&FlagFIN != 0 {
		s.remoteClosed = true
		s.broadcastCtrlLocked()
	}
	bothClosed := s.localClosed && s.remoteClosed
	s.broadcastReadLocked()
	s.mu.Unlock()

	if bothClosed {
		s.sess.removeStream(s.id)
	}
}

func (s *Stream) onWindowUpdate(increment uint32) {
	if increment == 0 {
		s.onProtocolViolation()
		return
	}
	s.mu.Lock()
	if s.reset {
		s.mu.Unlock()
		return
	}
	s.sendWindow += int64(increment)
	s.broadcastWriteLocked()
	s.mu.Unlock()
}

func (s *Stream) onOpenAck(peerWindow uint32) bool {
	if peerWindow == 0 {
		return false
	}
	s.mu.Lock()
	if s.reset || s.openAcked {
		s.mu.Unlock()
		return false
	}
	s.openAcked = true
	delta := int64(peerWindow) - int64(s.assumedSendWindow)
	s.sendWindow += delta
	s.assumedSendWindow = int(peerWindow)
	s.broadcastWriteLocked()
	s.mu.Unlock()
	return true
}

func (s *Stream) onReset(code ErrorCode) {
	s.mu.Lock()
	if s.reset {
		s.mu.Unlock()
		return
	}
	finAlready := s.remoteClosed
	s.reset = true
	s.resetFlag.Store(true)
	s.resetCode = code
	s.localClosed = true
	s.remoteClosed = true
	if finAlready {
		// Remote peer already sent FlagFIN before this FrameReset (e.g. via
		// Close() after CloseWrite() queuing RESET at the tail of dataQueue).
		// Preserve already-buffered DATA and control frames so the local reader
		// can drain them cleanly to EOF, while immediately aborting writes and
		// releasing the stream from the session map.
		s.remoteFinBeforeReset = true
	} else {
		s.recvBuf.reset()
		s.ctrlBuf.reset()
	}
	s.broadcastReadLocked()
	s.broadcastWriteLocked()
	s.broadcastCtrlLocked()
	s.mu.Unlock()

	s.closeAbortWrite()
	s.closeResetNotify()
	s.sess.removeStream(s.id)
}

func (s *Stream) onControl(f Frame) {
	s.mu.Lock()
	if s.reset {
		s.mu.Unlock()
		return
	}
	handler := s.ctrlHandler
	if handler == nil {
		if s.ctrlBuf.len() >= s.sess.cfg.MaxStreamControlBuf {
			s.reset = true
			s.resetFlag.Store(true)
			s.resetCode = ErrCodeFlowControl
			s.localClosed = true
			s.remoteClosed = true
			s.remoteFinBeforeReset = false
			s.recvBuf.reset()
			s.ctrlBuf.reset()
			s.broadcastReadLocked()
			s.broadcastWriteLocked()
			s.broadcastCtrlLocked()
			s.mu.Unlock()

			s.closeAbortWrite()
			s.closeResetNotify()
			s.sess.removeStream(s.id)
			s.sess.enqueueControl(Frame{
				Header: Header{
					Type:       FrameReset,
					StreamID:   s.id,
					PayloadLen: 4,
				},
				Payload: encodeUint32Payload(uint32(ErrCodeFlowControl)),
			})
			return
		}
		s.ctrlBuf.push(f)
		s.broadcastCtrlLocked()
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	s.sess.dispatchCallback(handler, f)
}

func (s *Stream) onProtocolViolation() {
	s.mu.Lock()
	if s.reset {
		s.mu.Unlock()
		return
	}
	s.reset = true
	s.resetFlag.Store(true)
	s.resetCode = ErrCodeProtocol
	s.localClosed = true
	s.remoteClosed = true
	s.remoteFinBeforeReset = false
	s.recvBuf.reset()
	s.ctrlBuf.reset()
	s.broadcastReadLocked()
	s.broadcastWriteLocked()
	s.broadcastCtrlLocked()
	s.mu.Unlock()

	s.closeAbortWrite()
	s.closeResetNotify()
	s.sess.removeStream(s.id)
	s.sess.enqueueControl(Frame{
		Header: Header{
			Type:       FrameReset,
			StreamID:   s.id,
			PayloadLen: 4,
		},
		Payload: encodeUint32Payload(uint32(ErrCodeProtocol)),
	})
}

func (s *Stream) onSessionClosed() {
	s.mu.Lock()
	s.broadcastReadLocked()
	s.broadcastWriteLocked()
	s.broadcastCtrlLocked()
	s.mu.Unlock()
	s.closeAbortWrite()
	s.closeResetNotify()
}
