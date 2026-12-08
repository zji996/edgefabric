package anytlsconsole

import (
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AnyTLS v1/v2 wire frame commands (0..10).
const (
	cmdWaste          byte = 0  // Packet pad waste bytes
	cmdSYN            byte = 1  // Open stream
	cmdPSH            byte = 2  // Push stream payload
	cmdFIN            byte = 3  // Close stream (EOF)
	cmdSettings       byte = 4  // Client settings (k=v lines)
	cmdAlert          byte = 5  // Server alert before closing
	cmdUpdatePad      byte = 6  // Update client packet pad rules
	cmdSYNACK         byte = 7  // v2: server stream open acknowledgement / error
	cmdHeartRequest   byte = 8  // v2: heartbeat request
	cmdHeartResponse  byte = 9  // v2: heartbeat response
	cmdServerSettings byte = 10 // v2: server settings (k=v lines)
)

const (
	frameHeaderSize          = 7 // 1B cmd + 4B sid + 2B len
	maxFramePayloadLen       = 1<<16 - 1
	streamMaxRecvBufferBytes = 8 << 20 // 8 MiB per-stream non-blocking receive buffer cap
)

// Default wire-compatible packet pad rules matching upstream AnyTLS clients.
var defaultPktPadRules = []byte("stop=8\n" +
	"0=30-30\n" +
	"1=100-400\n" +
	"2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n" +
	"3=9-9,500-1000\n" +
	"4=500-1000\n" +
	"5=500-1000\n" +
	"6=500-1000\n" +
	"7=500-1000")

var defaultPktPadRulesMD5 = fmt.Sprintf("%x", md5.Sum(defaultPktPadRules))

type rawFrameHeader [frameHeaderSize]byte

func (h rawFrameHeader) cmd() byte        { return h[0] }
func (h rawFrameHeader) sid() uint32      { return binary.BigEndian.Uint32(h[1:5]) }
func (h rawFrameHeader) length() uint16   { return binary.BigEndian.Uint16(h[5:7]) }

func encodeFrameHeader(dst []byte, cmd byte, sid uint32, length uint16) {
	dst[0] = cmd
	binary.BigEndian.PutUint32(dst[1:5], sid)
	binary.BigEndian.PutUint16(dst[5:7], length)
}

func validateFrameHeader(h rawFrameHeader) error {
	switch h.cmd() {
	case cmdSYN, cmdFIN, cmdHeartRequest, cmdHeartResponse:
		if h.length() != 0 {
			return fmt.Errorf("command %d must not carry data", h.cmd())
		}
	case cmdWaste, cmdPSH, cmdSettings, cmdAlert, cmdUpdatePad, cmdSYNACK, cmdServerSettings:
		// May carry data.
	default:
		return fmt.Errorf("unknown command: %d", h.cmd())
	}
	return nil
}

func parseKVMap(b []byte) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			m[k] = v
		}
	}
	return m
}

func encodeKVMap(m map[string]string) []byte {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	hasV := false
	for k := range m {
		if k == "v" {
			hasV = true
			continue
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	lines := make([]string, 0, len(m))
	if hasV {
		lines = append(lines, "v="+m["v"])
	}
	for _, k := range keys {
		lines = append(lines, k+"="+m[k])
	}
	return []byte(strings.Join(lines, "\n"))
}

// ClientSupportsDedup reports whether client cmdSettings advertises the dedup capability
// in its comma-separated "caps" value (e.g. "dedup" or "dedup:edg2,edg2_stream").
func ClientSupportsDedup(settings map[string]string) bool {
	if len(settings) == 0 {
		return false
	}
	raw := strings.TrimSpace(settings["caps"])
	if raw == "" {
		return false
	}
	for _, item := range strings.Split(raw, ",") {
		tok := strings.ToLower(strings.TrimSpace(item))
		if tok == "dedup" || strings.HasPrefix(tok, "dedup:") {
			return true
		}
	}
	return false
}

// protoSession implements the server side of the AnyTLS v1/v2 multiplexed session.
type protoSession struct {
	conn   net.Conn
	connMu sync.Mutex

	streamMu sync.RWMutex
	streams  map[uint32]*protoStream

	dieOnce sync.Once
	die     chan struct{}

	peerVersion         atomic.Uint32
	onNewStream         func(*protoStream)
	buildServerSettings func(clientSettings map[string]string) map[string]string

	padRules    []byte
	padRulesMD5 string
}

func newProtoServerSession(conn net.Conn, onNewStream func(*protoStream)) *protoSession {
	return &protoSession{
		conn:        conn,
		streams:     make(map[uint32]*protoStream),
		die:         make(chan struct{}),
		onNewStream: onNewStream,
		padRules:    defaultPktPadRules,
		padRulesMD5: defaultPktPadRulesMD5,
	}
}

func (s *protoSession) isClosed() bool {
	select {
	case <-s.die:
		return true
	default:
		return false
	}
}

func (s *protoSession) Close() error {
	var once bool
	s.dieOnce.Do(func() {
		close(s.die)
		once = true
	})
	if !once {
		return nil
	}
	s.streamMu.Lock()
	for _, st := range s.streams {
		st.closeLocally()
	}
	clear(s.streams)
	s.streamMu.Unlock()
	return s.conn.Close()
}

func (s *protoSession) Run() error {
	defer s.Close()

	var receivedSettings bool
	var hdr rawFrameHeader

	for {
		if s.isClosed() {
			return io.ErrClosedPipe
		}
		if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
			return err
		}
		if err := validateFrameHeader(hdr); err != nil {
			return err
		}

		sid := hdr.sid()
		payloadLen := int(hdr.length())

		switch hdr.cmd() {
		case cmdPSH:
			if payloadLen == 0 {
				continue
			}
			buf := make([]byte, payloadLen)
			if _, err := io.ReadFull(s.conn, buf); err != nil {
				return err
			}
			s.streamMu.RLock()
			st, ok := s.streams[sid]
			s.streamMu.RUnlock()
			if ok {
				st.enqueue(buf)
			}

		case cmdSYN:
			if !receivedSettings {
				_ = s.writeControlFrame(cmdAlert, 0, []byte("client did not send its settings"))
				return nil
			}
			s.streamMu.Lock()
			if _, exists := s.streams[sid]; !exists && !s.isClosed() {
				st := newProtoStream(sid, s)
				s.streams[sid] = st
				go func(stream *protoStream) {
					if s.onNewStream != nil {
						s.onNewStream(stream)
					} else {
						_ = stream.Close()
					}
				}(st)
			}
			s.streamMu.Unlock()

		case cmdFIN:
			s.streamMu.Lock()
			st, ok := s.streams[sid]
			delete(s.streams, sid)
			s.streamMu.Unlock()
			if ok {
				st.closeRemotely()
			}

		case cmdWaste:
			if payloadLen > 0 {
				if _, err := io.CopyN(io.Discard, s.conn, int64(payloadLen)); err != nil {
					return err
				}
			}

		case cmdSettings:
			if payloadLen > 0 {
				buf := make([]byte, payloadLen)
				if _, err := io.ReadFull(s.conn, buf); err != nil {
					return err
				}
				receivedSettings = true
				m := parseKVMap(buf)
				if m["padding-md5"] != s.padRulesMD5 {
					if err := s.writeControlFrame(cmdUpdatePad, 0, s.padRules); err != nil {
						return err
					}
				}
				if v, err := strconv.Atoi(m["v"]); err == nil && v >= 2 {
					s.peerVersion.Store(uint32(v))
					var resp []byte
					if s.buildServerSettings != nil {
						if custom := s.buildServerSettings(m); len(custom) > 0 {
							resp = encodeKVMap(custom)
						}
					}
					if len(resp) == 0 {
						resp = []byte("v=2")
					}
					if err := s.writeControlFrame(cmdServerSettings, 0, resp); err != nil {
						return err
					}
				}
			}

		case cmdAlert:
			if payloadLen > 0 {
				if _, err := io.CopyN(io.Discard, s.conn, int64(payloadLen)); err != nil {
					return err
				}
			}
			return nil

		case cmdUpdatePad, cmdSYNACK, cmdServerSettings:
			if payloadLen > 0 {
				if _, err := io.CopyN(io.Discard, s.conn, int64(payloadLen)); err != nil {
					return err
				}
			}

		case cmdHeartRequest:
			if err := s.writeControlFrame(cmdHeartResponse, sid, nil); err != nil {
				return err
			}

		case cmdHeartResponse:
			// Server does not initiate heartbeats; ignore responses.
		}
	}
}

func (s *protoSession) writeControlFrame(cmd byte, sid uint32, data []byte) error {
	if len(data) > maxFramePayloadLen {
		return fmt.Errorf("frame payload too large: %d", len(data))
	}
	frame := make([]byte, frameHeaderSize+len(data))
	encodeFrameHeader(frame, cmd, sid, uint16(len(data)))
	copy(frame[frameHeaderSize:], data)

	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.isClosed() {
		return io.ErrClosedPipe
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := s.conn.Write(frame)
	_ = s.conn.SetWriteDeadline(time.Time{})
	if err != nil {
		go s.Close()
		return err
	}
	return nil
}

func (s *protoSession) writeDataFrames(sid uint32, data []byte) (int, error) {
	written := 0
	for len(data) > 0 {
		chunkLen := min(len(data), maxFramePayloadLen)
		frame := make([]byte, frameHeaderSize+chunkLen)
		encodeFrameHeader(frame, cmdPSH, sid, uint16(chunkLen))
		copy(frame[frameHeaderSize:], data[:chunkLen])

		s.connMu.Lock()
		if s.isClosed() {
			s.connMu.Unlock()
			return written, io.ErrClosedPipe
		}
		_, err := s.conn.Write(frame)
		s.connMu.Unlock()
		if err != nil {
			go s.Close()
			return written, err
		}
		written += chunkLen
		data = data[chunkLen:]
	}
	return written, nil
}

func (s *protoSession) streamClosed(sid uint32) error {
	s.streamMu.Lock()
	delete(s.streams, sid)
	s.streamMu.Unlock()
	if s.isClosed() {
		return nil
	}
	return s.writeControlFrame(cmdFIN, sid, nil)
}

// protoStream implements net.Conn over a single multiplexed AnyTLS stream.
type protoStream struct {
	id   uint32
	sess *protoSession

	recvMu       sync.Mutex
	recvCond     *sync.Cond
	recvQueue    [][]byte
	recvBytes    int
	curChunk     []byte
	curOffset    int
	localClosed  bool
	remoteClosed bool
	readDeadline time.Time

	dieOnce    sync.Once
	reportOnce sync.Once
	closed     atomic.Bool
}

func newProtoStream(id uint32, sess *protoSession) *protoStream {
	st := &protoStream{
		id:   id,
		sess: sess,
	}
	st.recvCond = sync.NewCond(&st.recvMu)
	return st
}

// enqueue appends a received frame payload without ever blocking protoSession.Run().
// If the stream's buffered bytes exceed streamMaxRecvBufferBytes, only this stream is closed.
func (st *protoStream) enqueue(data []byte) bool {
	st.recvMu.Lock()
	if st.localClosed || st.remoteClosed || st.sess.isClosed() {
		st.recvMu.Unlock()
		return false
	}
	if st.recvBytes+len(data) > streamMaxRecvBufferBytes {
		st.localClosed = true
		st.recvQueue = nil
		st.recvBytes = 0
		st.curChunk = nil
		st.curOffset = 0
		st.recvCond.Broadcast()
		st.recvMu.Unlock()
		// Close asynchronously so Run() never blocks writing cmdFIN.
		go func() { _ = st.Close() }()
		return false
	}
	st.recvQueue = append(st.recvQueue, data)
	st.recvBytes += len(data)
	st.recvCond.Signal()
	st.recvMu.Unlock()
	return true
}

func (st *protoStream) closeLocally() {
	st.dieOnce.Do(func() {
		st.closed.Store(true)
		st.recvMu.Lock()
		st.localClosed = true
		st.recvQueue = nil
		st.recvBytes = 0
		st.curChunk = nil
		st.curOffset = 0
		st.recvCond.Broadcast()
		st.recvMu.Unlock()
	})
}

func (st *protoStream) closeRemotely() {
	st.recvMu.Lock()
	st.remoteClosed = true
	st.recvCond.Broadcast()
	st.recvMu.Unlock()
}

func (st *protoStream) Close() error {
	var sendFIN bool
	st.dieOnce.Do(func() {
		st.closed.Store(true)
		st.recvMu.Lock()
		st.localClosed = true
		st.recvQueue = nil
		st.recvBytes = 0
		st.curChunk = nil
		st.curOffset = 0
		st.recvCond.Broadcast()
		st.recvMu.Unlock()
		sendFIN = true
	})
	if sendFIN {
		return st.sess.streamClosed(st.id)
	}
	return nil
}

func (st *protoStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	st.recvMu.Lock()
	defer st.recvMu.Unlock()

	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		if st.curOffset < len(st.curChunk) {
			n := copy(p, st.curChunk[st.curOffset:])
			st.curOffset += n
			if st.curOffset == len(st.curChunk) {
				st.curChunk = nil
				st.curOffset = 0
			}
			return n, nil
		}

		// Drain any already-queued chunk before reporting remote EOF.
		if len(st.recvQueue) > 0 {
			st.curChunk = st.recvQueue[0]
			st.recvQueue[0] = nil
			st.recvQueue = st.recvQueue[1:]
			if len(st.recvQueue) == 0 {
				if cap(st.recvQueue) > 256 {
					st.recvQueue = nil
				} else {
					st.recvQueue = st.recvQueue[:0]
				}
			}
			st.recvBytes -= len(st.curChunk)
			st.curOffset = 0
			continue
		}

		if st.localClosed || st.sess.isClosed() {
			return 0, net.ErrClosed
		}
		if st.remoteClosed {
			return 0, io.EOF
		}

		if !st.readDeadline.IsZero() {
			d := time.Until(st.readDeadline)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			if timer != nil {
				timer.Stop()
			}
			timer = time.AfterFunc(d, func() {
				st.recvMu.Lock()
				st.recvCond.Broadcast()
				st.recvMu.Unlock()
			})
		}

		st.recvCond.Wait()
	}
}

func (st *protoStream) Write(p []byte) (int, error) {
	if st.closed.Load() || st.sess.isClosed() {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}
	return st.sess.writeDataFrames(st.id, p)
}

func (st *protoStream) HandshakeSuccess() error {
	var once bool
	st.reportOnce.Do(func() { once = true })
	if once && st.sess.peerVersion.Load() >= 2 {
		return st.sess.writeControlFrame(cmdSYNACK, st.id, nil)
	}
	return nil
}

func (st *protoStream) HandshakeFailure(err error) error {
	var once bool
	st.reportOnce.Do(func() { once = true })
	if once && err != nil && st.sess.peerVersion.Load() >= 2 {
		return st.sess.writeControlFrame(cmdSYNACK, st.id, []byte(err.Error()))
	}
	return nil
}

func (st *protoStream) LocalAddr() net.Addr  { return st.sess.conn.LocalAddr() }
func (st *protoStream) RemoteAddr() net.Addr { return st.sess.conn.RemoteAddr() }

func (st *protoStream) SetDeadline(t time.Time) error {
	return st.SetReadDeadline(t)
}

func (st *protoStream) SetReadDeadline(t time.Time) error {
	st.recvMu.Lock()
	st.readDeadline = t
	st.recvCond.Broadcast()
	st.recvMu.Unlock()
	return nil
}

func (st *protoStream) SetWriteDeadline(time.Time) error { return nil }

// SOCKS5 address types.
const (
	socksAtypIPv4   byte = 1
	socksAtypDomain byte = 3
	socksAtypIPv6   byte = 4
)

// readSocksAddr reads a standard SOCKS5 address (ATYP + ADDR + 2B PORT) from r.
func readSocksAddr(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", fmt.Errorf("read socks atyp: %w", err)
	}
	var host string
	switch atyp[0] {
	case socksAtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", fmt.Errorf("read socks ipv4: %w", err)
		}
		host = net.IP(ip[:]).String()
	case socksAtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", fmt.Errorf("read socks domain len: %w", err)
		}
		if l[0] == 0 {
			return "", errors.New("empty socks domain")
		}
		domain := make([]byte, l[0])
		if _, err := io.ReadFull(r, domain); err != nil {
			return "", fmt.Errorf("read socks domain: %w", err)
		}
		host = string(domain)
	case socksAtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", fmt.Errorf("read socks ipv6: %w", err)
		}
		host = net.IP(ip[:]).String()
	default:
		return "", fmt.Errorf("unsupported socks atyp: %d", atyp[0])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", fmt.Errorf("read socks port: %w", err)
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// encodeSocksAddr serializes host:port into standard SOCKS5 address bytes.
func encodeSocksAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}

	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = make([]byte, 1+4+2)
			out[0] = socksAtypIPv4
			copy(out[1:5], ip4)
		} else {
			ip6 := ip.To16()
			out = make([]byte, 1+16+2)
			out[0] = socksAtypIPv6
			copy(out[1:17], ip6)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid domain length: %d", len(host))
		}
		out = make([]byte, 1+1+len(host)+2)
		out[0] = socksAtypDomain
		out[1] = byte(len(host))
		copy(out[2:2+len(host)], host)
	}
	binary.BigEndian.PutUint16(out[len(out)-2:], uint16(portNum))
	return out, nil
}
