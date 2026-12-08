package edgemux

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"
)

func newTCPPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var (
		srvConn net.Conn
		srvErr  error
		wg      sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		srvConn, srvErr = ln.Accept()
	}()

	cliConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	wg.Wait()
	if srvErr != nil {
		cliConn.Close()
		t.Fatalf("accept: %v", srvErr)
	}
	t.Cleanup(func() {
		_ = cliConn.Close()
		_ = srvConn.Close()
	})
	return cliConn, srvConn
}

func TestHeaderEncodeDecodeAndBoundaries(t *testing.T) {
	// Verify exact 9-byte big-endian layout.
	h := Header{
		Type:       FrameData,
		Flags:      FlagFIN | FlagEDG2,
		StreamID:   0x01020304,
		PayloadLen: MaxPayloadLen,
		CreditHint: 75,
	}
	var buf [HeaderSize]byte
	if err := EncodeHeader(buf[:], h); err != nil {
		t.Fatalf("EncodeHeader: %v", err)
	}
	if buf[0] != byte(FrameData) ||
		buf[1] != (FlagFIN|FlagEDG2) ||
		binary.BigEndian.Uint32(buf[2:6]) != 0x01020304 ||
		binary.BigEndian.Uint16(buf[6:8]) != MaxPayloadLen ||
		buf[8] != 75 {
		t.Fatalf("unexpected encoded header bytes: %x", buf)
	}

	got, err := DecodeHeader(buf[:])
	if err != nil {
		t.Fatalf("DecodeHeader: %v", err)
	}
	if got != h {
		t.Fatalf("decoded header mismatch: got %+v, want %+v", got, h)
	}

	// Boundary: payload_len == 0 is valid.
	hZero := Header{Type: FrameDrain, StreamID: 0, PayloadLen: 0}
	if err := EncodeHeader(buf[:], hZero); err != nil {
		t.Fatalf("EncodeHeader(0): %v", err)
	}
	if _, err := DecodeHeader(buf[:]); err != nil {
		t.Fatalf("DecodeHeader(0): %v", err)
	}

	// Boundary: payload_len > 32 KiB must be rejected on encode, decode, and ReadFrame.
	hTooLarge := Header{Type: FrameData, StreamID: 1, PayloadLen: MaxPayloadLen + 1}
	if err := EncodeHeader(buf[:], hTooLarge); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("EncodeHeader(32KiB+1) = %v, want ErrFrameTooLarge", err)
	}

	rawBad := [HeaderSize]byte{byte(FrameData), 0, 0, 0, 0, 1, 0x80, 0x01, 0} // 32769
	if _, err := DecodeHeader(rawBad[:]); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("DecodeHeader(32769) = %v, want ErrFrameTooLarge", err)
	}
	if _, err := ReadFrame(bytes.NewReader(rawBad[:])); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("ReadFrame(32769) = %v, want ErrFrameTooLarge", err)
	}

	rawMax16 := [HeaderSize]byte{byte(FrameData), 0, 0, 0, 0, 1, 0xFF, 0xFF, 0} // 65535
	if _, err := DecodeHeader(rawMax16[:]); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("DecodeHeader(65535) = %v, want ErrFrameTooLarge", err)
	}

	// Short header buffer must be rejected.
	if err := EncodeHeader(buf[:8], hZero); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("EncodeHeader(short) = %v, want ErrInvalidHeader", err)
	}
	if _, err := DecodeHeader(buf[:8]); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("DecodeHeader(short) = %v, want ErrInvalidHeader", err)
	}

	// Verify control vs data frame classification.
	controlTypes := []FrameType{
		FrameHello, FrameHelloAck, FramePing, FramePong, FrameWindowUpdate,
		FrameOpen, FrameOpenAck, FrameReset, FrameEDG2OK, FrameEDG2Missing,
		FrameRouteSync, FrameDrain,
	}
	for _, ft := range controlTypes {
		if !IsControlFrame(ft) {
			t.Fatalf("expected %s to be a control frame", ft)
		}
	}
	for _, ft := range []FrameType{FrameData, FrameReframeData} {
		if IsControlFrame(ft) {
			t.Fatalf("expected %s to be a data frame", ft)
		}
	}
}

func TestHandshakeAndJitteredHeartbeat(t *testing.T) {
	cConn, sConn := newTCPPair(t)

	cli := NewClient(cConn, &Config{
		InitialStreamWindow: DefaultInitialStreamWindow,
		PingMinInterval:     10 * time.Millisecond,
		PingMaxInterval:     25 * time.Millisecond,
		PingMinPayload:      0,
		PingMaxPayload:      64,
	})
	defer cli.Close()

	srv := NewServer(sConn, &Config{
		InitialStreamWindow: MaxInitialStreamWindow, // 2 MiB
		PingMinInterval:     10 * time.Millisecond,
		PingMaxInterval:     25 * time.Millisecond,
		PingMinPayload:      0,
		PingMaxPayload:      64,
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var (
		srvGot []byte
		srvErr error
		wg     sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		srvGot, srvErr = srv.Handshake(ctx, []byte("server-hello-v2"))
	}()

	cliGot, err := cli.Handshake(ctx, []byte("client-hello-v2"))
	if err != nil {
		t.Fatalf("client Handshake: %v", err)
	}
	wg.Wait()
	if srvErr != nil {
		t.Fatalf("server Handshake: %v", srvErr)
	}
	if string(cliGot) != "server-hello-v2" {
		t.Fatalf("client got hello %q, want server-hello-v2", cliGot)
	}
	if string(srvGot) != "client-hello-v2" {
		t.Fatalf("server got hello %q, want client-hello-v2", srvGot)
	}

	// Verify odd/even stream ID parity.
	cs1, err := cli.OpenStream(ctx)
	if err != nil {
		t.Fatalf("cli.OpenStream: %v", err)
	}
	cs2, err := cli.OpenStream(ctx)
	if err != nil {
		t.Fatalf("cli.OpenStream 2: %v", err)
	}
	if cs1.ID() != 1 || cs2.ID() != 3 {
		t.Fatalf("unexpected client stream IDs: %d, %d", cs1.ID(), cs2.ID())
	}

	ss1, err := srv.OpenStream(ctx)
	if err != nil {
		t.Fatalf("srv.OpenStream: %v", err)
	}
	ss2, err := srv.OpenStream(ctx)
	if err != nil {
		t.Fatalf("srv.OpenStream 2: %v", err)
	}
	if ss1.ID() != 2 || ss2.ID() != 4 {
		t.Fatalf("unexpected server stream IDs: %d, %d", ss1.ID(), ss2.ID())
	}

	// Wait for background jittered PING/PONG to update EWMA RTT.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if cli.Stats().EWMARTT > 0 && srv.Stats().EWMARTT > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cStats := cli.Stats()
	if cStats.EWMARTT <= 0 {
		t.Fatalf("expected client EWMARTT > 0 from background heartbeat, got %v", cStats.EWMARTT)
	}
	if cStats.BytesSent == 0 || cStats.BytesRecv == 0 {
		t.Fatalf("expected non-zero byte counters, got %+v", cStats)
	}
	if cStats.ActiveStreams == 0 {
		t.Fatalf("expected active streams > 0")
	}
}

func TestHandshakeTimeout(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer sConn.Close()

	cli := NewClient(cConn, &Config{
		HandshakeTimeout: 80 * time.Millisecond,
		DisablePing:      true,
	})
	defer cli.Close()

	// Drain client's HELLO on server side without replying HELLO_ACK.
	go func() {
		_, _ = io.Copy(io.Discard, sConn)
	}()

	_, err := cli.Handshake(context.Background(), []byte("hello"))
	if !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("Handshake error = %v, want ErrHandshakeTimeout", err)
	}
}

func TestSlowConsumerNeverBlocksRecvLoop(t *testing.T) {
	cConn, sConn := newTCPPair(t)
	win := 64 * 1024

	cli := NewClient(cConn, &Config{InitialStreamWindow: win, DisablePing: true})
	defer cli.Close()
	srv := NewServer(sConn, &Config{InitialStreamWindow: win, DisablePing: true})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Stream A: server accepts and intentionally NEVER reads from it.
	streamA, err := cli.OpenStream(ctx)
	if err != nil {
		t.Fatalf("open stream A: %v", err)
	}
	srvStreamA, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept stream A: %v", err)
	}
	defer srvStreamA.Close()

	// Fill Stream A's entire 64 KiB receive window.
	fill := bytes.Repeat([]byte("A"), win)
	if _, err := streamA.Write(fill); err != nil {
		t.Fatalf("fill stream A: %v", err)
	}

	// Start a blocked writer on Stream A that tries to write beyond the window.
	blockedDone := make(chan error, 1)
	go func() {
		_ = streamA.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_, err := streamA.Write(bytes.Repeat([]byte("X"), 16*1024))
		blockedDone <- err
	}()

	// Give the blocked writer a moment to hit sendWindow == 0.
	time.Sleep(30 * time.Millisecond)

	// While Stream A is stalled, Stream B must transfer 512 KiB bidirectionally at full speed!
	streamB, err := cli.OpenStream(ctx)
	if err != nil {
		t.Fatalf("open stream B: %v", err)
	}
	srvStreamB, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept stream B: %v", err)
	}

	go func() {
		_, _ = io.Copy(srvStreamB, srvStreamB)
		_ = srvStreamB.CloseWrite()
	}()

	payload := make([]byte, 512*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand: %v", err)
	}
	wantHash := sha256.Sum256(payload)

	errCh := make(chan error, 1)
	go func() {
		_, err := streamB.Write(payload)
		if err == nil {
			err = streamB.CloseWrite()
		}
		errCh <- err
	}()

	gotB, err := io.ReadAll(streamB)
	if err != nil {
		t.Fatalf("read stream B: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("write stream B: %v", err)
	}
	if sha256.Sum256(gotB) != wantHash {
		t.Fatalf("stream B SHA-256 mismatch")
	}

	// PING/PONG latency must remain very low while Stream A is stalled.
	for i := 0; i < 5; i++ {
		rtt, err := cli.Ping(ctx)
		if err != nil {
			t.Fatalf("Ping %d failed: %v", i, err)
		}
		if rtt > 100*time.Millisecond {
			t.Fatalf("Ping %d RTT too high while Stream A stalled: %v", i, rtt)
		}
	}

	// Verify Stream A's blocked writer woke up cleanly on SetWriteDeadline.
	if err := <-blockedDone; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("blocked stream A write err = %v, want os.ErrDeadlineExceeded", err)
	}
}

func TestFlowControlOverflowKillsStreamOnly(t *testing.T) {
	rawPeer, srvConn := newTCPPair(t)
	win := 16 * 1024

	srv := NewServer(srvConn, &Config{
		InitialStreamWindow: win,
		DisablePing:         true,
	})
	defer srv.Close()

	// Server accepts Stream 1 (doesn't read) and Stream 3 (echoes).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Malicious peer opens Stream 1 and Stream 3.
	openPayload, _ := encodeOpenPayload(uint32(win), nil)
	if err := WriteFrame(rawPeer, Frame{
		Header:  Header{Type: FrameOpen, StreamID: 1, PayloadLen: uint16(len(openPayload))},
		Payload: openPayload,
	}); err != nil {
		t.Fatalf("write OPEN 1: %v", err)
	}
	if err := WriteFrame(rawPeer, Frame{
		Header:  Header{Type: FrameOpen, StreamID: 3, PayloadLen: uint16(len(openPayload))},
		Payload: openPayload,
	}); err != nil {
		t.Fatalf("write OPEN 3: %v", err)
	}

	st1, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept 1: %v", err)
	}
	st3, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept 3: %v", err)
	}
	go func() {
		_, _ = io.Copy(st3, st3)
		_ = st3.CloseWrite()
	}()

	// Malicious peer overflows Stream 1: sends 16 KiB + 4 KiB without WINDOW_UPDATE.
	if err := WriteFrame(rawPeer, Frame{
		Header:  Header{Type: FrameData, StreamID: 1, PayloadLen: uint16(win)},
		Payload: bytes.Repeat([]byte("M"), win),
	}); err != nil {
		t.Fatalf("write DATA 1a: %v", err)
	}
	if err := WriteFrame(rawPeer, Frame{
		Header:  Header{Type: FrameData, StreamID: 1, PayloadLen: 4096},
		Payload: bytes.Repeat([]byte("O"), 4096),
	}); err != nil {
		t.Fatalf("write DATA 1b (overflow): %v", err)
	}

	// Send PING and Stream 3 DATA right after the overflow.
	if err := WriteFrame(rawPeer, Frame{
		Header:  Header{Type: FramePing, StreamID: 0, PayloadLen: 4},
		Payload: []byte("ping"),
	}); err != nil {
		t.Fatalf("write PING: %v", err)
	}
	msg3 := []byte("stream-3-still-alive")
	if err := WriteFrame(rawPeer, Frame{
		Header:  Header{Type: FrameData, Flags: FlagFIN, StreamID: 3, PayloadLen: uint16(len(msg3))},
		Payload: msg3,
	}); err != nil {
		t.Fatalf("write DATA 3: %v", err)
	}

	// Read frames from server: must see RESET(1, ErrCodeFlowControl), PONG("ping"), and echoed DATA on Stream 3.
	var (
		gotReset1 bool
		gotPong   bool
		gotData3  bytes.Buffer
		gotFin3   bool
	)
	_ = rawPeer.SetReadDeadline(time.Now().Add(3 * time.Second))
	for !(gotReset1 && gotPong && gotFin3) {
		f, err := ReadFrame(rawPeer)
		if err != nil {
			t.Fatalf("ReadFrame: %v (reset1=%v pong=%v fin3=%v)", err, gotReset1, gotPong, gotFin3)
		}
		switch f.Header.Type {
		case FrameReset:
			if f.Header.StreamID == 1 {
				code, err := decodeUint32Payload(f.Payload)
				if err != nil || ErrorCode(code) != ErrCodeFlowControl {
					t.Fatalf("unexpected RESET on stream 1: code=%v err=%v", ErrorCode(code), err)
				}
				gotReset1 = true
			}
		case FramePong:
			if string(f.Payload) == "ping" {
				gotPong = true
			}
		case FrameData:
			if f.Header.StreamID == 3 {
				gotData3.Write(f.Payload)
				if f.Header.Flags&FlagFIN != 0 {
					gotFin3 = true
				}
			}
		}
	}

	if gotData3.String() != string(msg3) {
		t.Fatalf("stream 3 echoed %q, want %q", gotData3.String(), string(msg3))
	}

	// Server-side st1.Read must report ErrCodeFlowControl reset.
	var tmp [16]byte
	_, err = st1.Read(tmp[:])
	var resetErr *StreamResetError
	if !errors.As(err, &resetErr) || resetErr.Code != ErrCodeFlowControl {
		t.Fatalf("st1.Read err = %v, want StreamResetError(ErrCodeFlowControl)", err)
	}
}

type gatedConn struct {
	net.Conn
	gate     chan struct{}
	mu       sync.Mutex
	recorded []FrameType
}

func (g *gatedConn) Write(p []byte) (int, error) {
	<-g.gate
	if len(p) >= HeaderSize {
		g.mu.Lock()
		g.recorded = append(g.recorded, FrameType(p[0]))
		g.mu.Unlock()
	}
	return g.Conn.Write(p)
}

func TestControlFramePreemptsDataQueue(t *testing.T) {
	cConn, sConn := newTCPPair(t)
	gc := &gatedConn{
		Conn: cConn,
		gate: make(chan struct{}, 200),
	}

	cli := NewClient(gc, &Config{
		InitialStreamWindow: 1024 * 1024,
		WriteQueueSize:      64,
		DisablePing:         true,
	})
	defer cli.Close()
	srv := NewServer(sConn, &Config{
		InitialStreamWindow: 1024 * 1024,
		DisablePing:         true,
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Allow OPEN to go through.
	gc.gate <- struct{}{}
	st, err := cli.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	// Accept on server and discard reads.
	srvSt, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("AcceptStream: %v", err)
	}
	go func() { _, _ = io.Copy(io.Discard, srvSt) }()

	// Queue 20 DATA frames (640 KiB) while the underlying writer is paused (gate empty).
	// The first DATA frame is picked up by writeLoop and blocks on <-gc.gate;
	// the remaining 19 DATA frames sit in cli.dataQueue.
	dataDone := make(chan error, 1)
	go func() {
		_, err := st.Write(make([]byte, 20*MaxPayloadLen))
		dataDone <- err
	}()

	// Wait until dataQueue has multiple DATA frames queued.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cli.writeMu.Lock()
		n := cli.dataQueue.len()
		cli.writeMu.Unlock()
		if n >= 10 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Now enqueue high-priority control frames: PING, EDG2_OK, WINDOW_UPDATE.
	cli.enqueueControl(Frame{
		Header:  Header{Type: FramePing, StreamID: 0, PayloadLen: 2},
		Payload: []byte("hi"),
	})
	if err := st.SendControl(FrameEDG2OK, []byte("ok")); err != nil {
		t.Fatalf("SendControl(EDG2_OK): %v", err)
	}
	cli.enqueueControl(Frame{
		Header:  Header{Type: FrameWindowUpdate, StreamID: st.ID(), PayloadLen: 4},
		Payload: encodeUint32Payload(1024),
	})

	// Release the gate for all frames.
	for i := 0; i < 60; i++ {
		gc.gate <- struct{}{}
	}
	if err := <-dataDone; err != nil {
		t.Fatalf("st.Write: %v", err)
	}
	// Ensure writeLoop drains everything.
	if err := cli.flushWrites(ctx); err != nil {
		t.Fatalf("flushWrites: %v", err)
	}

	gc.mu.Lock()
	seq := append([]FrameType(nil), gc.recorded...)
	gc.mu.Unlock()

	// seq[0] = OPEN, seq[1] = first DATA already in flight when gate was closed.
	// The very next 3 frames MUST be PING, EDG2_OK, WINDOW_UPDATE ahead of the remaining 19 DATA frames!
	if len(seq) < 10 {
		t.Fatalf("too few frames recorded: %v", seq)
	}
	posPing, posEDG2, posWin, lastData := -1, -1, -1, -1
	for i, ft := range seq {
		switch ft {
		case FramePing:
			posPing = i
		case FrameEDG2OK:
			posEDG2 = i
		case FrameWindowUpdate:
			posWin = i
		case FrameData:
			lastData = i
		}
	}
	if posPing < 0 || posEDG2 < 0 || posWin < 0 {
		t.Fatalf("missing control frames in wire sequence: %v", seq)
	}
	if posPing >= lastData || posEDG2 >= lastData || posWin >= lastData {
		t.Fatalf("control frames did not preempt queued DATA frames: seq=%v", seq)
	}
	// Specifically, all three control frames must appear right after the 1 in-flight DATA frame (indices 2, 3, 4).
	if posPing > 4 || posEDG2 > 4 || posWin > 4 {
		t.Fatalf("expected control frames at indices 2..4, got ping=%d edg2=%d win=%d (seq=%v)", posPing, posEDG2, posWin, seq)
	}
}

func TestHalfCloseLongSSE(t *testing.T) {
	cConn, sConn := newTCPPair(t)
	cli := NewClient(cConn, &Config{DisablePing: true})
	defer cli.Close()
	srv := NewServer(sConn, &Config{DisablePing: true})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cs, err := cli.OpenStreamWithOptions(ctx, OpenOptions{
		Flags:    FlagEDG2,
		Metadata: []byte("POST /v1/chat/completions"),
	})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	ss, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("AcceptStream: %v", err)
	}
	if ss.Flags() != FlagEDG2 || string(ss.Metadata()) != "POST /v1/chat/completions" {
		t.Fatalf("unexpected stream flags/metadata: %x / %q", ss.Flags(), ss.Metadata())
	}

	const sseChunks = 25
	srvErrCh := make(chan error, 1)
	go func() {
		req, err := io.ReadAll(ss)
		if err != nil {
			srvErrCh <- fmt.Errorf("read req: %w", err)
			return
		}
		if string(req) != "hello-llm-request" {
			srvErrCh <- fmt.Errorf("unexpected req %q", req)
			return
		}
		// Client already closed its write side; server streams 25 SSE events over time.
		for i := 0; i < sseChunks; i++ {
			chunk := fmt.Sprintf("data: token-%02d\n\n", i)
			if _, err := ss.Write([]byte(chunk)); err != nil {
				srvErrCh <- fmt.Errorf("write sse %d: %w", i, err)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		srvErrCh <- ss.Close()
	}()

	if _, err := cs.Write([]byte("hello-llm-request")); err != nil {
		t.Fatalf("write req: %v", err)
	}
	if err := cs.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	// Further writes after CloseWrite must fail with ErrStreamWriteClosed.
	if _, err := cs.Write([]byte("after-fin")); !errors.Is(err, ErrStreamWriteClosed) {
		t.Fatalf("Write after CloseWrite = %v, want ErrStreamWriteClosed", err)
	}

	resp, err := io.ReadAll(cs)
	if err != nil {
		t.Fatalf("read SSE: %v", err)
	}
	if err := <-srvErrCh; err != nil {
		t.Fatalf("server error: %v", err)
	}

	var want bytes.Buffer
	for i := 0; i < sseChunks; i++ {
		fmt.Fprintf(&want, "data: token-%02d\n\n", i)
	}
	if !bytes.Equal(resp, want.Bytes()) {
		t.Fatalf("SSE response mismatch: got %d bytes, want %d bytes", len(resp), want.Len())
	}

	// Both sides must have removed the stream from active map.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Stats().ActiveStreams == 0 && srv.Stats().ActiveStreams == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if cli.Stats().ActiveStreams != 0 || srv.Stats().ActiveStreams != 0 {
		t.Fatalf("streams not cleaned up: cli=%d srv=%d", cli.Stats().ActiveStreams, srv.Stats().ActiveStreams)
	}
}

func TestStreamAndSessionControlFrames(t *testing.T) {
	cConn, sConn := newTCPPair(t)
	cli := NewClient(cConn, &Config{DisablePing: true})
	defer cli.Close()

	routeSyncCh := make(chan Frame, 1)
	srv := NewServer(sConn, &Config{
		DisablePing: true,
		OnControlFrame: func(f Frame) {
			if f.Header.Type == FrameRouteSync {
				routeSyncCh <- f
			}
		},
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Connection-level ROUTE_SYNC.
	if err := cli.SendControl(FrameRouteSync, []byte("gen=42,routes=2")); err != nil {
		t.Fatalf("SendControl(ROUTE_SYNC): %v", err)
	}
	select {
	case f := <-routeSyncCh:
		if string(f.Payload) != "gen=42,routes=2" {
			t.Fatalf("unexpected ROUTE_SYNC payload: %q", f.Payload)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for ROUTE_SYNC")
	}

	// Stream-level EDG2_MISSING -> REFRAME_DATA -> EDG2_OK alongside regular DATA.
	cs, err := cli.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	ss, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("AcceptStream: %v", err)
	}

	if _, err := cs.Write([]byte("edg2-body")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := srv.SendStreamControl(ss.ID(), FrameEDG2Missing, []byte("fp1,fp2")); err != nil {
		t.Fatalf("SendStreamControl(EDG2_MISSING): %v", err)
	}
	fMissing, err := cs.RecvControl(ctx)
	if err != nil {
		t.Fatalf("RecvControl(EDG2_MISSING): %v", err)
	}
	if fMissing.Header.Type != FrameEDG2Missing || string(fMissing.Payload) != "fp1,fp2" {
		t.Fatalf("unexpected missing frame: %+v", fMissing)
	}

	reframeCh := make(chan Frame, 1)
	ss.SetControlHandler(func(f Frame) {
		reframeCh <- f
	})
	if err := cs.SendControl(FrameReframeData, []byte("reframed-bytes")); err != nil {
		t.Fatalf("SendControl(REFRAME_DATA): %v", err)
	}
	select {
	case rf := <-reframeCh:
		if rf.Header.Type != FrameReframeData || string(rf.Payload) != "reframed-bytes" {
			t.Fatalf("unexpected reframe: %+v", rf)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for REFRAME_DATA")
	}

	if err := ss.SendControl(FrameEDG2OK, []byte("settled")); err != nil {
		t.Fatalf("SendControl(EDG2_OK): %v", err)
	}
	fOK, err := cs.RecvControl(ctx)
	if err != nil {
		t.Fatalf("RecvControl(EDG2_OK): %v", err)
	}
	if fOK.Header.Type != FrameEDG2OK || string(fOK.Payload) != "settled" {
		t.Fatalf("unexpected EDG2_OK: %+v", fOK)
	}

	// Verify regular stream data was not mixed with control frames.
	_ = cs.CloseWrite()
	body, err := io.ReadAll(ss)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(body) != "edg2-body" {
		t.Fatalf("unexpected stream data: %q", body)
	}
	_ = ss.Close()
}

func TestConcurrentDrainNoGoroutineLeak(t *testing.T) {
	// Stabilize goroutine baseline.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseG := runtime.NumGoroutine()

	cConn, sConn := newTCPPair(t)
	cli := NewClient(cConn, &Config{
		PingMinInterval: 50 * time.Millisecond,
		PingMaxInterval: 100 * time.Millisecond,
	})
	srv := NewServer(sConn, &Config{
		PingMinInterval: 50 * time.Millisecond,
		PingMaxInterval: 100 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Server accept loop echoes every accepted stream.
	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			st, err := srv.AcceptStream(ctx)
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(s *Stream) {
				defer srvWG.Done()
				_, _ = io.Copy(s, s)
				_ = s.CloseWrite()
			}(st)
		}
	}()

	// Open 4 in-flight streams.
	const numStreams = 4
	streams := make([]*Stream, numStreams)
	for i := 0; i < numStreams; i++ {
		st, err := cli.OpenStream(ctx)
		if err != nil {
			t.Fatalf("OpenStream %d: %v", i, err)
		}
		streams[i] = st
	}

	// Start concurrent traffic on all 4 streams.
	var trafficWG sync.WaitGroup
	trafficErrs := make(chan error, numStreams)
	for i, st := range streams {
		trafficWG.Add(1)
		go func(idx int, s *Stream) {
			defer trafficWG.Done()
			payload := bytes.Repeat([]byte{byte('a' + idx)}, 64*1024)
			want := sha256.Sum256(payload)
			var werr error
			doneW := make(chan struct{})
			go func() {
				defer close(doneW)
				for off := 0; off < len(payload); off += 8192 {
					if _, err := s.Write(payload[off : off+8192]); err != nil {
						werr = err
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
				werr = s.CloseWrite()
			}()
			got, rerr := io.ReadAll(s)
			<-doneW
			if werr != nil {
				trafficErrs <- fmt.Errorf("stream %d write: %w", idx, werr)
				return
			}
			if rerr != nil {
				trafficErrs <- fmt.Errorf("stream %d read: %w", idx, rerr)
				return
			}
			if sha256.Sum256(got) != want {
				trafficErrs <- fmt.Errorf("stream %d sha256 mismatch", idx)
			}
		}(i, st)
	}

	// Trigger Drain on client while in-flight streams are actively transferring.
	time.Sleep(15 * time.Millisecond)
	drainDone := make(chan error, 1)
	go func() {
		drainDone <- cli.Drain(ctx)
	}()

	// Wait briefly for Drain to mark session draining, then verify OpenStream fails immediately.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if cli.Stats().Draining {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if _, err := cli.OpenStream(ctx); !errors.Is(err, ErrSessionDraining) {
		t.Fatalf("OpenStream during Drain = %v, want ErrSessionDraining", err)
	}

	// Wait for all in-flight streams to complete cleanly.
	trafficWG.Wait()
	close(trafficErrs)
	for err := range trafficErrs {
		t.Fatalf("in-flight stream failed during Drain: %v", err)
	}

	if err := <-drainDone; err != nil {
		t.Fatalf("cli.Drain returned error: %v", err)
	}
	if !cli.Stats().Closed || cli.Stats().ActiveStreams != 0 {
		t.Fatalf("unexpected client stats after Drain: %+v", cli.Stats())
	}

	_ = srv.Close()
	srvWG.Wait()

	// Verify no goroutine leaks.
	leakDeadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(leakDeadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseG+1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if afterG := runtime.NumGoroutine(); afterG > baseG+2 {
		t.Fatalf("goroutine leak detected: before=%d after=%d", baseG, afterG)
	}
}

type maxFrameSizeInspector struct {
	net.Conn
	mu          sync.Mutex
	maxObserved uint16
	frameCount  int
}

func (m *maxFrameSizeInspector) Write(p []byte) (int, error) {
	if len(p) >= HeaderSize {
		h, err := DecodeHeader(p[:HeaderSize])
		if err == nil && h.Type == FrameData {
			m.mu.Lock()
			if h.PayloadLen > m.maxObserved {
				m.maxObserved = h.PayloadLen
			}
			m.frameCount++
			m.mu.Unlock()
		}
	}
	return m.Conn.Write(p)
}

func TestAutoFragmentationAnd64ConcurrentStreamsSHA256(t *testing.T) {
	// Part 1: Verify automatic <= 32 KiB fragmentation on a 150 KiB single Write.
	cConn1, sConn1 := newTCPPair(t)
	inspector := &maxFrameSizeInspector{Conn: cConn1}
	cli1 := NewClient(inspector, &Config{DisablePing: true})
	defer cli1.Close()
	srv1 := NewServer(sConn1, &Config{DisablePing: true})
	defer srv1.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cs1, err := cli1.OpenStream(ctx)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	ss1, err := srv1.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	big := make([]byte, 150*1024+123)
	_, _ = rand.Read(big)
	bigHash := sha256.Sum256(big)

	go func() {
		_, _ = cs1.Write(big)
		_ = cs1.CloseWrite()
	}()
	gotBig, err := io.ReadAll(ss1)
	if err != nil {
		t.Fatalf("read big: %v", err)
	}
	_ = ss1.Close()
	if sha256.Sum256(gotBig) != bigHash {
		t.Fatalf("big payload SHA-256 mismatch")
	}
	inspector.mu.Lock()
	maxObs := inspector.maxObserved
	fCount := inspector.frameCount
	inspector.mu.Unlock()
	if maxObs != MaxPayloadLen {
		t.Fatalf("max observed DATA frame = %d, want %d", maxObs, MaxPayloadLen)
	}
	if fCount < 5 {
		t.Fatalf("expected >= 5 fragmented DATA frames for 150KiB, got %d", fCount)
	}

	// Part 2: 64 concurrent streams bidirectional stress test with SHA-256 verification.
	cConn2, sConn2 := newTCPPair(t)
	cli2 := NewClient(cConn2, &Config{
		InitialStreamWindow: 128 * 1024, // force multiple WINDOW_UPDATE cycles per stream
		DisablePing:         true,
	})
	defer cli2.Close()
	srv2 := NewServer(sConn2, &Config{
		InitialStreamWindow: 128 * 1024,
		DisablePing:         true,
	})
	defer srv2.Close()

	const numStreams = 64
	const perStreamBytes = 192 * 1024 // 192 KiB > 128 KiB window -> exercises credit return

	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for i := 0; i < numStreams; i++ {
			st, err := srv2.AcceptStream(ctx)
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(s *Stream) {
				defer srvWG.Done()
				_, _ = io.Copy(s, s)
				_ = s.CloseWrite()
			}(st)
		}
	}()

	var cliWG sync.WaitGroup
	errCh := make(chan error, numStreams)
	for i := 0; i < numStreams; i++ {
		cliWG.Add(1)
		go func(idx int) {
			defer cliWG.Done()
			st, err := cli2.OpenStream(ctx)
			if err != nil {
				errCh <- fmt.Errorf("stream %d open: %w", idx, err)
				return
			}
			data := make([]byte, perStreamBytes)
			if _, err := rand.Read(data); err != nil {
				errCh <- fmt.Errorf("stream %d rand: %w", idx, err)
				return
			}
			want := sha256.Sum256(data)

			wErrCh := make(chan error, 1)
			go func() {
				_, err := st.Write(data)
				if err == nil {
					err = st.CloseWrite()
				}
				wErrCh <- err
			}()

			got, err := io.ReadAll(st)
			if err != nil {
				errCh <- fmt.Errorf("stream %d read: %w", idx, err)
				return
			}
			if wErr := <-wErrCh; wErr != nil {
				errCh <- fmt.Errorf("stream %d write: %w", idx, wErr)
				return
			}
			if sha256.Sum256(got) != want {
				errCh <- fmt.Errorf("stream %d SHA-256 mismatch (len=%d)", idx, len(got))
				return
			}
		}(i)
	}

	cliWG.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	srvWG.Wait()
}

// TestCloseAfterCloseWriteDoesNotPreemptQueuedData ensures calling Close()
// right after Write() + CloseWrite() while the peer's write side is still open
// (e.g. fast upstream response finishing before the peer's FIN arrives after
// EDG2_OK) does not emit a high-priority FrameReset that overtakes queued DATA.
func TestCloseAfterCloseWriteDoesNotPreemptQueuedData(t *testing.T) {
	cConn, sConn := newTCPPair(t)
	cli := NewClient(cConn, &Config{DisablePing: true})
	defer cli.Close()
	srv := NewServer(sConn, &Config{DisablePing: true})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = srv.Handshake(ctx, nil)
	}()
	if _, err := cli.Handshake(ctx, nil); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	wg.Wait()

	payload := bytes.Repeat([]byte("fast-upstream-response-payload-"), 1024)
	for i := 0; i < 32; i++ {
		stCli, err := cli.OpenStream(ctx)
		if err != nil {
			t.Fatalf("iter %d open: %v", i, err)
		}
		stSrv, err := srv.AcceptStream(ctx)
		if err != nil {
			t.Fatalf("iter %d accept: %v", i, err)
		}

		// Server replies immediately and calls CloseWrite() + Close() BEFORE
		// client has called CloseWrite().
		if err := stSrv.SendControl(FrameOpenAck, []byte(`{"status_code":200}`)); err != nil {
			t.Fatalf("iter %d send open_ack: %v", i, err)
		}
		if _, err := stSrv.Write(payload); err != nil {
			t.Fatalf("iter %d write: %v", i, err)
		}
		if err := stSrv.CloseWrite(); err != nil {
			t.Fatalf("iter %d close write: %v", i, err)
		}
		if err := stSrv.Close(); err != nil {
			t.Fatalf("iter %d close: %v", i, err)
		}

		f, err := stCli.RecvControl(ctx)
		if err != nil || f.Header.Type != FrameOpenAck {
			t.Fatalf("iter %d recv open_ack: frame=%v err=%v", i, f.Header.Type, err)
		}
		got, err := io.ReadAll(stCli)
		if err != nil {
			t.Fatalf("iter %d readall failed (preempted by RESET?): %v", i, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("iter %d payload mismatch: got %d want %d", i, len(got), len(payload))
		}
		if err := stCli.CloseWrite(); err != nil {
			t.Fatalf("iter %d cli close write: %v", i, err)
		}
		_ = stCli.Close()
	}
}

// TestCloseAfterCloseWriteWakesBlockedPeerWriteAndCleansStreams verifies P0-2:
// when a peer calls Write()+CloseWrite()+Close() while the remote side is
// blocked uploading > sendWindow (Scenario A), queued DATA+FIN is delivered
// intact, the tail FrameReset unblocks the remote Write(), ResetNotify() fires,
// and both sides reach ActiveStreams() == 0.
func TestCloseAfterCloseWriteWakesBlockedPeerWriteAndCleansStreams(t *testing.T) {
	cConn, sConn := newTCPPair(t)
	win := 32 * 1024
	cli := NewClient(cConn, &Config{InitialStreamWindow: win, DisablePing: true})
	defer cli.Close()
	srv := NewServer(sConn, &Config{InitialStreamWindow: win, DisablePing: true})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Scenario A: Client uploads > recvWindow, server returns early error + CloseWrite + Close.
	stCli, err := cli.OpenStream(ctx)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	stSrv, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept: %v", err)
	}

	// Client starts uploading 4x window without server reading it; this will block in Write.
	uploadDone := make(chan error, 1)
	go func() {
		_, err := stCli.Write(bytes.Repeat([]byte("U"), win*4))
		uploadDone <- err
	}()
	// Wait briefly so client fills sendWindow and blocks.
	time.Sleep(30 * time.Millisecond)

	respPayload := bytes.Repeat([]byte("401-unauthorized-body-"), 128)
	if err := stSrv.SendControl(FrameOpenAck, []byte(`{"status_code":401}`)); err != nil {
		t.Fatalf("send open_ack: %v", err)
	}
	if _, err := stSrv.Write(respPayload); err != nil {
		t.Fatalf("srv write: %v", err)
	}
	if err := stSrv.CloseWrite(); err != nil {
		t.Fatalf("srv closeWrite: %v", err)
	}
	if err := stSrv.Close(); err != nil {
		t.Fatalf("srv close: %v", err)
	}

	// Server ResetNotify must be closed.
	select {
	case <-stSrv.ResetNotify():
	case <-time.After(1 * time.Second):
		t.Fatalf("stSrv.ResetNotify() not closed after Close()")
	}

	// Client's blocked upload MUST wake up promptly with StreamResetError(ErrCodeCancel).
	select {
	case uErr := <-uploadDone:
		var resetErr *StreamResetError
		if !errors.As(uErr, &resetErr) || resetErr.Code != ErrCodeCancel {
			t.Fatalf("blocked upload err = %v, want StreamResetError(ErrCodeCancel)", uErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("client upload deadlocked instead of waking on tail RESET")
	}

	// Client ResetNotify must be closed.
	select {
	case <-stCli.ResetNotify():
	case <-time.After(1 * time.Second):
		t.Fatalf("stCli.ResetNotify() not closed after peer tail RESET")
	}

	// Client must still read the complete queued OPEN_ACK + DATA + EOF intact!
	f, err := stCli.RecvControl(ctx)
	if err != nil || f.Header.Type != FrameOpenAck {
		t.Fatalf("cli RecvControl: frame=%v err=%v", f.Header.Type, err)
	}
	got, err := io.ReadAll(stCli)
	if err != nil {
		t.Fatalf("cli ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, respPayload) {
		t.Fatalf("cli payload mismatch: got %d want %d", len(got), len(respPayload))
	}
	_ = stCli.Close()

	// Both sides must have 0 active streams.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Stats().ActiveStreams == 0 && srv.Stats().ActiveStreams == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if cli.Stats().ActiveStreams != 0 || srv.Stats().ActiveStreams != 0 {
		t.Fatalf("stream leak: cli=%d srv=%d", cli.Stats().ActiveStreams, srv.Stats().ActiveStreams)
	}

	// Scenario B: Client sends request + CloseWrite(), then cancels mid-SSE via Close().
	stCli2, err := cli.OpenStream(ctx)
	if err != nil {
		t.Fatalf("open2: %v", err)
	}
	stSrv2, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept2: %v", err)
	}
	if _, err := stCli2.Write([]byte("sse-req")); err != nil {
		t.Fatalf("write2: %v", err)
	}
	if err := stCli2.CloseWrite(); err != nil {
		t.Fatalf("closeWrite2: %v", err)
	}
	if _, err := io.ReadAll(stSrv2); err != nil {
		t.Fatalf("srv2 read req: %v", err)
	}

	// Server streams SSE continuously; client closes midway.
	sseDone := make(chan error, 1)
	go func() {
		chunk := bytes.Repeat([]byte("data: tok\n\n"), 512)
		for {
			if _, err := stSrv2.Write(chunk); err != nil {
				sseDone <- err
				return
			}
		}
	}()
	time.Sleep(20 * time.Millisecond)
	_ = stCli2.Close()

	select {
	case sErr := <-sseDone:
		var resetErr *StreamResetError
		if !errors.As(sErr, &resetErr) || resetErr.Code != ErrCodeCancel {
			t.Fatalf("srv2 SSE write err = %v, want StreamResetError(ErrCodeCancel)", sErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("server SSE writer did not wake up when client called Close() after CloseWrite()")
	}
	select {
	case <-stSrv2.ResetNotify():
	case <-time.After(1 * time.Second):
		t.Fatalf("stSrv2.ResetNotify() not closed on client SSE cancel")
	}
	_ = stSrv2.Close()

	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Stats().ActiveStreams == 0 && srv.Stats().ActiveStreams == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if cli.Stats().ActiveStreams != 0 || srv.Stats().ActiveStreams != 0 {
		t.Fatalf("stream leak after SSE cancel: cli=%d srv=%d", cli.Stats().ActiveStreams, srv.Stats().ActiveStreams)
	}
}

func TestRemoteDrainNotifyAndTwoPhaseDrain(t *testing.T) {
	cConn, sConn := newTCPPair(t)
	cli := NewClient(cConn, &Config{
		DisablePing:      true,
		DrainGracePeriod: 150 * time.Millisecond,
	})
	defer cli.Close()
	srv := NewServer(sConn, &Config{
		DisablePing:      true,
		DrainGracePeriod: 150 * time.Millisecond,
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Start draining server; server sends FrameDrain immediately.
	drainDone := make(chan error, 1)
	go func() {
		drainDone <- srv.Drain(ctx)
	}()

	// Client must receive RemoteDrainNotify() immediately.
	select {
	case <-cli.RemoteDrainNotify():
	case <-time.After(1 * time.Second):
		t.Fatalf("cli.RemoteDrainNotify() did not close after server Drain")
	}

	// Server's own OpenStream must be rejected immediately.
	if _, err := srv.OpenStream(ctx); !errors.Is(err, ErrSessionDraining) {
		t.Fatalf("srv.OpenStream during Drain = %v, want ErrSessionDraining", err)
	}

	// Simulate an in-flight FrameOpen arriving at server during DrainGracePeriod:
	// inject raw FrameOpen directly on client's wire before grace period expires.
	openPayload, _ := encodeOpenPayload(uint32(DefaultInitialStreamWindow), []byte("in-flight"))
	cli.enqueueControl(Frame{
		Header: Header{
			Type:       FrameOpen,
			StreamID:   1,
			PayloadLen: uint16(len(openPayload)),
		},
		Payload: openPayload,
	})

	// Server MUST accept the in-flight stream during the grace window!
	accepted, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("srv.AcceptStream during grace period failed: %v", err)
	}
	if string(accepted.Metadata()) != "in-flight" {
		t.Fatalf("unexpected metadata: %q", accepted.Metadata())
	}

	// Complete the in-flight stream cleanly so Drain can finish.
	_ = accepted.Reset(ErrCodeNoError)

	// After grace period ends, AcceptStream must return ErrSessionDraining or session close.
	if err := <-drainDone; err != nil {
		t.Fatalf("srv.Drain: %v", err)
	}
}

func TestControlQueueOverflowShutsDownSession(t *testing.T) {
	cConn, sConn := newTCPPair(t)
	gc := &gatedConn{
		Conn: cConn,
		gate: make(chan struct{}), // never released -> writeLoop blocks on first write
	}

	cli := NewClient(gc, &Config{
		DisablePing:        true,
		MaxControlQueueLen: 8,
	})
	defer cli.Close()
	srv := NewServer(sConn, &Config{DisablePing: true})
	defer srv.Close()

	// Push 1 frame to occupy writeLoop, then exceed MaxControlQueueLen.
	for i := 0; i < 20; i++ {
		cli.enqueueControl(Frame{
			Header:  Header{Type: FramePing, StreamID: 0, PayloadLen: 1},
			Payload: []byte{'x'},
		})
	}

	select {
	case <-cli.closedCh:
	case <-time.After(1 * time.Second):
		t.Fatalf("session did not shut down on ctrlQueue overflow")
	}
	if err := cli.closeErr(); !errors.Is(err, ErrQueueOverflow) {
		t.Fatalf("closeErr = %v, want ErrQueueOverflow", err)
	}
	// Release gate so gatedConn.Write unblocks cleanly for cli.Close().
	close(gc.gate)
}

func TestDispatchAndDataQueueOverflowShutDownSession(t *testing.T) {
	// Part 1: dispatchQueue overflow.
	cConn1, sConn1 := newTCPPair(t)
	blockCh := make(chan struct{})
	srv1 := NewServer(sConn1, &Config{
		DisablePing:         true,
		MaxDispatchQueueLen: 4,
		OnControlFrame: func(Frame) {
			<-blockCh
		},
	})
	defer func() {
		close(blockCh)
		_ = srv1.Close()
	}()
	cli1 := NewClient(cConn1, &Config{DisablePing: true})
	defer cli1.Close()

	for i := 0; i < 12; i++ {
		_ = cli1.SendControl(FrameRouteSync, []byte("sync"))
	}
	select {
	case <-srv1.closedCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("session did not shut down on dispatchQueue overflow")
	}
	if err := srv1.closeErr(); !errors.Is(err, ErrQueueOverflow) {
		t.Fatalf("dispatch overflow closeErr = %v, want ErrQueueOverflow", err)
	}

	// Part 2: enqueueDataForce MaxDataQueueBytes overflow.
	cConn2, sConn2 := newTCPPair(t)
	gc := &gatedConn{
		Conn: cConn2,
		gate: make(chan struct{}),
	}
	cli2 := NewClient(gc, &Config{
		DisablePing:       true,
		MaxDataQueueBytes: 256,
	})
	defer func() {
		close(gc.gate)
		_ = cli2.Close()
	}()
	srv2 := NewServer(sConn2, &Config{DisablePing: true})
	defer srv2.Close()

	for i := 0; i < 10; i++ {
		cli2.enqueueDataForce(Frame{
			Header:  Header{Type: FrameReframeData, StreamID: 1, PayloadLen: 100},
			Payload: make([]byte, 100),
		})
	}
	select {
	case <-cli2.closedCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("session did not shut down on dataQueue byte overflow")
	}
	if err := cli2.closeErr(); !errors.Is(err, ErrQueueOverflow) {
		t.Fatalf("dataQueue overflow closeErr = %v, want ErrQueueOverflow", err)
	}
}

func TestStreamControlBufOverflowResetsStreamOnly(t *testing.T) {
	cConn, sConn := newTCPPair(t)
	cli := NewClient(cConn, &Config{DisablePing: true})
	defer cli.Close()
	srv := NewServer(sConn, &Config{
		DisablePing:         true,
		MaxStreamControlBuf: 4,
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cs, err := cli.OpenStream(ctx)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	ss, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept: %v", err)
	}

	// Flood stream control frames without server reading RecvControl.
	for i := 0; i < 10; i++ {
		_ = cs.SendControl(FrameEDG2OK, []byte("ok"))
	}

	// Server stream must be reset with ErrCodeFlowControl.
	select {
	case <-ss.ResetNotify():
	case <-time.After(2 * time.Second):
		t.Fatalf("server stream was not reset on ctrlBuf overflow")
	}
	_, err = ss.RecvControl(ctx)
	var resetErr *StreamResetError
	if !errors.As(err, &resetErr) || resetErr.Code != ErrCodeFlowControl {
		t.Fatalf("ss.RecvControl err = %v, want StreamResetError(ErrCodeFlowControl)", err)
	}

	// Session itself must remain healthy!
	if _, err := cli.Ping(ctx); err != nil {
		t.Fatalf("session died after single stream ctrlBuf overflow: %v", err)
	}
}

func TestDeadStreamsDoNotExhaustAcceptBacklog(t *testing.T) {
	rawPeer, srvConn := newTCPPair(t)
	const backlog = 4
	srv := NewServer(srvConn, &Config{
		DisablePing:   true,
		AcceptBacklog: backlog,
	})
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	openPayload, _ := encodeOpenPayload(uint32(DefaultInitialStreamWindow), nil)
	// Open `backlog` streams and immediately RESET all of them without server calling AcceptStream.
	for i := 0; i < backlog; i++ {
		id := uint32(1 + i*2)
		if err := WriteFrame(rawPeer, Frame{
			Header:  Header{Type: FrameOpen, StreamID: id, PayloadLen: uint16(len(openPayload))},
			Payload: openPayload,
		}); err != nil {
			t.Fatalf("write OPEN %d: %v", id, err)
		}
		if err := WriteFrame(rawPeer, Frame{
			Header:  Header{Type: FrameReset, StreamID: id, PayloadLen: 4},
			Payload: encodeUint32Payload(uint32(ErrCodeCancel)),
		}); err != nil {
			t.Fatalf("write RESET %d: %v", id, err)
		}
	}

	// Send a PING barrier after RESET(7) and wait for PONG so we know srv.recvLoop
	// has processed all 4 OPEN + RESET pairs before we open the live stream.
	if err := WriteFrame(rawPeer, Frame{
		Header:  Header{Type: FramePing, StreamID: 0, PayloadLen: 4},
		Payload: []byte("sync"),
	}); err != nil {
		t.Fatalf("write PING barrier: %v", err)
	}
	_ = rawPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		f, err := ReadFrame(rawPeer)
		if err != nil {
			t.Fatalf("read PONG barrier: %v", err)
		}
		if f.Header.Type == FramePong && string(f.Payload) == "sync" {
			break
		}
	}
	if srv.Stats().ActiveStreams != 0 {
		t.Fatalf("expected 0 active streams after all RESETs, got %d", srv.Stats().ActiveStreams)
	}

	// Now open a live stream; dead streams must be compacted so it is NOT rejected.
	liveID := uint32(1 + backlog*2)
	liveOpen, _ := encodeOpenPayload(uint32(DefaultInitialStreamWindow), []byte("live"))
	if err := WriteFrame(rawPeer, Frame{
		Header:  Header{Type: FrameOpen, StreamID: liveID, PayloadLen: uint16(len(liveOpen))},
		Payload: liveOpen,
	}); err != nil {
		t.Fatalf("write live OPEN: %v", err)
	}

	st, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("AcceptStream failed: %v", err)
	}
	if st.ID() != liveID || string(st.Metadata()) != "live" {
		t.Fatalf("got stream id=%d meta=%q, want id=%d meta=live", st.ID(), st.Metadata(), liveID)
	}
	_ = st.Close()
}

func TestPongTimeoutShutsDownSession(t *testing.T) {
	cConn, sConn := newTCPPair(t)
	// Raw peer reads frames and never replies PONG.
	go func() {
		_, _ = io.Copy(io.Discard, sConn)
	}()

	cli := NewClient(cConn, &Config{
		PingMinInterval: 15 * time.Millisecond,
		PingMaxInterval: 20 * time.Millisecond,
		PongTimeout:     60 * time.Millisecond,
	})
	defer cli.Close()

	select {
	case <-cli.closedCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("session did not shut down after PongTimeout")
	}
	if err := cli.closeErr(); !errors.Is(err, ErrPingTimeout) {
		t.Fatalf("closeErr = %v, want ErrPingTimeout", err)
	}
}

func TestStreamIDParityAndWraparoundDrain(t *testing.T) {
	// Part 1: Parity check — server must reject even StreamID from client with ErrCodeProtocol.
	rawPeer, srvConn := newTCPPair(t)
	srv := NewServer(srvConn, &Config{DisablePing: true})
	defer srv.Close()

	openPayload, _ := encodeOpenPayload(uint32(DefaultInitialStreamWindow), nil)
	if err := WriteFrame(rawPeer, Frame{
		Header:  Header{Type: FrameOpen, StreamID: 2, PayloadLen: uint16(len(openPayload))},
		Payload: openPayload,
	}); err != nil {
		t.Fatalf("write even OPEN to server: %v", err)
	}

	_ = rawPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	f, err := ReadFrame(rawPeer)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if f.Header.Type != FrameReset || f.Header.StreamID != 2 {
		t.Fatalf("expected FrameReset(stream=2), got %+v", f.Header)
	}
	code, err := decodeUint32Payload(f.Payload)
	if err != nil || ErrorCode(code) != ErrCodeProtocol {
		t.Fatalf("expected ErrCodeProtocol, got %v (err=%v)", ErrorCode(code), err)
	}
	if srv.Stats().ActiveStreams != 0 {
		t.Fatalf("expected 0 active streams after invalid parity OPEN, got %d", srv.Stats().ActiveStreams)
	}

	// Part 2: Parity check — client must reject odd StreamID from server with ErrCodeProtocol.
	rawSrv, cliConn := newTCPPair(t)
	cli := NewClient(cliConn, &Config{DisablePing: true})
	defer cli.Close()

	if err := WriteFrame(rawSrv, Frame{
		Header:  Header{Type: FrameOpen, StreamID: 3, PayloadLen: uint16(len(openPayload))},
		Payload: openPayload,
	}); err != nil {
		t.Fatalf("write odd OPEN to client: %v", err)
	}
	_ = rawSrv.SetReadDeadline(time.Now().Add(2 * time.Second))
	f2, err := ReadFrame(rawSrv)
	if err != nil {
		t.Fatalf("ReadFrame 2: %v", err)
	}
	if f2.Header.Type != FrameReset || f2.Header.StreamID != 3 {
		t.Fatalf("expected FrameReset(stream=3), got %+v", f2.Header)
	}
	code2, err := decodeUint32Payload(f2.Payload)
	if err != nil || ErrorCode(code2) != ErrCodeProtocol {
		t.Fatalf("expected ErrCodeProtocol, got %v (err=%v)", ErrorCode(code2), err)
	}

	// Part 3: Wraparound protection — nextStreamID >= 0xFFFFFFFC returns ErrSessionDraining and triggers Drain.
	cConn3, sConn3 := newTCPPair(t)
	cli3 := NewClient(cConn3, &Config{
		DisablePing:      true,
		DrainGracePeriod: -1, // 0ms for fast test completion
	})
	defer cli3.Close()
	srv3 := NewServer(sConn3, &Config{DisablePing: true})
	defer srv3.Close()

	cli3.mu.Lock()
	cli3.nextStreamID = 0xFFFFFFFD
	cli3.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := cli3.OpenStream(ctx); !errors.Is(err, ErrSessionDraining) {
		t.Fatalf("OpenStream near wraparound = %v, want ErrSessionDraining", err)
	}

	select {
	case <-srv3.RemoteDrainNotify():
	case <-time.After(2 * time.Second):
		t.Fatalf("srv3 did not receive FrameDrain on client StreamID wraparound")
	}
}

func TestDrainRejectOpenSendsRefusedStreamAndDefaultGrace2s(t *testing.T) {
	if DefaultDrainGracePeriod != 2*time.Second {
		t.Fatalf("DefaultDrainGracePeriod = %v, want 2s", DefaultDrainGracePeriod)
	}

	cConn, sConn := newTCPPair(t)
	cli := NewClient(cConn, &Config{DisablePing: true})
	defer cli.Close()
	srv := NewServer(sConn, &Config{
		DisablePing:      true,
		DrainGracePeriod: 30 * time.Millisecond,
	})
	defer srv.Close()

	// Keep one active stream open so srv.Drain stays in phase 2 (localDrainRejectOpen=true)
	// after the grace period expires, rather than closing immediately.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stKeep, err := cli.OpenStream(ctx)
	if err != nil {
		t.Fatalf("cli.OpenStream keepalive: %v", err)
	}
	srvKeep, err := srv.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("srv.AcceptStream keepalive: %v", err)
	}

	drainDone := make(chan error, 1)
	go func() {
		drainDone <- srv.Drain(ctx)
	}()

	// Wait until srv's DrainGracePeriod expires and localDrainRejectOpen becomes true.
	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.mu.Lock()
		rej := srv.localDrainRejectOpen
		srv.mu.Unlock()
		if rej {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for srv.localDrainRejectOpen")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Simulate an in-flight FrameOpen arriving at srv after grace period expired:
	// inject raw FrameOpen + register a local stream on cli to observe FrameReset.
	inFlightID := uint32(3)
	inFlightSt := newStream(cli, inFlightID, 0, nil, DefaultInitialStreamWindow, DefaultInitialStreamWindow)
	cli.mu.Lock()
	cli.streams[inFlightID] = inFlightSt
	cli.mu.Unlock()

	openPayload, _ := encodeOpenPayload(uint32(DefaultInitialStreamWindow), []byte("late-open"))
	cli.enqueueControl(Frame{
		Header: Header{
			Type:       FrameOpen,
			StreamID:   inFlightID,
			PayloadLen: uint16(len(openPayload)),
		},
		Payload: openPayload,
	})

	_, rerr := inFlightSt.RecvControl(ctx)
	var resetErr *StreamResetError
	if !errors.As(rerr, &resetErr) || resetErr.Code != ErrCodeRefusedStream {
		t.Fatalf("late FrameOpen reset err = %v, want StreamResetError(ErrCodeRefusedStream)", rerr)
	}

	_ = stKeep.Reset(ErrCodeNoError)
	_ = srvKeep.Reset(ErrCodeNoError)
	if err := <-drainDone; err != nil {
		t.Fatalf("srv.Drain: %v", err)
	}
}
