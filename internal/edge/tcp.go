package edge

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
)

const tcpConnectAckTimeout = 15 * time.Second

type tcpListenerEntry struct {
	name string
	ln   net.Listener
}

func (e *Engine) trackTCPConn(c net.Conn) {
	e.tcpConnsMu.Lock()
	e.activeTCPConns[c] = struct{}{}
	e.tcpConnsMu.Unlock()
}

func (e *Engine) untrackTCPConn(c net.Conn) {
	e.tcpConnsMu.Lock()
	delete(e.activeTCPConns, c)
	e.tcpConnsMu.Unlock()
}

func (e *Engine) closeActiveTCPConns() {
	e.tcpConnsMu.Lock()
	conns := make([]net.Conn, 0, len(e.activeTCPConns))
	for c := range e.activeTCPConns {
		conns = append(conns, c)
	}
	e.tcpConnsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (e *Engine) serveTCPListener(ctx context.Context, entry tcpListenerEntry) {
	defer e.bgWG.Done()
	for {
		conn, err := entry.ln.Accept()
		if err != nil {
			if e.draining.Load() || e.closed.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			e.cfg.Logger.Warn("edge: tcp accept error", "tcp_route", entry.name, "err", err)
			timer := time.NewTimer(10 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return
			}
			continue
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(30 * time.Second)
		}
		e.tcpWG.Add(1)
		go e.handleTCPConn(ctx, entry.name, conn)
	}
}

func (e *Engine) handleTCPConn(ctx context.Context, routeName string, clientConn net.Conn) {
	defer e.tcpWG.Done()
	e.trackTCPConn(clientConn)
	defer func() {
		e.untrackTCPConn(clientConn)
		_ = clientConn.Close()
	}()

	binding, ok := e.registry.LookupTCP(routeName)
	if !ok {
		return
	}

	metaBytes, err := edgeproto.EncodeStreamOpenMeta(edgeproto.StreamOpenMeta{
		Mode:     edgeproto.StreamModeTCP,
		Host:     routeName,
		RouteGen: binding.Gen,
	})
	if err != nil {
		e.cfg.Logger.Warn("edge: encode tcp stream open meta failed", "tcp_route", routeName, "err", err)
		return
	}

	openOpts := edgemux.OpenOptions{
		InitialWindow: edgeproto.DefaultRecvWindowKiB * 1024,
		Metadata:      metaBytes,
	}

	stream, carrier, err := e.openTCPStreamWithAck(ctx, binding.NodeID, routeName, openOpts)
	if err != nil {
		return
	}
	defer func() {
		_ = stream.Close()
	}()

	if ns, ok := e.GetNodeState(binding.NodeID); ok {
		ns.tcpConnections.Add(1)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Stream
	go func() {
		defer wg.Done()
		_, copyErr := io.Copy(stream, clientConn)
		if copyErr != nil {
			_ = stream.Reset(edgemux.ErrCodeCancel)
			_ = clientConn.Close()
			return
		}
		_ = stream.CloseWrite()
	}()

	// Stream -> Client
	go func() {
		defer wg.Done()
		_, copyErr := io.Copy(clientConn, stream)
		if copyErr != nil {
			_ = stream.Reset(edgemux.ErrCodeCancel)
			_ = clientConn.Close()
			return
		}
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = clientConn.Close()
		}
	}()

	bridgeDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(bridgeDone)
	}()

	select {
	case <-bridgeDone:
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = stream.Reset(edgemux.ErrCodeCancel)
		<-bridgeDone
	}
	_ = carrier
}

func (e *Engine) openTCPStreamWithAck(
	ctx context.Context,
	nodeID, routeName string,
	openOpts edgemux.OpenOptions,
) (*edgemux.Stream, *edgeproto.Carrier, error) {
	poolLen := len(e.pool.List(nodeID))
	maxAttempts := max(poolLen, 4)
	exclude := make(map[string]struct{}, maxAttempts)

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		openAt := time.Now()
		ackCtx, ackCancel := context.WithTimeout(ctx, tcpConnectAckTimeout)
		stream, activeCarrier, err := e.openStreamWithFailoverExcluding(ackCtx, nodeID, nil, "", openOpts, exclude)
		if err != nil {
			ackCancel()
			if activeCarrier != nil && !isCarrierDrainOrCloseErr(err) && ctx.Err() == nil {
				e.pool.RecordError(nodeID, activeCarrier.CarrierID)
			}
			e.cfg.Logger.Warn("edge: tcp open stream failed", "tcp_route", routeName, "node_id", nodeID, "err", err)
			return nil, nil, err
		}

		ackErr := readTCPConnectAck(ackCtx, stream)
		ackCancel()
		if ackErr == nil {
			if activeCarrier != nil {
				if ewma := activeCarrier.Session.Stats().EWMARTT; ewma > 0 {
					e.pool.RecordRTT(nodeID, activeCarrier.CarrierID, ewma)
				} else {
					e.pool.RecordRTT(nodeID, activeCarrier.CarrierID, time.Since(openAt))
				}
			}
			return stream, activeCarrier, nil
		}

		lastErr = ackErr
		_ = stream.Close()

		if isRefusedOrDraining(ackErr, activeCarrier) && ctx.Err() == nil {
			if activeCarrier != nil {
				activeCarrier.SetDraining(true)
				exclude[activeCarrier.CarrierID] = struct{}{}
			}
			continue
		}

		e.cfg.Logger.Warn("edge: tcp connect ack failed", "tcp_route", routeName, "node_id", nodeID, "err", ackErr)
		return nil, nil, ackErr
	}

	if lastErr != nil {
		return nil, nil, lastErr
	}
	return nil, nil, edgeproto.ErrNoHealthyCarrier
}

func readTCPConnectAck(ctx context.Context, stream *edgemux.Stream) error {
	var ack [1]byte
	for {
		n, err := stream.ReadContext(ctx, ack[:])
		if n == 1 {
			if ack[0] != 0x00 {
				_ = stream.Reset(edgemux.ErrCodeProtocol)
				return errors.New("edge: invalid tcp connect ack byte")
			}
			return nil
		}
		if err != nil {
			return err
		}
	}
}
