package lan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/zji996/edgefabric/internal/hotreload"
)

const (
	handoffMagic       = "E2HO"
	handoffVersionV1   = byte(1)
	handoffVersion     = byte(2)
	handoffAckCommit   = byte(0x01)
	handoffAckReleased = byte(0x02)
	maxHandoffEpochLen = 256
	handoffCommitWait  = 30 * time.Second
)

// HandoffSession represents an in-progress L3b cache handoff from an old LAN
// instance to this new LAN instance (§5.4).
//
// After ImportFromPeer succeeds, the caller should establish its own Carriers
// (Make-Before-Break) and then invoke CommitAndDrainPeer to instruct the old
// instance to release its local sockets, call ReleaseAll(), and EnterDrain().
// If startup fails, call Abort() so the old instance remains untouched.
type HandoffSession struct {
	BaseEpoch   string
	InstanceGen uint64
	RouteGen    uint64
	ChunkCount  int
	ChunkBytes  int64

	conn      net.Conn
	closeOnce sync.Once
}

// CommitAndDrainPeer sends the commit confirmation to the old LAN instance,
// waits for it to acknowledge immediate cache release (ReleaseAll) and drain
// entry, and closes the handoff UDS connection.
func (h *HandoffSession) CommitAndDrainPeer() error {
	if h == nil || h.conn == nil {
		return nil
	}
	var retErr error
	h.closeOnce.Do(func() {
		defer h.conn.Close()
		_ = h.conn.SetDeadline(time.Now().Add(handoffCommitWait))
		if _, err := h.conn.Write([]byte{handoffAckCommit}); err != nil {
			retErr = fmt.Errorf("lan: write handoff commit ack: %w", err)
			return
		}
		var resp [1]byte
		if _, err := io.ReadFull(h.conn, resp[:]); err != nil {
			retErr = fmt.Errorf("lan: read handoff release confirmation: %w", err)
			return
		}
		if resp[0] != handoffAckReleased {
			retErr = fmt.Errorf("lan: unexpected handoff release confirmation 0x%02x", resp[0])
			return
		}
	})
	return retErr
}

// Abort closes the handoff connection without committing, leaving the old LAN
// instance alive and serving.
func (h *HandoffSession) Abort() error {
	if h == nil || h.conn == nil {
		return nil
	}
	var retErr error
	h.closeOnce.Do(func() {
		retErr = h.conn.Close()
	})
	return retErr
}

func (e *Engine) startHandoffListener() error {
	ln, err := hotreload.ListenPeerCredUnix(e.cfg.HandoffSocketPath, 0o600)
	if err != nil {
		return fmt.Errorf("lan: listen handoff socket: %w", err)
	}
	e.stateMu.Lock()
	e.handoffLn = ln
	e.stateMu.Unlock()

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			conn, _, err := ln.AcceptVerified()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || e.isDraining() || e.ctx.Err() != nil {
					return
				}
				// Rejected peer (e.g. ErrPeerUIDMismatch) or transient error: keep listening.
				e.cfg.Logger.Warn("lan handoff accept rejected", "err", err)
				continue
			}
			e.wg.Add(1)
			go func(c *net.UnixConn) {
				defer e.wg.Done()
				e.serveHandoffConn(c)
			}(conn)
		}
	}()
	return nil
}

func (e *Engine) serveHandoffConn(conn *net.UnixConn) {
	defer conn.Close()

	// Guard against concurrent re-entrant handoff sessions.
	if !e.handoffInProgress.CompareAndSwap(false, true) {
		e.cfg.Logger.Warn("lan handoff rejected: another handoff is already in progress")
		return
	}
	committed := false
	defer func() {
		if !committed {
			e.handoffInProgress.Store(false)
		}
	}()

	ep, gen := e.identity()
	routeGen, _ := e.routes.SnapshotMeta()
	if err := writeHandoffHeader(conn, ep, gen, routeGen); err != nil {
		e.cfg.Logger.Warn("lan handoff write header failed", "err", err)
		return
	}

	if _, _, err := e.decoder.ExportCacheStream(conn); err != nil {
		e.cfg.Logger.Warn("lan handoff export cache stream failed", "err", err)
		return
	}

	// Wait for the replacement instance to finish importing and establish its
	// own Carriers before releasing sockets/cache and entering Drain (Make-Before-Break).
	_ = conn.SetReadDeadline(time.Now().Add(handoffCommitWait))
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		e.cfg.Logger.Warn("lan handoff peer did not commit", "err", err)
		return
	}
	if ack[0] != handoffAckCommit {
		e.cfg.Logger.Warn("lan handoff unexpected commit byte", "byte", ack[0])
		return
	}

	committed = true

	// Mark draining, release handoff_sock & relocate admin_sock BEFORE sending
	// handoffAckReleased so the replacement process can bind the exact same
	// socket paths immediately with zero conflict (P0-4).
	e.stateMu.Lock()
	e.draining = true
	handoffLn := e.handoffLn
	adminMgr := e.adminMgr
	e.stateMu.Unlock()
	e.drainOnce.Do(func() {
		close(e.drainCh)
	})
	if handoffLn != nil {
		_ = handoffLn.Close()
	}
	if adminMgr != nil {
		_, _ = adminMgr.MoveToDrainPath()
	}

	// Immediately drop the 4 GiB chunk/recipe LRU before acknowledging the
	// replacement instance, compressing the 2x RAM peak (§5.4).
	e.decoder.ReleaseAll()

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte{handoffAckReleased})
	_ = conn.Close()

	// Drain all Carriers asynchronously so in-flight long SSE streams complete cleanly.
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		drainCtx, cancel := context.WithTimeout(context.Background(), e.cfg.DrainTimeout)
		defer cancel()
		_ = e.EnterDrain(drainCtx)
	}()
}

// ImportFromPeer connects to an existing LAN instance's SO_PEERCRED handoff
// Unix socket, streams its chunks & recipes directly into this engine's
// DecoderState without touching disk, and inherits (BaseEpoch, oldGen+1, oldRouteGen).
func (e *Engine) ImportFromPeer(ctx context.Context, oldHandoffSockPath string) (*HandoffSession, error) {
	if oldHandoffSockPath == "" {
		return nil, fmt.Errorf("%w: empty handoff socket path", ErrInvalidConfig)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", oldHandoffSockPath)
	if err != nil {
		return nil, fmt.Errorf("lan: dial handoff socket %q: %w", oldHandoffSockPath, err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	baseEpoch, oldGen, oldRouteGen, err := readHandoffHeader(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("lan: read handoff header: %w", err)
	}

	count, totalBytes, err := e.decoder.ImportCacheStream(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("lan: import cache stream: %w", err)
	}

	_ = conn.SetDeadline(time.Time{})
	newGen := oldGen + 1
	e.setIdentity(baseEpoch, newGen)
	e.routes.InheritGen(oldRouteGen)

	return &HandoffSession{
		BaseEpoch:   baseEpoch,
		InstanceGen: newGen,
		RouteGen:    oldRouteGen,
		ChunkCount:  count,
		ChunkBytes:  totalBytes,
		conn:        conn,
	}, nil
}

func writeHandoffHeader(w io.Writer, baseEpoch string, instanceGen, routeGen uint64) error {
	if len(baseEpoch) > maxHandoffEpochLen {
		return fmt.Errorf("base_epoch too long (%d)", len(baseEpoch))
	}
	buf := make([]byte, 4+1+2+len(baseEpoch)+8+8)
	copy(buf[0:4], handoffMagic)
	buf[4] = handoffVersion
	binary.BigEndian.PutUint16(buf[5:7], uint16(len(baseEpoch)))
	copy(buf[7:7+len(baseEpoch)], baseEpoch)
	binary.BigEndian.PutUint64(buf[7+len(baseEpoch):15+len(baseEpoch)], instanceGen)
	binary.BigEndian.PutUint64(buf[15+len(baseEpoch):], routeGen)
	_, err := w.Write(buf)
	return err
}

func readHandoffHeader(r io.Reader) (baseEpoch string, instanceGen, routeGen uint64, err error) {
	var prefix [7]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return "", 0, 0, err
	}
	if string(prefix[0:4]) != handoffMagic {
		return "", 0, 0, fmt.Errorf("bad handoff magic %q", string(prefix[0:4]))
	}
	ver := prefix[4]
	if ver != handoffVersion && ver != handoffVersionV1 {
		return "", 0, 0, fmt.Errorf("unsupported handoff version %d", ver)
	}
	epLen := int(binary.BigEndian.Uint16(prefix[5:7]))
	if epLen == 0 || epLen > maxHandoffEpochLen {
		return "", 0, 0, fmt.Errorf("invalid base_epoch length %d", epLen)
	}
	tailLen := 8
	if ver == handoffVersion {
		tailLen = 16
	}
	rest := make([]byte, epLen+tailLen)
	if _, err := io.ReadFull(r, rest); err != nil {
		return "", 0, 0, err
	}
	baseEpoch = string(rest[:epLen])
	instanceGen = binary.BigEndian.Uint64(rest[epLen : epLen+8])
	if ver == handoffVersion {
		routeGen = binary.BigEndian.Uint64(rest[epLen+8:])
	}
	return baseEpoch, instanceGen, routeGen, nil
}
