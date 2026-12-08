package hotreload

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
)

// AdminSocketManager manages a non-inherited admin Unix domain socket
// (e.g. admin.sock) with atomic takeover on startup and safe relocation to
// edge-admin.<pid>.sock during graceful drain.
//
// admin.sock is never shared via FD inheritance; instead, a newly started
// replacement process atomically replaces admin.sock via os.Rename, while the
// draining process moves its admin endpoint to edge-admin.<pid>.sock and
// ensures shutdown never unlinks the new process's admin.sock.
type AdminSocketManager struct {
	path string
	perm os.FileMode

	mu        sync.Mutex
	origLn    *net.UnixListener
	origID    fileIdentity
	drainLn   *net.UnixListener
	drainPath string
	drainID   fileIdentity
	inDrain   bool
	closed    bool

	acceptCh chan net.Conn
	doneCh   chan struct{}
	wg       sync.WaitGroup
	listener *adminListener
}

// NewAdminSocketManager binds a fresh Unix domain socket via temporary sibling
// file and atomically replaces path via os.Rename. The underlying
// *net.UnixListener always has SetUnlinkOnClose(false) set.
func NewAdminSocketManager(path string, perm os.FileMode) (*AdminSocketManager, error) {
	ul, err := listenUnixAtomic(path, perm, true)
	if err != nil {
		return nil, err
	}
	id, err := statFileIdentity(path)
	if err != nil {
		_ = ul.Close()
		return nil, fmt.Errorf("hotreload: stat admin socket %q: %w", path, err)
	}

	m := &AdminSocketManager{
		path:     path,
		perm:     perm,
		origLn:   ul,
		origID:   id,
		acceptCh: make(chan net.Conn),
		doneCh:   make(chan struct{}),
	}
	m.listener = &adminListener{mgr: m}
	m.startAcceptLoop(ul)
	return m, nil
}

// Listener returns a net.Listener that delivers connections accepted on
// admin.sock and, after MoveToDrainPath, on edge-admin.<pid>.sock seamlessly.
func (m *AdminSocketManager) Listener() net.Listener {
	return m.listener
}

// Path returns the primary admin socket path (e.g. .../admin.sock).
func (m *AdminSocketManager) Path() string {
	return m.path
}

// DrainPath returns the drain socket path if MoveToDrainPath has been called,
// or an empty string otherwise.
func (m *AdminSocketManager) DrainPath() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.drainPath
}

// MoveToDrainPath binds or retains this process's admin endpoint at
// edge-admin.<pid>.sock in the same directory as admin.sock.
//
// If admin.sock still points to this manager's original socket inode, a hard
// link is created at edge-admin.<pid>.sock so the existing listener continues
// serving without interruption until the new process atomically replaces
// admin.sock. If the new process has already replaced admin.sock, a new
// listener is bound at edge-admin.<pid>.sock and seamlessly attached to
// Listener().
//
// Once MoveToDrainPath is called, Close will clean up edge-admin.<pid>.sock
// and will never remove admin.sock.
func (m *AdminSocketManager) MoveToDrainPath() (string, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return "", ErrManagerClosed
	}
	if m.inDrain {
		dp := m.drainPath
		m.mu.Unlock()
		return dp, nil
	}

	dir := filepath.Dir(m.path)
	drainPath := filepath.Join(dir, fmt.Sprintf("edge-admin.%d.sock", os.Getpid()))

	// Fast path: if admin.sock still has our original inode, link it to drainPath
	// so the existing listener serves drainPath directly.
	if curID, err := statFileIdentity(m.path); err == nil && curID == m.origID {
		_ = os.Remove(drainPath)
		if linkErr := os.Link(m.path, drainPath); linkErr == nil {
			m.inDrain = true
			m.drainPath = drainPath
			m.drainID = m.origID
			m.mu.Unlock()
			return drainPath, nil
		}
	}

	// Fallback / post-takeover path: admin.sock was already replaced by the new
	// process (or os.Link is unsupported), so bind a dedicated drain listener at
	// edge-admin.<pid>.sock and feed it into our Listener().
	perm := m.perm
	origLn := m.origLn
	m.mu.Unlock()

	drainLn, err := listenUnixAtomic(drainPath, perm, true)
	if err != nil {
		return "", fmt.Errorf("hotreload: bind drain admin socket %q: %w", drainPath, err)
	}
	drainID, err := statFileIdentity(drainPath)
	if err != nil {
		_ = drainLn.Close()
		_ = os.Remove(drainPath)
		return "", fmt.Errorf("hotreload: stat drain admin socket %q: %w", drainPath, err)
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = drainLn.Close()
		removeIfIdentityMatches(drainPath, drainID)
		return "", ErrManagerClosed
	}
	if m.inDrain {
		dp := m.drainPath
		m.mu.Unlock()
		_ = drainLn.Close()
		return dp, nil
	}
	m.inDrain = true
	m.drainLn = drainLn
	m.drainPath = drainPath
	m.drainID = drainID
	m.startAcceptLoop(drainLn)
	m.mu.Unlock()

	// Close the superseded original listener (SetUnlinkOnClose(false) is set,
	// so admin.sock is untouched).
	if origLn != nil {
		_ = origLn.Close()
	}

	return drainPath, nil
}

// Close stops accepting connections and removes only the socket file still
// owned by this manager:
//   - If MoveToDrainPath was called, only edge-admin.<pid>.sock is removed
//     (and only if its inode still matches); admin.sock is never touched.
//   - Otherwise, admin.sock is removed only if its inode still matches the
//     socket created by this manager.
func (m *AdminSocketManager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	close(m.doneCh)
	origLn := m.origLn
	drainLn := m.drainLn
	inDrain := m.inDrain
	drainPath := m.drainPath
	drainID := m.drainID
	origID := m.origID
	m.mu.Unlock()

	var firstErr error
	if origLn != nil {
		if err := origLn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	if drainLn != nil {
		if err := drainLn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}

	m.wg.Wait()

	if inDrain {
		if drainPath != "" {
			removeIfIdentityMatches(drainPath, drainID)
		}
	} else {
		removeIfIdentityMatches(m.path, origID)
	}

	return firstErr
}

func (m *AdminSocketManager) startAcceptLoop(ln *net.UnixListener) {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case m.acceptCh <- conn:
			case <-m.doneCh:
				_ = conn.Close()
				return
			}
		}
	}()
}

func removeIfIdentityMatches(path string, expected fileIdentity) {
	curID, err := statFileIdentity(path)
	if err != nil {
		return
	}
	if curID == expected {
		_ = os.Remove(path)
	}
}

type adminListener struct {
	mgr *AdminSocketManager
}

func (l *adminListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.mgr.acceptCh:
		return conn, nil
	case <-l.mgr.doneCh:
		return nil, net.ErrClosed
	}
}

func (l *adminListener) Close() error {
	return l.mgr.Close()
}

func (l *adminListener) Addr() net.Addr {
	l.mgr.mu.Lock()
	path := l.mgr.path
	if l.mgr.inDrain && l.mgr.drainPath != "" {
		path = l.mgr.drainPath
	}
	l.mgr.mu.Unlock()
	return &net.UnixAddr{Name: path, Net: "unix"}
}
