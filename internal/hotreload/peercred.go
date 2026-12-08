package hotreload

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
)

var (
	// ErrPeerUIDMismatch is returned when a Unix domain socket peer's effective
	// UID does not match the expected UID.
	ErrPeerUIDMismatch = errors.New("hotreload: peer UID mismatch")
	// ErrPeerCredUnsupported is returned on platforms without SO_PEERCRED support.
	ErrPeerCredUnsupported = errors.New("hotreload: SO_PEERCRED is only supported on linux")
)

// PeerCred holds the credentials of the remote peer connected to a Unix domain socket.
type PeerCred struct {
	PID int32
	UID uint32
	GID uint32
}

// PeerCredListener wraps a *net.UnixListener and enforces same-UID SO_PEERCRED
// verification on every accepted connection. Intended for local cache handoff
// sockets (such as lan LRU streaming transfer).
type PeerCredListener struct {
	ln   *net.UnixListener
	path string
	id   fileIdentity

	closeOnce sync.Once
	closeErr  error
}

// ListenPeerCredUnix binds a Unix domain socket at path with SetUnlinkOnClose(false)
// and wraps it in a PeerCredListener that verifies every peer has the same UID
// as the current process. If perm is 0, it defaults to 0600.
func ListenPeerCredUnix(path string, perm os.FileMode) (*PeerCredListener, error) {
	if perm == 0 {
		perm = 0o600
	}
	ul, err := listenUnixAtomic(path, perm, false)
	if err != nil {
		return nil, err
	}
	id, err := statFileIdentity(path)
	if err != nil {
		_ = ul.Close()
		return nil, fmt.Errorf("hotreload: stat peercred socket %q: %w", path, err)
	}
	return &PeerCredListener{
		ln:   ul,
		path: path,
		id:   id,
	}, nil
}

// Accept accepts a connection and verifies the peer has the same UID as the
// current process. Connections that fail verification are immediately closed.
func (l *PeerCredListener) Accept() (net.Conn, error) {
	conn, _, err := l.AcceptVerified()
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// AcceptVerified accepts a *net.UnixConn and returns the verified PeerCred.
// Connections that fail SO_PEERCRED same-UID verification are immediately closed.
func (l *PeerCredListener) AcceptVerified() (*net.UnixConn, PeerCred, error) {
	conn, err := l.ln.AcceptUnix()
	if err != nil {
		return nil, PeerCred{}, err
	}
	cred, err := VerifySameUID(conn)
	if err != nil {
		_ = conn.Close()
		return nil, cred, err
	}
	return conn, cred, nil
}

// Close closes the underlying listener and removes the socket file only if its
// inode still matches this listener.
func (l *PeerCredListener) Close() error {
	l.closeOnce.Do(func() {
		l.closeErr = l.ln.Close()
		removeIfIdentityMatches(l.path, l.id)
	})
	return l.closeErr
}

// Addr returns the listener's Unix network address.
func (l *PeerCredListener) Addr() net.Addr {
	return &net.UnixAddr{Name: l.path, Net: "unix"}
}
