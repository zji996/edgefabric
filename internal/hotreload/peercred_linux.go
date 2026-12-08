//go:build linux

package hotreload

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// GetPeerCred queries SO_PEERCRED on conn and returns the peer's PID, UID, and GID.
func GetPeerCred(conn *net.UnixConn) (PeerCred, error) {
	if conn == nil {
		return PeerCred{}, errors.New("hotreload: nil unix connection")
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("hotreload: syscall conn: %w", err)
	}
	var (
		ucred   *unix.Ucred
		sockErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return PeerCred{}, fmt.Errorf("hotreload: raw conn control: %w", err)
	}
	if sockErr != nil {
		return PeerCred{}, fmt.Errorf("hotreload: getsockopt SO_PEERCRED: %w", sockErr)
	}
	return PeerCred{
		PID: ucred.Pid,
		UID: ucred.Uid,
		GID: ucred.Gid,
	}, nil
}

// VerifyUID verifies that the Unix domain socket peer's UID equals expectedUID.
func VerifyUID(conn *net.UnixConn, expectedUID uint32) (PeerCred, error) {
	cred, err := GetPeerCred(conn)
	if err != nil {
		return PeerCred{}, err
	}
	if cred.UID != expectedUID {
		return cred, fmt.Errorf("%w: peer uid=%d expected=%d pid=%d", ErrPeerUIDMismatch, cred.UID, expectedUID, cred.PID)
	}
	return cred, nil
}

// VerifySameUID verifies that the Unix domain socket peer's UID matches
// os.Geteuid() of the current process.
func VerifySameUID(conn *net.UnixConn) (PeerCred, error) {
	return VerifyUID(conn, uint32(os.Geteuid()))
}
