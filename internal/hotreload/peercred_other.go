//go:build !linux

package hotreload

import "net"

// GetPeerCred is unsupported on non-Linux platforms.
func GetPeerCred(_ *net.UnixConn) (PeerCred, error) {
	return PeerCred{}, ErrPeerCredUnsupported
}

// VerifyUID is unsupported on non-Linux platforms.
func VerifyUID(_ *net.UnixConn, _ uint32) (PeerCred, error) {
	return PeerCred{}, ErrPeerCredUnsupported
}

// VerifySameUID is unsupported on non-Linux platforms.
func VerifySameUID(_ *net.UnixConn) (PeerCred, error) {
	return PeerCred{}, ErrPeerCredUnsupported
}
