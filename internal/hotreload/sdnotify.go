package hotreload

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

const (
	// EnvNotifySocket is the standard systemd notification socket environment variable.
	EnvNotifySocket = "NOTIFY_SOCKET"

	sdNotifyWriteTimeout = 2 * time.Second
)

var (
	// ErrEmptySDNotifyState is returned when SDNotify is called with an empty
	// state payload while NOTIFY_SOCKET is configured.
	ErrEmptySDNotifyState = errors.New("hotreload: sd_notify state must not be empty")
)

// SDNotify sends a single unixgram datagram notification to the systemd socket
// specified by the NOTIFY_SOCKET environment variable.
//
// If NOTIFY_SOCKET is unset or empty, SDNotify returns (false, nil) so processes
// running outside systemd (local development, Docker, tests) operate cleanly.
//
// Only filesystem socket paths starting with "/" and Linux abstract namespace
// sockets starting with "@" are accepted. SDNotify never unsets NOTIFY_SOCKET
// so that child processes spawned across SIGUSR2 upgrades inherit it intact.
func SDNotify(state string) (sent bool, err error) {
	addr := os.Getenv(EnvNotifySocket)
	if addr == "" {
		return false, nil
	}
	if state == "" {
		return false, ErrEmptySDNotifyState
	}
	if len(addr) < 2 || (addr[0] != '/' && addr[0] != '@') {
		return false, fmt.Errorf("hotreload: unsupported %s %q (must start with '/' or '@')", EnvNotifySocket, addr)
	}

	raddr := &net.UnixAddr{
		Name: addr,
		Net:  "unixgram",
	}
	conn, err := net.DialUnix("unixgram", nil, raddr)
	if err != nil {
		return false, fmt.Errorf("hotreload: dial %s %q: %w", EnvNotifySocket, addr, err)
	}
	defer conn.Close()

	_ = conn.SetWriteDeadline(time.Now().Add(sdNotifyWriteTimeout))
	n, err := conn.Write([]byte(state))
	if err != nil {
		return false, fmt.Errorf("hotreload: write %s %q: %w", EnvNotifySocket, addr, err)
	}
	if n != len(state) {
		return false, fmt.Errorf("hotreload: write %s %q: %w", EnvNotifySocket, addr, io.ErrShortWrite)
	}
	return true, nil
}

// SDNotifyReady notifies systemd that the service is ready to serve traffic.
func SDNotifyReady(status string) error {
	_, err := SDNotify(formatSDNotify("READY=1", status))
	return err
}

// SDNotifyReloading notifies systemd that the service is reloading or spawning
// a replacement process. On Linux, MONOTONIC_USEC= is included per systemd 253+
// sd_notify requirements (and remains safely ignored by older systemd 252).
func SDNotifyReloading(status string) error {
	base := "RELOADING=1"
	if usec, ok := monotonicUsec(); ok {
		base = fmt.Sprintf("RELOADING=1\nMONOTONIC_USEC=%d", usec)
	}
	_, err := SDNotify(formatSDNotify(base, status))
	return err
}

// SDNotifyMainPIDReady atomically transfers the service MAINPID to pid and
// transitions the service back to READY=1 in a single unixgram datagram.
func SDNotifyMainPIDReady(pid int, status string) error {
	if pid <= 0 {
		return fmt.Errorf("hotreload: invalid MAINPID %d", pid)
	}
	base := fmt.Sprintf("MAINPID=%d\nREADY=1", pid)
	_, err := SDNotify(formatSDNotify(base, status))
	return err
}

// SDNotifyStopping notifies systemd that the service is beginning shutdown.
func SDNotifyStopping(status string) error {
	_, err := SDNotify(formatSDNotify("STOPPING=1", status))
	return err
}

func formatSDNotify(base, status string) string {
	clean := sanitizeSDNotifyValue(status)
	if clean == "" {
		return base
	}
	return base + "\nSTATUS=" + clean
}

func sanitizeSDNotifyValue(s string) string {
	if s == "" {
		return ""
	}
	replacer := strings.NewReplacer("\r", " ", "\n", " ", "\x00", " ")
	return strings.TrimSpace(replacer.Replace(s))
}
