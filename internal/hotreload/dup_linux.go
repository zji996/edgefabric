//go:build linux

package hotreload

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

type syscallConnListener interface {
	SyscallConn() (syscall.RawConn, error)
}

// dupListenerFile duplicates a listener's underlying socket FD using
// F_DUPFD_CLOEXEC without clearing O_NONBLOCK on the shared open file
// description. Using net.Listener.File() on Linux clears O_NONBLOCK on the
// shared description, which can cause a concurrent Accept() in the parent
// process to block in kernel accept4() and deadlock Close().
func dupListenerFile(name string, ln fileBackedListener) (*os.File, error) {
	sc, ok := ln.(syscallConnListener)
	if !ok {
		return ln.File()
	}
	rawConn, err := sc.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("hotreload: listener %q syscall conn: %w", name, err)
	}
	var (
		dupFD  int
		dupErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		dupFD, dupErr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	}); err != nil {
		return nil, fmt.Errorf("hotreload: listener %q raw conn control: %w", name, err)
	}
	if dupErr != nil {
		return nil, fmt.Errorf("hotreload: listener %q F_DUPFD_CLOEXEC: %w", name, dupErr)
	}
	f := os.NewFile(uintptr(dupFD), name)
	if f == nil {
		_ = unix.Close(dupFD)
		return nil, fmt.Errorf("hotreload: listener %q invalid dup fd %d", name, dupFD)
	}
	return f, nil
}
