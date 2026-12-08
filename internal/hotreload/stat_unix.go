//go:build unix

package hotreload

import (
	"fmt"
	"os"
	"syscall"
)

type fileIdentity struct {
	dev uint64
	ino uint64
}

func statFileIdentity(path string) (fileIdentity, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return fileIdentity{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileIdentity{}, fmt.Errorf("hotreload: unexpected stat type %T for %q", fi.Sys(), path)
	}
	return fileIdentity{
		dev: uint64(st.Dev),
		ino: uint64(st.Ino),
	}, nil
}
