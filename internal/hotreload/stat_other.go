//go:build !unix

package hotreload

import "errors"

type fileIdentity struct {
	dev uint64
	ino uint64
}

func statFileIdentity(path string) (fileIdentity, error) {
	return fileIdentity{}, errors.New("hotreload: file identity stat is only supported on unix")
}
