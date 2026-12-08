//go:build !linux

package hotreload

import "os"

func dupListenerFile(_ string, ln fileBackedListener) (*os.File, error) {
	return ln.File()
}
