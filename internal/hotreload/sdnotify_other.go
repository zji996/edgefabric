//go:build !linux

package hotreload

func monotonicUsec() (uint64, bool) {
	return 0, false
}
