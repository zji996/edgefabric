//go:build linux

package hotreload

import "golang.org/x/sys/unix"

// monotonicUsec returns the current CLOCK_MONOTONIC timestamp in microseconds
// for systemd's MONOTONIC_USEC= reload notification field.
func monotonicUsec() (uint64, bool) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, false
	}
	if ts.Sec < 0 || ts.Nsec < 0 {
		return 0, false
	}
	return uint64(ts.Sec)*1_000_000 + uint64(ts.Nsec)/1_000, true
}
