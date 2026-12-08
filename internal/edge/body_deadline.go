package edge

import (
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// idleBodyReader wraps an HTTP request body with a sliding per-read idle
// deadline on the underlying ResponseController, plus an optional absolute
// upper bound (hardDeadline) against trickle slow-loris uploads.
//
// Unlike a single SetReadDeadline across an entire multi-megabyte request or
// 2 MiB post-WebP EDG2 segment, idleBodyReader refreshes the deadline while
// bytes are actively arriving (throttled to armInterval to avoid per-Read
// syscall overhead) and allows Clear() to disarm the deadline between segments
// and before long SSE responses.
type idleBodyReader struct {
	ctx          context.Context
	r            io.Reader
	rc           *http.ResponseController
	idleTimeout  time.Duration
	armInterval  time.Duration
	hardDeadline time.Time
	lastArm      time.Time
	armed        bool
	n            atomic.Uint64
}

func newIdleBodyReader(
	ctx context.Context,
	r io.Reader,
	rc *http.ResponseController,
	idleTimeout time.Duration,
	maxDuration time.Duration,
) *idleBodyReader {
	armInterval := idleTimeout / 4
	if armInterval > time.Second {
		armInterval = time.Second
	}
	if armInterval <= 0 {
		armInterval = 10 * time.Millisecond
	}
	var hard time.Time
	if maxDuration > 0 {
		eff := maxDuration
		if idleTimeout > eff {
			eff = idleTimeout
		}
		hard = time.Now().Add(eff)
	}
	return &idleBodyReader{
		ctx:          ctx,
		r:            r,
		rc:           rc,
		idleTimeout:  idleTimeout,
		armInterval:  armInterval,
		hardDeadline: hard,
	}
}

func (b *idleBodyReader) Read(p []byte) (int, error) {
	if b.idleTimeout > 0 && b.rc != nil && (b.ctx == nil || b.ctx.Err() == nil) {
		now := time.Now()
		if !b.armed || now.Sub(b.lastArm) >= b.armInterval {
			dl := now.Add(b.idleTimeout)
			if !b.hardDeadline.IsZero() && b.hardDeadline.Before(dl) {
				dl = b.hardDeadline
			}
			_ = b.rc.SetReadDeadline(dl)
			b.lastArm = now
			b.armed = true
		}
	}
	n, err := b.r.Read(p)
	if n > 0 {
		b.n.Add(uint64(n))
	}
	return n, err
}

// Clear removes any armed read deadline on the underlying connection.
func (b *idleBodyReader) Clear() {
	if b.armed && b.rc != nil {
		_ = b.rc.SetReadDeadline(time.Time{})
		b.armed = false
	}
}

// BytesRead returns the cumulative raw bytes read from the underlying reader.
func (b *idleBodyReader) BytesRead() uint64 {
	return b.n.Load()
}
