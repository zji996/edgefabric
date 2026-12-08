package lan

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/zji996/edgefabric/internal/edgemux"
)

// buildTunnelClientForEgress constructs an HTTP/2-only client for Carrier connections
// to a single Edge egress target.
// Compliance constraints (§3, §4.2):
//   - Strictly TCP or UDS HTTP/2 (h2 over TLS 1.3 or h2c for local tests/UDS).
//   - Never UDP/QUIC, never paddingScheme, never HTTP CONNECT.
//   - Explicit HTTP2Config buffer & keepalive bounds.
func buildTunnelClientForEgress(cfg EgressConfig) (*http.Client, error) {
	u, err := url.Parse(cfg.TunnelURL)
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)

	tr := &http.Transport{
		DisableCompression: true,
		ForceAttemptHTTP2:  true,
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerConnection: 32 << 20,
			MaxReceiveBufferPerStream:     16 << 20,
			SendPingTimeout:               60 * time.Second,
			PingTimeout:                   15 * time.Second,
		},
	}

	var protos http.Protocols
	switch scheme {
	case "https":
		protos.SetHTTP2(true)
		var tlsCfg *tls.Config
		if cfg.TLSConfig != nil {
			tlsCfg = cfg.TLSConfig.Clone()
		} else {
			tlsCfg = &tls.Config{}
		}
		if tlsCfg.MinVersion < tls.VersionTLS13 {
			tlsCfg.MinVersion = tls.VersionTLS13
		}
		tlsCfg.NextProtos = []string{"h2"}
		tr.TLSClientConfig = tlsCfg
	case "http":
		protos.SetUnencryptedHTTP2(true)
	default:
		return nil, fmt.Errorf("%w: unsupported tunnel scheme %q", ErrInvalidConfig, scheme)
	}
	tr.Protocols = &protos

	if cfg.TunnelUnixSocket != "" {
		sockPath := cfg.TunnelUnixSocket
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}
	} else {
		dialer := &net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		tr.DialContext = dialer.DialContext
	}

	return &http.Client{Transport: tr}, nil
}

// carrierConn adapts a full-duplex HTTP/2 POST request/response pair into an
// io.ReadWriteCloser for edgemux.Session.
type carrierConn struct {
	pw         *io.PipeWriter
	respBody   io.ReadCloser
	cancel     context.CancelFunc
	readDoneCh chan struct{}
	readOnce   sync.Once
	closeOnce  sync.Once
}

func newCarrierConn(pw *io.PipeWriter, respBody io.ReadCloser, cancel context.CancelFunc) *carrierConn {
	return &carrierConn{
		pw:         pw,
		respBody:   respBody,
		cancel:     cancel,
		readDoneCh: make(chan struct{}),
	}
}

func (c *carrierConn) Read(p []byte) (int, error) {
	n, err := c.respBody.Read(p)
	if err != nil {
		c.readOnce.Do(func() { close(c.readDoneCh) })
	}
	return n, err
}

func (c *carrierConn) Write(p []byte) (int, error) {
	return c.pw.Write(p)
}

func (c *carrierConn) Close() error {
	var firstErr error
	c.closeOnce.Do(func() {
		// Half-close the request body first (sends HTTP/2 END_STREAM) so the
		// peer can finish reading any final edgemux frames (e.g. final SSE DATA
		// + FlagFIN) without being aborted by an immediate HTTP/2 RST_STREAM.
		if err := c.pw.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		select {
		case <-c.readDoneCh:
		case <-time.After(150 * time.Millisecond):
		}
		if err := c.respBody.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		c.cancel()
	})
	return firstErr
}

type carrier struct {
	id     uint64
	slot   int
	sess   *edgemux.Session
	conn   *carrierConn
	doneCh chan struct{}
}

func sleepCtx(ctx context.Context, stopCh <-chan struct{}, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-stopCh:
		return false
	case <-ctx.Done():
		return false
	}
}

func randomDuration(minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return minD
	}
	diff := int64(maxD - minD)
	n, err := rand.Int(rand.Reader, big.NewInt(diff+1))
	if err != nil {
		return minD
	}
	return minD + time.Duration(n.Int64())
}

// fullJitterBackoff implements AWS-style Exponential Backoff with Full Jitter:
// sleep = random_between(0, min(cap, base * 2^(attempt-1))).
func fullJitterBackoff(base, capDelay time.Duration, attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	limit := base
	for i := 1; i < attempt && limit < capDelay; i++ {
		if limit > capDelay/2 {
			limit = capDelay
			break
		}
		limit *= 2
	}
	if limit > capDelay {
		limit = capDelay
	}
	if limit <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(limit)+1))
	if err != nil {
		return limit / 2
	}
	return time.Duration(n.Int64())
}
