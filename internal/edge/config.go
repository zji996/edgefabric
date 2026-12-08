package edge

import (
	"log/slog"
	"os"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
	"github.com/zji996/edgefabric/pkg/webpstage"
)

const (
	DefaultTunnelPath        = "/api/v1/_sync/carrier"
	DefaultReadyzPath        = "/readyz"
	DefaultIndexBytes        = int64(64 << 20)
	DefaultInflightLimit     = int64(128 << 20)
	DefaultInflightWait      = 250 * time.Millisecond
	DefaultHandshakeTimeout    = 1 * time.Second
	DefaultEDG2AckTimeout      = 60 * time.Second
	DefaultBodyReadTimeout     = 120 * time.Second
	DefaultMaxBodyReadDuration = 60 * time.Minute
	DefaultDrainTimeout        = 10 * time.Minute
	DefaultNodeIdleTTL         = 30 * time.Minute
	minNodeIdleCheckInterval   = 10 * time.Millisecond
	maxNodeIdleCheckInterval   = 1 * time.Minute
	DefaultShadowWorkers     = 4
	DefaultShadowQueueSize   = 64
	DefaultShadowMaxMemory   = int64(64 << 20)
	DefaultUnixPerm          = os.FileMode(0o660)
	DefaultMaxReframeRetries = 2
	DefaultMaxZstdBypassMiB  = 8
	DefaultRetryAfterSeconds = 2

	DefaultDialRateLimitBytesPerSec = int64(2 << 20)
	DefaultDialBurstBytes           = int64(4 << 20)
	DefaultDialQuotaBytes           = int64(512 << 20)
	DefaultDialQuotaWindow          = 1 * time.Hour
	DefaultDialMaxConns             = 8
	DefaultDialIdleTimeout          = 30 * time.Minute
	DefaultDialCoalesceDelay        = 3 * time.Millisecond
	dialCoalesceFlushBytes          = 4 << 10
	dialStreamInitialWindow         = 128 << 10
	minDialBurstBytes               = 32 << 10
)

// TCPListenerConfig declares a static L4 TCP reverse-tunnel listener on Edge.
// The Name must match a LAN-registered TCPRoute.Name; Edge never accepts
// arbitrary listen ports from LAN.
type TCPListenerConfig struct {
	Name   string `yaml:"name" json:"name"`
	Listen string `yaml:"listen" json:"listen"`
}

// Config configures an Edge engine instance.
type Config struct {
	// FrontNetwork and FrontAddr configure the business-facing HTTP listener
	// ("unix" or "tcp", e.g. "/run/edgelink/front.sock" or "127.0.0.1:0").
	FrontNetwork string
	FrontAddr    string

	// TCPListeners declares static L4 TCP reverse-tunnel listeners (e.g. Git SSH,
	// TLS passthrough). Each listener FD is managed by hotreload.Manager for
	// seamless SIGUSR2 upgrades.
	TCPListeners []TCPListenerConfig

	// TunnelNetwork and TunnelAddr configure the carrier tunnel HTTP/2 listener.
	TunnelNetwork string
	TunnelAddr    string

	// TunnelPath is the exact HTTP POST path for Carrier connections.
	// Defaults to DefaultTunnelPath ("/api/v1/_sync/carrier").
	TunnelPath string

	// DialPath is the exact HTTP POST path for stealth Named TCP Dial requests.
	// Empty disables Named TCP Dial completely with zero impact on Carrier/EDG2.
	DialPath string

	// DialKeys holds the independent HMAC-SHA256 keyring for Named TCP Dial.
	// Nil disables Named TCP Dial completely.
	DialKeys *edgeproto.KeyRing

	// DialAllowedRoutes enforces an Edge-side allowlist of named TCP routes
	// reachable via DialPath. An empty list denies all targets.
	DialAllowedRoutes []string

	// DialRateLimitBytesPerSec caps aggregate bidirectional dial throughput.
	// Zero uses DefaultDialRateLimitBytesPerSec (2 MiB/s); negative disables rate limiting.
	DialRateLimitBytesPerSec int64

	// DialBurstBytes sets the token bucket burst for dial rate limiting.
	// Zero uses DefaultDialBurstBytes (4 MiB); floored at 32 KiB when rate limiting is enabled.
	DialBurstBytes int64

	// DialQuotaBytes caps aggregate bidirectional dial bytes within DialQuotaWindow.
	// Zero uses DefaultDialQuotaBytes (512 MiB); negative disables quota enforcement.
	DialQuotaBytes int64

	// DialQuotaWindow sets the sliding window duration for DialQuotaBytes.
	// Zero uses DefaultDialQuotaWindow (1h).
	DialQuotaWindow time.Duration

	// DialMaxConns caps concurrent active dial connections.
	// Zero uses DefaultDialMaxConns (8); negative disables the cap.
	DialMaxConns int

	// DialIdleTimeout closes dial connections with no bidirectional byte activity.
	// Zero uses DefaultDialIdleTimeout (30m); negative disables idle timeout.
	DialIdleTimeout time.Duration

	// DialCoalesceDelay sets the micro-batch coalescing window for downlink writes.
	// Zero uses DefaultDialCoalesceDelay (3ms); negative disables coalescing.
	DialCoalesceDelay time.Duration

	// TunnelTLSCert and TunnelTLSKey optionally enable direct TLS 1.3 + h2
	// termination on the tunnel listener instead of H2C.
	TunnelTLSCert string
	TunnelTLSKey  string

	// ShadowSocket optionally enables the read-only UDS Shadow receiver (§6.1).
	ShadowSocket string

	// AdminSocket optionally enables the local admin UDS (/healthz, /readyz, /stats, /upgrade).
	AdminSocket string

	// ExposeReadyzOnFront optionally exposes the business readiness probe on the
	// Front HTTP listener for external DNS/LB health checks. When false (default),
	// Front does not intercept ReadyzPath and falls through to normal route lookup
	// (silent 404 for unknown hosts).
	ExposeReadyzOnFront bool

	// ReadyzPath sets the HTTP path for the Front readiness probe when
	// ExposeReadyzOnFront is true. Defaults to DefaultReadyzPath ("/readyz").
	ReadyzPath string

	// ReadyzToken optionally requires external Front /readyz callers to supply a
	// matching Authorization: Bearer <token> or X-Edge-Readyz-Token header.
	// Unauthenticated or mismatched probes receive a silent 404 Not Found.
	ReadyzToken string

	// UnixPerm sets permissions for newly created Unix domain sockets.
	UnixPerm os.FileMode

	// Keys holds the HMAC-SHA256 keyring for Carrier authentication.
	Keys *edgeproto.KeyRing

	// AuthConfig optionally overrides Authenticator parameters.
	AuthConfig *edgeproto.AuthenticatorConfig

	// IndexBytes is the desired per-node EDG2 encoder index budget.
	// Always clamped to <= 0.90 * remote.CacheBytes during HELLO handshake.
	IndexBytes int64

	// RecipeBytes is the per-node EDG2 recipe index budget.
	RecipeBytes int64

	// InflightLimitBytes caps total in-flight request body memory for EDG2 framing.
	// Negative disables the limit (unbounded); zero uses DefaultInflightLimit.
	InflightLimitBytes int64

	// InflightWait bounds how long an EDG2 request waits for InflightBudget before
	// gracefully degrading to Mode C passthrough.
	InflightWait time.Duration

	// EDG2Options configures zstd compression parameters for EDG2 encoding.
	EDG2Options edg2.Options

	// EDG2AckTimeout bounds waiting for EDG2_OK / EDG2_MISSING on a stream.
	EDG2AckTimeout time.Duration

	// BodyReadTimeout bounds idle gaps while reading client request bodies on
	// Front to prevent stalled connections from pinning InflightBudget (default
	// 120s). Refreshed on active read progress and cleared between segments and
	// before streaming SSE responses.
	BodyReadTimeout time.Duration

	// MaxBodyReadDuration caps the total wall-clock time spent reading a single
	// client request body even if the client trickles bytes slowly (default 60m).
	// Negative disables the absolute ceiling (relying only on BodyReadTimeout).
	MaxBodyReadDuration time.Duration

	// HandshakeTimeout bounds Carrier HELLO / HELLO_ACK round-trip self-check.
	HandshakeTimeout time.Duration

	// WebPConfig is the template configuration used to create per-node webpstage.Stage
	// instances. Leave Mode empty or ModeOff to disable WebP transcoding.
	WebPConfig webpstage.Config

	// Shadow receiver limits.
	ShadowWorkers      int
	ShadowQueueSize    int
	ShadowMaxMemory    int64
	ShadowMaxBodyBytes int

	// PoolConfig optionally configures CarrierPool degradation thresholds/callbacks.
	PoolConfig *edgeproto.PoolConfig

	// SessionConfig optionally overrides edgemux.Config for accepted Carrier sessions.
	SessionConfig *edgemux.Config

	// DrainTimeout bounds graceful drain of in-flight requests and Carriers.
	DrainTimeout time.Duration

	// NodeIdleTTL bounds how long a disconnected node's isolated NodeEncoderState
	// (EDG2 encoder index, WebP stage) and stale route metadata are retained after
	// all of its Carriers disconnect. Zero uses DefaultNodeIdleTTL (30m);
	// negative explicitly disables idle node reclamation.
	NodeIdleTTL time.Duration

	// NodeIdleCheckInterval optionally overrides the background sweep period for
	// idle node reclamation. When <= 0 and NodeIdleTTL > 0, it defaults to
	// min(NodeIdleTTL/4, 1m) with a 10ms floor.
	NodeIdleCheckInterval time.Duration

	// MemLimits optionally applies GOMEMLIMIT and oom_score_adj on Start.
	MemLimits edg2.MemoryLimits

	// Zero-silent-plaintext-leak guardrail defaults for this egress.
	StrictDedup       bool                   `yaml:"strict_dedup"`
	OnDedupBypass     edgeproto.BypassPolicy `yaml:"on_dedup_bypass"`
	MaxPlainBypassKiB int                    `yaml:"max_plain_bypass_kib"`
	MaxZstdBypassMiB  int                    `yaml:"max_zstd_bypass_mib"`
	RetryAfterSeconds int                    `yaml:"retry_after_seconds"`

	// Logger optionally overrides the structured logger.
	Logger *slog.Logger
}

func (c Config) normalized() Config {
	out := c
	if out.TunnelPath == "" {
		out.TunnelPath = DefaultTunnelPath
	}
	if out.ReadyzPath == "" {
		out.ReadyzPath = DefaultReadyzPath
	}
	if out.UnixPerm == 0 {
		out.UnixPerm = DefaultUnixPerm
	}
	if out.IndexBytes <= 0 {
		out.IndexBytes = DefaultIndexBytes
	}
	if out.RecipeBytes <= 0 {
		out.RecipeBytes = edg2.DefaultRecipeBytes
	}
	if out.InflightLimitBytes == 0 {
		out.InflightLimitBytes = DefaultInflightLimit
	} else if out.InflightLimitBytes < 0 {
		out.InflightLimitBytes = 0
	}
	if out.InflightWait <= 0 {
		out.InflightWait = DefaultInflightWait
	}
	if out.HandshakeTimeout <= 0 {
		out.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if out.EDG2AckTimeout <= 0 {
		out.EDG2AckTimeout = DefaultEDG2AckTimeout
	}
	if out.BodyReadTimeout <= 0 {
		out.BodyReadTimeout = DefaultBodyReadTimeout
	}
	if out.MaxBodyReadDuration == 0 {
		out.MaxBodyReadDuration = DefaultMaxBodyReadDuration
	} else if out.MaxBodyReadDuration < 0 {
		out.MaxBodyReadDuration = 0
	}
	if out.DrainTimeout <= 0 {
		out.DrainTimeout = DefaultDrainTimeout
	}
	if out.NodeIdleTTL == 0 {
		out.NodeIdleTTL = DefaultNodeIdleTTL
	} else if out.NodeIdleTTL < 0 {
		out.NodeIdleTTL = 0
	}
	if out.NodeIdleTTL > 0 && out.NodeIdleCheckInterval <= 0 {
		interval := out.NodeIdleTTL / 4
		if interval > maxNodeIdleCheckInterval {
			interval = maxNodeIdleCheckInterval
		}
		if interval < minNodeIdleCheckInterval {
			interval = minNodeIdleCheckInterval
		}
		out.NodeIdleCheckInterval = interval
	}
	if out.ShadowWorkers <= 0 {
		out.ShadowWorkers = DefaultShadowWorkers
	}
	if out.ShadowQueueSize <= 0 {
		out.ShadowQueueSize = DefaultShadowQueueSize
	}
	if out.ShadowMaxMemory <= 0 {
		out.ShadowMaxMemory = DefaultShadowMaxMemory
	}
	if out.ShadowMaxBodyBytes <= 0 {
		out.ShadowMaxBodyBytes = edgeproto.DefaultMaxShadowBodyBytes
	}
	if out.OnDedupBypass == "" {
		if out.StrictDedup {
			out.OnDedupBypass = edgeproto.BypassReject503
		} else {
			out.OnDedupBypass = edgeproto.BypassPlain
		}
	}
	if out.MaxPlainBypassKiB < 0 {
		out.MaxPlainBypassKiB = 0
	}
	if out.MaxZstdBypassMiB <= 0 {
		out.MaxZstdBypassMiB = DefaultMaxZstdBypassMiB
	}
	if out.RetryAfterSeconds <= 0 {
		out.RetryAfterSeconds = DefaultRetryAfterSeconds
	}
	if out.DialRateLimitBytesPerSec == 0 {
		out.DialRateLimitBytesPerSec = DefaultDialRateLimitBytesPerSec
	} else if out.DialRateLimitBytesPerSec < 0 {
		out.DialRateLimitBytesPerSec = 0
	}
	if out.DialBurstBytes == 0 {
		out.DialBurstBytes = DefaultDialBurstBytes
	} else if out.DialBurstBytes < 0 {
		out.DialBurstBytes = 0
	}
	if out.DialRateLimitBytesPerSec > 0 && out.DialBurstBytes < minDialBurstBytes {
		out.DialBurstBytes = minDialBurstBytes
	}
	if out.DialQuotaBytes == 0 {
		out.DialQuotaBytes = DefaultDialQuotaBytes
	} else if out.DialQuotaBytes < 0 {
		out.DialQuotaBytes = 0
	}
	if out.DialQuotaWindow <= 0 {
		out.DialQuotaWindow = DefaultDialQuotaWindow
	}
	if out.DialMaxConns == 0 {
		out.DialMaxConns = DefaultDialMaxConns
	} else if out.DialMaxConns < 0 {
		out.DialMaxConns = 0
	}
	if out.DialIdleTimeout == 0 {
		out.DialIdleTimeout = DefaultDialIdleTimeout
	} else if out.DialIdleTimeout < 0 {
		out.DialIdleTimeout = 0
	}
	if out.DialCoalesceDelay == 0 {
		out.DialCoalesceDelay = DefaultDialCoalesceDelay
	} else if out.DialCoalesceDelay < 0 {
		out.DialCoalesceDelay = 0
	}
	if out.Logger == nil {
		out.Logger = slog.Default()
	}
	return out
}
