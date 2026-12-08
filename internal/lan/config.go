package lan

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgemux"
	"github.com/zji996/edgefabric/internal/edgeproto"
)

const (
	DefaultCarrierCount        = 4
	MinCarrierCount            = 1
	MaxCarrierCount            = 8
	DefaultStaggerMin          = 250 * time.Millisecond
	DefaultStaggerMax          = 1500 * time.Millisecond
	DefaultTTLMin              = 15 * time.Minute
	DefaultTTLMax              = 45 * time.Minute
	DefaultReconnectBaseDelay  = 200 * time.Millisecond
	DefaultReconnectMaxDelay   = 15 * time.Second
	DefaultDrainTimeout        = 10 * time.Minute
	DefaultHandshakeTimeout    = 1 * time.Second
	DefaultCacheBytes          = 256 << 20 // 256 MiB default (4 GiB in production)
	DefaultRecipeBytes         = edg2.DefaultRecipeBytes
	DefaultInflightBudgetBytes = 128 << 20 // 128 MiB
	DefaultMaxFrameBytes       = 64 << 20  // 64 MiB
	DefaultShadowSSEDuration   = 15 * time.Second
	DefaultShadowSSEInterval   = 500 * time.Millisecond
)

var (
	ErrInvalidConfig  = errors.New("lan: invalid config")
	ErrAlreadyStarted = errors.New("lan: engine already started")
	ErrEngineClosed   = errors.New("lan: engine closed")
	ErrEngineDraining = errors.New("lan: engine draining")
)

// EgressConfig configures a single Edge egress target for a LAN Engine.
type EgressConfig struct {
	// Name uniquely identifies this egress target (e.g. "egress-a", "egress-b").
	Name string `yaml:"name" json:"name"`

	// TunnelURL is the Edge Carrier endpoint URL (e.g.
	// "https://egress-a.example.com:443/api/v1/_sync/carrier" or local H2C URL).
	TunnelURL string `yaml:"tunnel_url" json:"tunnel_url"`

	// TunnelUnixSocket optionally dials a Unix domain socket for H2C carrier
	// connections (used with an http:// TunnelURL).
	TunnelUnixSocket string `yaml:"tunnel_unix_socket,omitempty" json:"tunnel_unix_socket,omitempty"`

	// KeyFile optionally points to a per-egress HMAC keyring file (mode 0600).
	// If KeyRing and KeyFile are both empty, the top-level Config.KeyRing is inherited.
	KeyFile string `yaml:"key_file,omitempty" json:"key_file,omitempty"`

	// KeyRing provides an in-memory HMAC-SHA256 keyring for this egress.
	// Takes precedence over KeyFile; if nil, inherits Config.KeyRing.
	KeyRing *edgeproto.KeyRing `yaml:"-" json:"-"`

	// CarrierCount is the number of concurrent H2 Carriers to this egress (1..8).
	// Zero inherits Config.CarrierCount.
	CarrierCount int `yaml:"carrier_count,omitempty" json:"carrier_count,omitempty"`

	// Hosts optionally restricts which route hosts are synced and served via this
	// egress. When empty, all routes from routes.yaml are synced.
	Hosts []string `yaml:"hosts,omitempty" json:"hosts,omitempty"`

	// Tags optionally labels this egress (e.g. ["rainyun", "strict-dedup"] or
	// ["hk", "bulk-ok"]) for matching Route.EgressTags on both ROUTE_SYNC and
	// data-plane stream admission.
	Tags []string `yaml:"tags,omitempty" json:"tags,omitempty"`

	// TLSConfig optionally customizes TLS for https:// TunnelURL (TLS 1.3 minimum is enforced).
	// If nil, inherits Config.TLSConfig.
	TLSConfig *tls.Config `yaml:"-" json:"-"`
}

// Config configures a LAN-side EdgeLink engine.
type Config struct {
	// NodeID uniquely identifies this LAN node (required).
	NodeID string

	// Egresses configures one or more Edge egress targets. When empty, a single
	// "default" egress is synthesized from TunnelURL / TunnelUnixSocket / KeyRing /
	// CarrierCount / TLSConfig for 100% backward compatibility.
	Egresses []EgressConfig

	// TunnelURL is the Edge Carrier endpoint URL for single-egress mode (e.g.
	// "https://example.com:443/api/v1/_sync/carrier" or local test "http://127.0.0.1:.../carrier").
	TunnelURL string

	// TunnelUnixSocket optionally dials a Unix domain socket for H2C carrier
	// connections (used with an http:// TunnelURL).
	TunnelUnixSocket string

	// TLSConfig optionally customizes TLS for https:// TunnelURL (TLS 1.3 minimum is always enforced).
	TLSConfig *tls.Config

	// KeyRing provides the HMAC-SHA256 signing secret for Carrier authentication (required).
	KeyRing *edgeproto.KeyRing

	// CarrierCount is the number of concurrent H2 Carrier connections (default 4, range 1..8).
	CarrierCount int

	// StaggerMin and StaggerMax bound the random stagger interval between consecutive
	// Carrier dials (default 250ms..1.5s).
	StaggerMin time.Duration
	StaggerMax time.Duration

	// TTLMin and TTLMax bound the per-Carrier random lifetime before L2 Make-Before-Break
	// rotation (default 15m..45m).
	TTLMin time.Duration
	TTLMax time.Duration

	// ReconnectBaseDelay and ReconnectMaxDelay configure exponential backoff with
	// Full Jitter on unexpected Carrier disconnect.
	ReconnectBaseDelay time.Duration
	ReconnectMaxDelay  time.Duration

	// DrainTimeout bounds how long Carrier Drain waits for in-flight streams (default 5m).
	DrainTimeout time.Duration

	// HandshakeTimeout bounds edgemux.Session.Handshake (default 1s).
	HandshakeTimeout time.Duration

	// MuxConfig optionally overrides edgemux.Session settings.
	MuxConfig *edgemux.Config

	// RoutesPath is an optional path to routes.yaml loaded on startup and on ReloadRoutes().
	RoutesPath string

	// InitialRoutes optionally supplies in-memory routes when RoutesPath is empty.
	InitialRoutes *edgeproto.RoutesConfig

	// CacheBytes and RecipeBytes configure the EDG2 DecoderState LRU capacities.
	CacheBytes  int64
	RecipeBytes int64

	// InflightBudgetBytes bounds concurrent EDG2 decode memory (default 128 MiB).
	// Set to a negative value for unlimited.
	InflightBudgetBytes int64

	// MaxFrameBytes bounds the maximum allowed 4-byte length-prefixed EDG2 frame
	// size to guard against OOM from malformed frames (default 64 MiB).
	MaxFrameBytes int

	// BaseEpoch and InstanceGen identify this LAN cache generation.
	// If BaseEpoch is empty on cold start, a random 128-bit hex epoch is generated.
	// If InstanceGen is 0 on cold start, it defaults to 1.
	BaseEpoch   string
	InstanceGen uint64

	// HandoffSocketPath optionally enables the L3b SO_PEERCRED Unix socket listener
	// for zero-disk 4 GiB LRU cache handoff to a replacement LAN instance.
	HandoffSocketPath string

	// AdminSocketPath optionally enables the local admin Unix socket
	// (GET /healthz, GET /stats, POST /reload, POST /drain).
	AdminSocketPath string

	// ShadowSSEDuration and ShadowSSEInterval control the synthetic SSE heartbeat
	// stream returned by Shadow Sink when Accept includes text/event-stream.
	ShadowSSEDuration time.Duration
	ShadowSSEInterval time.Duration

	// UpstreamClient optionally overrides the HTTP client used to forward requests
	// to local upstreams.
	UpstreamClient *http.Client

	// Logger optionally overrides the structured logger.
	Logger *slog.Logger
}

func (c Config) normalize() (Config, error) {
	out := c
	if err := edgeproto.ValidateNodeID(out.NodeID); err != nil {
		return Config{}, fmt.Errorf("%w: node_id: %v", ErrInvalidConfig, err)
	}

	if out.CarrierCount == 0 {
		out.CarrierCount = DefaultCarrierCount
	}
	if out.CarrierCount < MinCarrierCount || out.CarrierCount > MaxCarrierCount {
		return Config{}, fmt.Errorf("%w: carrier_count %d out of range [%d, %d]", ErrInvalidConfig, out.CarrierCount, MinCarrierCount, MaxCarrierCount)
	}

	out.TunnelURL = strings.TrimSpace(out.TunnelURL)
	rawEgresses := out.Egresses
	if len(rawEgresses) == 0 {
		if out.TunnelURL == "" {
			return Config{}, fmt.Errorf("%w: empty tunnel_url", ErrInvalidConfig)
		}
		rawEgresses = []EgressConfig{
			{
				Name:             "default",
				TunnelURL:        out.TunnelURL,
				TunnelUnixSocket: out.TunnelUnixSocket,
				KeyRing:          out.KeyRing,
				CarrierCount:     out.CarrierCount,
				TLSConfig:        out.TLSConfig,
			},
		}
	}
	normEgresses, err := normalizeEgressConfigs(rawEgresses, out)
	if err != nil {
		return Config{}, err
	}
	out.Egresses = normEgresses

	if out.StaggerMin < 0 || out.StaggerMax < 0 {
		return Config{}, fmt.Errorf("%w: negative stagger duration", ErrInvalidConfig)
	}
	if out.StaggerMin == 0 && out.StaggerMax == 0 {
		out.StaggerMin = DefaultStaggerMin
		out.StaggerMax = DefaultStaggerMax
	}
	if out.StaggerMax < out.StaggerMin {
		out.StaggerMax = out.StaggerMin
	}

	if out.TTLMin < 0 || out.TTLMax < 0 {
		return Config{}, fmt.Errorf("%w: negative ttl duration", ErrInvalidConfig)
	}
	if out.TTLMin == 0 && out.TTLMax == 0 {
		out.TTLMin = DefaultTTLMin
		out.TTLMax = DefaultTTLMax
	}
	if out.TTLMax < out.TTLMin {
		out.TTLMax = out.TTLMin
	}

	if out.ReconnectBaseDelay <= 0 {
		out.ReconnectBaseDelay = DefaultReconnectBaseDelay
	}
	if out.ReconnectMaxDelay <= 0 {
		out.ReconnectMaxDelay = DefaultReconnectMaxDelay
	}
	if out.ReconnectMaxDelay < out.ReconnectBaseDelay {
		out.ReconnectMaxDelay = out.ReconnectBaseDelay
	}

	if out.DrainTimeout <= 0 {
		out.DrainTimeout = DefaultDrainTimeout
	}
	if out.HandshakeTimeout <= 0 {
		out.HandshakeTimeout = DefaultHandshakeTimeout
	}

	if out.CacheBytes <= 0 {
		out.CacheBytes = DefaultCacheBytes
	}
	if out.RecipeBytes <= 0 {
		out.RecipeBytes = DefaultRecipeBytes
	}
	if out.InflightBudgetBytes == 0 {
		out.InflightBudgetBytes = DefaultInflightBudgetBytes
	}
	if out.MaxFrameBytes <= 0 {
		out.MaxFrameBytes = DefaultMaxFrameBytes
	}

	if out.BaseEpoch == "" {
		out.BaseEpoch = generateEpoch()
	}
	if out.InstanceGen == 0 {
		out.InstanceGen = 1
	}

	if out.ShadowSSEDuration <= 0 {
		out.ShadowSSEDuration = DefaultShadowSSEDuration
	}
	if out.ShadowSSEInterval <= 0 {
		out.ShadowSSEInterval = DefaultShadowSSEInterval
	}

	if out.Logger == nil {
		out.Logger = slog.Default()
	}

	return out, nil
}

func normalizeEgressConfigs(egresses []EgressConfig, defaults Config) ([]EgressConfig, error) {
	if len(egresses) == 0 {
		return nil, fmt.Errorf("%w: at least one egress is required", ErrInvalidConfig)
	}
	seen := make(map[string]struct{}, len(egresses))
	out := make([]EgressConfig, 0, len(egresses))
	for i, eg := range egresses {
		eg.Name = strings.TrimSpace(eg.Name)
		if eg.Name == "" {
			return nil, fmt.Errorf("%w: egress[%d]: empty name", ErrInvalidConfig, i)
		}
		if _, dup := seen[eg.Name]; dup {
			return nil, fmt.Errorf("%w: duplicate egress name %q", ErrInvalidConfig, eg.Name)
		}
		seen[eg.Name] = struct{}{}

		eg.TunnelURL = strings.TrimSpace(eg.TunnelURL)
		if eg.TunnelURL == "" {
			return nil, fmt.Errorf("%w: egress %q: empty tunnel_url", ErrInvalidConfig, eg.Name)
		}
		u, err := url.Parse(eg.TunnelURL)
		if err != nil {
			return nil, fmt.Errorf("%w: egress %q: invalid tunnel_url: %v", ErrInvalidConfig, eg.Name, err)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && scheme != "http" {
			return nil, fmt.Errorf("%w: egress %q: tunnel_url scheme must be https or http (no UDP/QUIC), got %q", ErrInvalidConfig, eg.Name, u.Scheme)
		}
		if u.Host == "" && strings.TrimSpace(eg.TunnelUnixSocket) == "" {
			return nil, fmt.Errorf("%w: egress %q: tunnel_url missing host", ErrInvalidConfig, eg.Name)
		}

		eg.KeyFile = strings.TrimSpace(eg.KeyFile)
		if eg.KeyRing == nil {
			if eg.KeyFile != "" {
				kr, err := edgeproto.LoadKeyRing(eg.KeyFile, nil)
				if err != nil {
					return nil, fmt.Errorf("%w: egress %q: load key_file: %v", ErrInvalidConfig, eg.Name, err)
				}
				eg.KeyRing = kr
			} else {
				eg.KeyRing = defaults.KeyRing
			}
		}
		if eg.KeyRing == nil || len(eg.KeyRing.Current()) == 0 {
			return nil, fmt.Errorf("%w: egress %q: keyring must have an active key", ErrInvalidConfig, eg.Name)
		}

		if eg.CarrierCount == 0 {
			eg.CarrierCount = defaults.CarrierCount
			if eg.CarrierCount == 0 {
				eg.CarrierCount = DefaultCarrierCount
			}
		}
		if eg.CarrierCount < MinCarrierCount || eg.CarrierCount > MaxCarrierCount {
			return nil, fmt.Errorf("%w: egress %q: carrier_count %d out of range [%d, %d]", ErrInvalidConfig, eg.Name, eg.CarrierCount, MinCarrierCount, MaxCarrierCount)
		}

		if eg.TLSConfig == nil {
			eg.TLSConfig = defaults.TLSConfig
		}

		if len(eg.Hosts) > 0 {
			normHosts := make([]string, 0, len(eg.Hosts))
			hostSeen := make(map[string]struct{}, len(eg.Hosts))
			for _, h := range eg.Hosts {
				nh := normalizeHostLookup(h)
				if nh == "" {
					continue
				}
				if _, ok := hostSeen[nh]; ok {
					continue
				}
				hostSeen[nh] = struct{}{}
				normHosts = append(normHosts, nh)
			}
			eg.Hosts = normHosts
		}

		if len(eg.Tags) > 0 {
			normTags := make([]string, 0, len(eg.Tags))
			tagSeen := make(map[string]struct{}, len(eg.Tags))
			for _, t := range eg.Tags {
				nt := strings.ToLower(strings.TrimSpace(t))
				if nt == "" {
					continue
				}
				if _, ok := tagSeen[nt]; ok {
					continue
				}
				tagSeen[nt] = struct{}{}
				normTags = append(normTags, nt)
			}
			eg.Tags = normTags
		} else {
			eg.Tags = nil
		}

		out = append(out, eg)
	}
	return out, nil
}

func generateEpoch() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// EgressStats reports per-egress carrier health and lifecycle status.
type EgressStats struct {
	Name             string `json:"name"`
	TunnelURL        string `json:"tunnel_url"`
	Status           string `json:"status"`
	ActiveCarriers   int    `json:"active_carriers"`
	DrainingCarriers int    `json:"draining_carriers"`
	DesiredCarriers  int    `json:"desired_carriers"`
}

// Stats holds a point-in-time snapshot of LAN engine metrics (exposed via GET /stats).
type Stats struct {
	NodeID           string        `json:"node_id"`
	BaseEpoch        string        `json:"base_epoch"`
	InstanceGen      uint64        `json:"instance_gen"`
	Draining         bool          `json:"draining"`
	RouteGen         uint64        `json:"route_gen"`
	RouteCount       int           `json:"route_count"`
	ActiveCarriers   int           `json:"active_carriers"`
	DrainingCarriers int           `json:"draining_carriers"`
	ActiveStreams    int64         `json:"active_streams"`
	Egresses         []EgressStats `json:"egresses,omitempty"`
	Cache            edg2.LRUStats `json:"cache"`
	Recipes          edg2.LRUStats `json:"recipes"`
	CacheHitRate     float64       `json:"cache_hit_rate"`
	ShadowOK         int64         `json:"shadow_ok"`
	ShadowMismatch   int64         `json:"shadow_mismatch"`
	EDG2Hits         int64         `json:"edg2_hits"`
	EDG2Missing      int64         `json:"edg2_missing"`
}
