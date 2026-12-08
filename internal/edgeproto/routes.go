package edgeproto

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zji996/edgefabric/internal/edgemux"
	"gopkg.in/yaml.v3"
)

// DedupMode selects the per-route uplink deduplication/compression strategy.
type DedupMode string

const (
	DedupEDG2 DedupMode = "edg2"
	DedupZstd DedupMode = "zstd"
	DedupOff  DedupMode = "off"
)

// ImageMode selects the per-route inline image transcoding strategy.
type ImageMode string

const (
	ImageWebP ImageMode = "webp"
	ImageOff  ImageMode = "off"
)

// BypassPolicy selects the action taken when a route cannot use its configured
// deduplication path under strict guardrails.
type BypassPolicy string

const (
	BypassReject503 BypassPolicy = "reject_503"
	BypassZstd      BypassPolicy = "zstd"
	BypassPlain     BypassPolicy = "plain"
)

const (
	DefaultImagesWait    = 500 * time.Millisecond
	DefaultMaxBodyMiB    = 32
	DefaultSSECoalesceMS = 3
	DefaultRecvWindowKiB = 512
	MaxRecvWindowKiB     = 2048 // 2 MiB
	DefaultCanaryPct     = 100
)

var (
	ErrInvalidRoute      = errors.New("edgeproto: invalid route")
	ErrDuplicateHost     = errors.New("edgeproto: duplicate host in route set")
	ErrHostConflict      = errors.New("edgeproto: host already owned by another node")
	ErrDuplicateTCPRoute = errors.New("edgeproto: duplicate tcp route name in route set")
	ErrTCPRouteConflict  = errors.New("edgeproto: tcp route already owned by another node")
	ErrPayloadTooLarge   = errors.New("edgeproto: payload exceeds frame size limit")
)

// Route defines a declarative per-host reverse routing and data-plane policy (§5.2).
type Route struct {
	Host              string        `yaml:"host" json:"host"`
	Upstream          string        `yaml:"upstream" json:"upstream"`
	Dedup             DedupMode     `yaml:"dedup,omitempty" json:"dedup,omitempty"`
	Images            ImageMode     `yaml:"images,omitempty" json:"images,omitempty"`
	ImagesWait        time.Duration `yaml:"images_wait,omitempty" json:"images_wait,omitempty"`
	MaxBodyMiB        int           `yaml:"max_body_mib,omitempty" json:"max_body_mib,omitempty"`
	SSECoalesceMS     int           `yaml:"sse_coalesce_ms" json:"sse_coalesce_ms"`
	RecvWindowKiB     int           `yaml:"recv_window_kib,omitempty" json:"recv_window_kib,omitempty"`
	FallbackUpstream  string        `yaml:"fallback_upstream,omitempty" json:"fallback_upstream,omitempty"`
	CanaryPct         int           `yaml:"canary_pct" json:"canary_pct"`
	ShadowOnly        bool          `yaml:"shadow_only,omitempty" json:"shadow_only,omitempty"`
	StrictDedup       *bool         `yaml:"strict_dedup,omitempty" json:"strict_dedup,omitempty"`
	OnDedupBypass     BypassPolicy  `yaml:"on_dedup_bypass,omitempty" json:"on_dedup_bypass,omitempty"`
	MaxPlainBypassKiB *int          `yaml:"max_plain_bypass_kib,omitempty" json:"max_plain_bypass_kib,omitempty"`
	MaxZstdBypassMiB  *int          `yaml:"max_zstd_bypass_mib,omitempty" json:"max_zstd_bypass_mib,omitempty"`
	AllowUpgrade      *bool         `yaml:"allow_upgrade,omitempty" json:"allow_upgrade,omitempty"`
	Egresses          []string      `yaml:"egresses,omitempty" json:"egresses,omitempty"`
	EgressTags        []string      `yaml:"egress_tags,omitempty" json:"egress_tags,omitempty"`
}

func cloneRoute(r Route) Route {
	if r.StrictDedup != nil {
		v := *r.StrictDedup
		r.StrictDedup = &v
	}
	if r.MaxPlainBypassKiB != nil {
		v := *r.MaxPlainBypassKiB
		r.MaxPlainBypassKiB = &v
	}
	if r.MaxZstdBypassMiB != nil {
		v := *r.MaxZstdBypassMiB
		r.MaxZstdBypassMiB = &v
	}
	if r.AllowUpgrade != nil {
		v := *r.AllowUpgrade
		r.AllowUpgrade = &v
	}
	if len(r.Egresses) > 0 {
		cp := make([]string, len(r.Egresses))
		copy(cp, r.Egresses)
		r.Egresses = cp
	} else {
		r.Egresses = nil
	}
	if len(r.EgressTags) > 0 {
		cp := make([]string, len(r.EgressTags))
		copy(cp, r.EgressTags)
		r.EgressTags = cp
	} else {
		r.EgressTags = nil
	}
	return r
}

func normalizeStringList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, raw := range in {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// RouteMatchesEgress reports whether route r is allowed on the given egress.
// All non-empty constraints are combined with logical AND:
//  1. If len(egressHosts) > 0, r.Host must match at least one entry in egressHosts (case-insensitive).
//  2. If len(r.Egresses) > 0, egressName must match at least one entry in r.Egresses (case-insensitive).
//  3. If len(r.EgressTags) > 0, egressTags must share at least one tag with r.EgressTags (case-insensitive).
func RouteMatchesEgress(r Route, egressName string, egressTags, egressHosts []string) bool {
	if len(egressHosts) > 0 {
		routeHost := strings.ToLower(strings.TrimRight(strings.TrimSpace(r.Host), "."))
		matched := false
		for _, h := range egressHosts {
			cand := strings.ToLower(strings.TrimRight(strings.TrimSpace(h), "."))
			if cand != "" && routeHost == cand {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(r.Egresses) > 0 {
		name := strings.ToLower(strings.TrimSpace(egressName))
		if name == "" {
			return false
		}
		matched := false
		for _, e := range r.Egresses {
			if name == strings.ToLower(strings.TrimSpace(e)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(r.EgressTags) > 0 {
		if len(egressTags) == 0 {
			return false
		}
		tagSet := make(map[string]struct{}, len(egressTags))
		for _, t := range egressTags {
			nt := strings.ToLower(strings.TrimSpace(t))
			if nt != "" {
				tagSet[nt] = struct{}{}
			}
		}
		matched := false
		for _, rt := range r.EgressTags {
			nrt := strings.ToLower(strings.TrimSpace(rt))
			if nrt != "" {
				if _, ok := tagSet[nrt]; ok {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}

	return true
}

// TCPRoute defines a declarative static reverse L4 TCP tunnel target.
type TCPRoute struct {
	Name       string   `yaml:"name" json:"name"`
	Upstream   string   `yaml:"upstream" json:"upstream"`
	Egresses   []string `yaml:"egresses,omitempty" json:"egresses,omitempty"`
	EgressTags []string `yaml:"egress_tags,omitempty" json:"egress_tags,omitempty"`
}

func cloneTCPRoute(r TCPRoute) TCPRoute {
	if len(r.Egresses) > 0 {
		cp := make([]string, len(r.Egresses))
		copy(cp, r.Egresses)
		r.Egresses = cp
	} else {
		r.Egresses = nil
	}
	if len(r.EgressTags) > 0 {
		cp := make([]string, len(r.EgressTags))
		copy(cp, r.EgressTags)
		r.EgressTags = cp
	} else {
		r.EgressTags = nil
	}
	return r
}

// ValidateTCPRouteName verifies name matches ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$.
func ValidateTCPRouteName(name string) error {
	if len(name) == 0 || len(name) > 64 {
		return fmt.Errorf("%w: invalid tcp route name %q", ErrInvalidRoute, name)
	}
	c0 := name[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || (c0 >= '0' && c0 <= '9')) {
		return fmt.Errorf("%w: invalid tcp route name %q", ErrInvalidRoute, name)
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return fmt.Errorf("%w: invalid tcp route name %q", ErrInvalidRoute, name)
		}
	}
	return nil
}

func validateTCPUpstream(raw string) error {
	if raw == "" {
		return fmt.Errorf("%w: empty tcp upstream", ErrInvalidRoute)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] == 0x7f {
			return fmt.Errorf("%w: tcp upstream %q must not contain whitespace or control chars", ErrInvalidRoute, raw)
		}
	}
	if strings.Contains(raw, "://") || strings.Contains(raw, "/") {
		return fmt.Errorf("%w: tcp upstream %q must be host:port without scheme or path", ErrInvalidRoute, raw)
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid tcp upstream %q: %v", ErrInvalidRoute, raw, err)
	}
	if host == "" {
		return fmt.Errorf("%w: tcp upstream %q missing host", ErrInvalidRoute, raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%w: tcp upstream %q has invalid port %q", ErrInvalidRoute, raw, portStr)
	}
	return nil
}

// NormalizeAndValidate validates a TCPRoute and normalizes its egress filter lists.
func (r *TCPRoute) NormalizeAndValidate() error {
	if err := ValidateTCPRouteName(r.Name); err != nil {
		return err
	}
	if err := validateTCPUpstream(r.Upstream); err != nil {
		return err
	}
	r.Egresses = normalizeStringList(r.Egresses)
	r.EgressTags = normalizeStringList(r.EgressTags)
	return nil
}

// TCPRouteMatchesEgress reports whether tcp route r is allowed on the given egress.
// All non-empty constraints are combined with logical AND:
//  1. If len(r.Egresses) > 0, egressName must match at least one entry in r.Egresses (case-insensitive).
//  2. If len(r.EgressTags) > 0, egressTags must share at least one tag with r.EgressTags (case-insensitive).
//
// Unlike HTTP RouteMatchesEgress, HTTP egress host allowlists do not apply to L4 TCP routes.
func TCPRouteMatchesEgress(r TCPRoute, egressName string, egressTags []string) bool {
	if len(r.Egresses) > 0 {
		name := strings.ToLower(strings.TrimSpace(egressName))
		if name == "" {
			return false
		}
		matched := false
		for _, e := range r.Egresses {
			if name == strings.ToLower(strings.TrimSpace(e)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(r.EgressTags) > 0 {
		if len(egressTags) == 0 {
			return false
		}
		tagSet := make(map[string]struct{}, len(egressTags))
		for _, t := range egressTags {
			nt := strings.ToLower(strings.TrimSpace(t))
			if nt != "" {
				tagSet[nt] = struct{}{}
			}
		}
		matched := false
		for _, rt := range r.EgressTags {
			nrt := strings.ToLower(strings.TrimSpace(rt))
			if nrt != "" {
				if _, ok := tagSet[nrt]; ok {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}

	return true
}

// DefaultRoute returns a Route populated with default policy values.
func DefaultRoute() Route {
	return Route{
		Dedup:         DedupEDG2,
		Images:        ImageOff,
		ImagesWait:    DefaultImagesWait,
		MaxBodyMiB:    DefaultMaxBodyMiB,
		SSECoalesceMS: DefaultSSECoalesceMS,
		RecvWindowKiB: DefaultRecvWindowKiB,
		CanaryPct:     DefaultCanaryPct,
	}
}

// NormalizeHost lowercases host, strips trailing dots, and validates that it is
// a non-empty hostname without scheme, path, port, whitespace, or invalid chars.
func NormalizeHost(host string) (string, error) {
	h := strings.TrimSpace(host)
	if h == "" {
		return "", fmt.Errorf("%w: empty host", ErrInvalidRoute)
	}
	if strings.Contains(h, "://") {
		return "", fmt.Errorf("%w: host must not contain scheme: %q", ErrInvalidRoute, host)
	}
	h = strings.ToLower(strings.TrimRight(h, "."))
	if h == "" || len(h) > 253 {
		return "", fmt.Errorf("%w: invalid host %q", ErrInvalidRoute, host)
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("%w: invalid host label in %q", ErrInvalidRoute, host)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: invalid host label hyphen in %q", ErrInvalidRoute, host)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return "", fmt.Errorf("%w: illegal character in host %q", ErrInvalidRoute, host)
			}
		}
	}
	return h, nil
}

func normalizeLookupHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	// Strip optional :port from HTTP Host headers.
	if stripped, _, err := net.SplitHostPort(h); err == nil {
		h = stripped
	}
	return strings.ToLower(strings.TrimRight(h, "."))
}

func validateHTTPUpstream(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("%w: empty upstream", ErrInvalidRoute)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid upstream %q: %v", ErrInvalidRoute, raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: upstream scheme must be http or https, got %q", ErrInvalidRoute, u.Scheme)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%w: upstream missing host: %q", ErrInvalidRoute, raw)
	}
	return nil
}

// ValidateLoopbackURL parses rawURL and verifies that it is an http/https URL
// targeting only a loopback address (localhost, 127.0.0.0/8, or ::1).
func ValidateLoopbackURL(rawURL string) error {
	if err := validateHTTPUpstream(rawURL); err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("%w: invalid url %q: %v", ErrInvalidRoute, rawURL, err)
	}
	host := strings.ToLower(strings.TrimRight(u.Hostname(), "."))
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("%w: non-loopback host %q not allowed", ErrInvalidRoute, host)
}

// NormalizeAndValidate normalizes fields, fills zero-valued defaults for
// positive-only fields, and validates all route constraints.
func (r *Route) NormalizeAndValidate() error {
	h, err := NormalizeHost(r.Host)
	if err != nil {
		return err
	}
	r.Host = h

	r.Upstream = strings.TrimSpace(r.Upstream)
	if err := validateHTTPUpstream(r.Upstream); err != nil {
		return err
	}

	if r.Dedup == "" {
		r.Dedup = DedupEDG2
	}
	switch r.Dedup {
	case DedupEDG2, DedupZstd, DedupOff:
	default:
		return fmt.Errorf("%w: unknown dedup mode %q", ErrInvalidRoute, r.Dedup)
	}

	if r.Images == "" {
		r.Images = ImageOff
	}
	switch r.Images {
	case ImageWebP, ImageOff:
	default:
		return fmt.Errorf("%w: unknown images mode %q", ErrInvalidRoute, r.Images)
	}

	if r.ImagesWait < 0 {
		return fmt.Errorf("%w: negative images_wait %v", ErrInvalidRoute, r.ImagesWait)
	}
	if r.ImagesWait == 0 {
		r.ImagesWait = DefaultImagesWait
	}

	if r.MaxBodyMiB < 0 {
		return fmt.Errorf("%w: negative max_body_mib %d", ErrInvalidRoute, r.MaxBodyMiB)
	}
	if r.MaxBodyMiB == 0 {
		r.MaxBodyMiB = DefaultMaxBodyMiB
	}

	if r.SSECoalesceMS < 0 {
		return fmt.Errorf("%w: negative sse_coalesce_ms %d", ErrInvalidRoute, r.SSECoalesceMS)
	}

	if r.RecvWindowKiB < 0 || r.RecvWindowKiB > MaxRecvWindowKiB {
		return fmt.Errorf("%w: recv_window_kib %d out of range [1, %d]", ErrInvalidRoute, r.RecvWindowKiB, MaxRecvWindowKiB)
	}
	if r.RecvWindowKiB == 0 {
		r.RecvWindowKiB = DefaultRecvWindowKiB
	}

	r.FallbackUpstream = strings.TrimSpace(r.FallbackUpstream)
	if r.FallbackUpstream != "" {
		if err := ValidateLoopbackURL(r.FallbackUpstream); err != nil {
			return fmt.Errorf("%w: fallback_upstream: %v", ErrInvalidRoute, err)
		}
	}

	if r.CanaryPct < 0 || r.CanaryPct > 100 {
		return fmt.Errorf("%w: canary_pct %d out of range [0, 100]", ErrInvalidRoute, r.CanaryPct)
	}

	if r.OnDedupBypass != "" {
		switch r.OnDedupBypass {
		case BypassReject503, BypassZstd, BypassPlain:
		default:
			return fmt.Errorf("%w: unknown on_dedup_bypass %q", ErrInvalidRoute, r.OnDedupBypass)
		}
	}

	if r.MaxPlainBypassKiB != nil && *r.MaxPlainBypassKiB < 0 {
		return fmt.Errorf("%w: negative max_plain_bypass_kib %d", ErrInvalidRoute, *r.MaxPlainBypassKiB)
	}

	if r.MaxZstdBypassMiB != nil && *r.MaxZstdBypassMiB < 0 {
		return fmt.Errorf("%w: negative max_zstd_bypass_mib %d", ErrInvalidRoute, *r.MaxZstdBypassMiB)
	}

	r.Egresses = normalizeStringList(r.Egresses)
	r.EgressTags = normalizeStringList(r.EgressTags)

	return nil
}

// RoutesConfig represents a parsed routes.yaml file.
type RoutesConfig struct {
	Routes    []Route    `yaml:"routes" json:"routes"`
	TCPRoutes []TCPRoute `yaml:"tcp_routes,omitempty" json:"tcp_routes,omitempty"`
}

// rawRouteYAML uses pointers for fields whose valid value 0 differs from their
// non-zero default (sse_coalesce_ms=3, canary_pct=100).
type rawRouteYAML struct {
	Host              string         `yaml:"host"`
	Upstream          string         `yaml:"upstream"`
	Dedup             DedupMode      `yaml:"dedup"`
	Images            ImageMode      `yaml:"images"`
	ImagesWait        *time.Duration `yaml:"images_wait"`
	MaxBodyMiB        *int           `yaml:"max_body_mib"`
	SSECoalesceMS     *int           `yaml:"sse_coalesce_ms"`
	RecvWindowKiB     *int           `yaml:"recv_window_kib"`
	FallbackUpstream  string         `yaml:"fallback_upstream"`
	CanaryPct         *int           `yaml:"canary_pct"`
	ShadowOnly        bool           `yaml:"shadow_only"`
	StrictDedup       *bool          `yaml:"strict_dedup"`
	OnDedupBypass     BypassPolicy   `yaml:"on_dedup_bypass"`
	MaxPlainBypassKiB *int           `yaml:"max_plain_bypass_kib"`
	MaxZstdBypassMiB  *int           `yaml:"max_zstd_bypass_mib"`
	AllowUpgrade      *bool          `yaml:"allow_upgrade"`
	Egresses          []string       `yaml:"egresses"`
	EgressTags        []string       `yaml:"egress_tags"`
}

type rawRoutesConfigYAML struct {
	Routes    []rawRouteYAML `yaml:"routes"`
	TCPRoutes []TCPRoute     `yaml:"tcp_routes"`
}

// ParseRoutesYAML parses and strictly validates a routes.yaml payload.
// Duplicate hosts within the same file return ErrDuplicateHost.
func ParseRoutesYAML(data []byte) (*RoutesConfig, error) {
	var raw rawRoutesConfigYAML
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("%w: yaml parse: %v", ErrInvalidRoute, err)
	}

	cfg := &RoutesConfig{
		Routes: make([]Route, 0, len(raw.Routes)),
	}
	seen := make(map[string]struct{}, len(raw.Routes))
	for i, rr := range raw.Routes {
		r := Route{
			Host:              rr.Host,
			Upstream:          rr.Upstream,
			Dedup:             rr.Dedup,
			Images:            rr.Images,
			ImagesWait:        DefaultImagesWait,
			MaxBodyMiB:        DefaultMaxBodyMiB,
			SSECoalesceMS:     DefaultSSECoalesceMS,
			RecvWindowKiB:     DefaultRecvWindowKiB,
			FallbackUpstream:  rr.FallbackUpstream,
			CanaryPct:         DefaultCanaryPct,
			ShadowOnly:        rr.ShadowOnly,
			StrictDedup:       rr.StrictDedup,
			OnDedupBypass:     rr.OnDedupBypass,
			MaxPlainBypassKiB: rr.MaxPlainBypassKiB,
			MaxZstdBypassMiB:  rr.MaxZstdBypassMiB,
			AllowUpgrade:      rr.AllowUpgrade,
			Egresses:          rr.Egresses,
			EgressTags:        rr.EgressTags,
		}
		if rr.ImagesWait != nil {
			r.ImagesWait = *rr.ImagesWait
		}
		if rr.MaxBodyMiB != nil {
			r.MaxBodyMiB = *rr.MaxBodyMiB
		}
		if rr.SSECoalesceMS != nil {
			r.SSECoalesceMS = *rr.SSECoalesceMS
		}
		if rr.RecvWindowKiB != nil {
			r.RecvWindowKiB = *rr.RecvWindowKiB
		}
		if rr.CanaryPct != nil {
			r.CanaryPct = *rr.CanaryPct
		}
		if err := r.NormalizeAndValidate(); err != nil {
			return nil, fmt.Errorf("route[%d]: %w", i, err)
		}
		if _, dup := seen[r.Host]; dup {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateHost, r.Host)
		}
		seen[r.Host] = struct{}{}
		cfg.Routes = append(cfg.Routes, r)
	}
	if len(raw.TCPRoutes) > 0 {
		cfg.TCPRoutes = make([]TCPRoute, 0, len(raw.TCPRoutes))
		seenTCP := make(map[string]struct{}, len(raw.TCPRoutes))
		for i, tr := range raw.TCPRoutes {
			if err := tr.NormalizeAndValidate(); err != nil {
				return nil, fmt.Errorf("tcp_route[%d]: %w", i, err)
			}
			if _, dup := seenTCP[tr.Name]; dup {
				return nil, fmt.Errorf("%w: %s", ErrDuplicateTCPRoute, tr.Name)
			}
			seenTCP[tr.Name] = struct{}{}
			cfg.TCPRoutes = append(cfg.TCPRoutes, tr)
		}
	}
	return cfg, nil
}

// LoadRoutesFile reads and validates a routes.yaml file from disk.
func LoadRoutesFile(path string) (*RoutesConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("edgeproto: read routes file: %w", err)
	}
	return ParseRoutesYAML(data)
}

// RouteSyncPayload is carried inside edgemux FrameRouteSync control frames (§5.2).
type RouteSyncPayload struct {
	NodeID    string     `json:"node_id"`
	Gen       uint64     `json:"gen"`
	Routes    []Route    `json:"routes"`
	TCPRoutes []TCPRoute `json:"tcp_routes,omitempty"`
}

// EncodeRouteSync validates and encodes p as compact JSON bounded by edgemux.MaxPayloadLen.
func EncodeRouteSync(p RouteSyncPayload) ([]byte, error) {
	norm, err := validateRouteSync(p)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(norm)
	if err != nil {
		return nil, fmt.Errorf("edgeproto: encode route sync: %w", err)
	}
	if len(data) > edgemux.MaxPayloadLen {
		return nil, fmt.Errorf("%w: route sync %d > %d", ErrPayloadTooLarge, len(data), edgemux.MaxPayloadLen)
	}
	return data, nil
}

// DecodeRouteSync decodes and validates a RouteSyncPayload from compact JSON.
func DecodeRouteSync(data []byte) (RouteSyncPayload, error) {
	if len(data) == 0 || len(data) > edgemux.MaxPayloadLen {
		return RouteSyncPayload{}, fmt.Errorf("%w: route sync size %d", ErrInvalidRoute, len(data))
	}
	var p RouteSyncPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return RouteSyncPayload{}, fmt.Errorf("%w: decode route sync: %v", ErrInvalidRoute, err)
	}
	return validateRouteSync(p)
}

func validateRouteSync(p RouteSyncPayload) (RouteSyncPayload, error) {
	if err := ValidateNodeID(p.NodeID); err != nil {
		return RouteSyncPayload{}, err
	}
	out := RouteSyncPayload{
		NodeID: p.NodeID,
		Gen:    p.Gen,
		Routes: make([]Route, 0, len(p.Routes)),
	}
	seen := make(map[string]struct{}, len(p.Routes))
	for i := range p.Routes {
		r := p.Routes[i]
		if err := r.NormalizeAndValidate(); err != nil {
			return RouteSyncPayload{}, fmt.Errorf("route[%d]: %w", i, err)
		}
		if _, dup := seen[r.Host]; dup {
			return RouteSyncPayload{}, fmt.Errorf("%w: %s", ErrDuplicateHost, r.Host)
		}
		seen[r.Host] = struct{}{}
		out.Routes = append(out.Routes, r)
	}
	if len(p.TCPRoutes) > 0 {
		out.TCPRoutes = make([]TCPRoute, 0, len(p.TCPRoutes))
		seenTCP := make(map[string]struct{}, len(p.TCPRoutes))
		for i := range p.TCPRoutes {
			tr := p.TCPRoutes[i]
			if err := tr.NormalizeAndValidate(); err != nil {
				return RouteSyncPayload{}, fmt.Errorf("tcp_route[%d]: %w", i, err)
			}
			if _, dup := seenTCP[tr.Name]; dup {
				return RouteSyncPayload{}, fmt.Errorf("%w: %s", ErrDuplicateTCPRoute, tr.Name)
			}
			seenTCP[tr.Name] = struct{}{}
			out.TCPRoutes = append(out.TCPRoutes, tr)
		}
	}
	return out, nil
}

// RouteBinding is a value-copied route snapshot bound to a single stream at OPEN time.
type RouteBinding struct {
	Route  Route
	NodeID string
	Gen    uint64
}

// TCPBinding is a value-copied TCP route snapshot bound to a single stream at OPEN time.
type TCPBinding struct {
	Route  TCPRoute
	NodeID string
	Gen    uint64
}

// RouteRegistry maintains the edge-side host -> RouteBinding and tcp_name -> TCPBinding
// tables partitioned by node_id namespace with strict single-owner enforcement (§2, §5.2).
type RouteRegistry struct {
	mu        sync.RWMutex
	byHost    map[string]RouteBinding
	byNode    map[string]map[string]struct{}
	tcpByName map[string]TCPBinding
	tcpByNode map[string]map[string]struct{}
	nodeGen   map[string]uint64
}

// NewRouteRegistry creates an empty RouteRegistry.
func NewRouteRegistry() *RouteRegistry {
	return &RouteRegistry{
		byHost:    make(map[string]RouteBinding),
		byNode:    make(map[string]map[string]struct{}),
		tcpByName: make(map[string]TCPBinding),
		tcpByNode: make(map[string]map[string]struct{}),
		nodeGen:   make(map[string]uint64),
	}
}

// ApplySync atomically replaces all routes owned by payload.NodeID.
// If any host in payload.Routes or name in payload.TCPRoutes is currently owned
// by a different node_id, ApplySync returns ErrHostConflict / ErrTCPRouteConflict
// and leaves the existing table untouched.
func (reg *RouteRegistry) ApplySync(payload RouteSyncPayload) error {
	return reg.ApplySyncWithTakeover(payload, nil)
}

// ApplySyncWithTakeover atomically replaces all routes owned by payload.NodeID.
// When a host or TCP route is currently owned by a different node_id and
// isOwnerOffline(oldNodeID) returns true, ownership is released from the offline
// node and smoothly transferred to payload.NodeID. If any conflicting owner is
// still online (or isOwnerOffline is nil), ErrHostConflict / ErrTCPRouteConflict
// is returned and the table is left untouched.
func (reg *RouteRegistry) ApplySyncWithTakeover(payload RouteSyncPayload, isOwnerOffline func(oldNodeID string) bool) error {
	norm, err := validateRouteSync(payload)
	if err != nil {
		return err
	}

	reg.mu.Lock()
	defer reg.mu.Unlock()

	type takeover struct {
		key       string
		oldNodeID string
	}
	var hostTakeovers []takeover
	var tcpTakeovers []takeover
	var offlineCache map[string]bool

	checkOffline := func(oldNodeID string) bool {
		if isOwnerOffline == nil {
			return false
		}
		if offlineCache == nil {
			offlineCache = make(map[string]bool)
		}
		offline, cached := offlineCache[oldNodeID]
		if !cached {
			offline = isOwnerOffline(oldNodeID)
			offlineCache[oldNodeID] = offline
		}
		return offline
	}

	// Single-owner preflight check before mutating any state.
	for _, r := range norm.Routes {
		if existing, ok := reg.byHost[r.Host]; ok && existing.NodeID != norm.NodeID {
			if !checkOffline(existing.NodeID) {
				return fmt.Errorf("%w: host %q owned by %q, rejected for %q",
					ErrHostConflict, r.Host, existing.NodeID, norm.NodeID)
			}
			hostTakeovers = append(hostTakeovers, takeover{key: r.Host, oldNodeID: existing.NodeID})
		}
	}
	for _, tr := range norm.TCPRoutes {
		if existing, ok := reg.tcpByName[tr.Name]; ok && existing.NodeID != norm.NodeID {
			if !checkOffline(existing.NodeID) {
				return fmt.Errorf("%w: tcp route %q owned by %q, rejected for %q",
					ErrTCPRouteConflict, tr.Name, existing.NodeID, norm.NodeID)
			}
			tcpTakeovers = append(tcpTakeovers, takeover{key: tr.Name, oldNodeID: existing.NodeID})
		}
	}

	// Release taken-over HTTP hosts from their offline previous owners.
	for _, tk := range hostTakeovers {
		delete(reg.byHost, tk.key)
		if oldHosts, ok := reg.byNode[tk.oldNodeID]; ok {
			delete(oldHosts, tk.key)
			if len(oldHosts) == 0 {
				delete(reg.byNode, tk.oldNodeID)
				if len(reg.tcpByNode[tk.oldNodeID]) == 0 {
					delete(reg.nodeGen, tk.oldNodeID)
				}
			}
		}
	}

	// Release taken-over TCP routes from their offline previous owners.
	for _, tk := range tcpTakeovers {
		delete(reg.tcpByName, tk.key)
		if oldTCP, ok := reg.tcpByNode[tk.oldNodeID]; ok {
			delete(oldTCP, tk.key)
			if len(oldTCP) == 0 {
				delete(reg.tcpByNode, tk.oldNodeID)
				if len(reg.byNode[tk.oldNodeID]) == 0 {
					delete(reg.nodeGen, tk.oldNodeID)
				}
			}
		}
	}

	// Remove old HTTP hosts previously owned by this node.
	if oldHosts, ok := reg.byNode[norm.NodeID]; ok {
		for h := range oldHosts {
			delete(reg.byHost, h)
		}
	}
	// Remove old TCP routes previously owned by this node.
	if oldTCP, ok := reg.tcpByNode[norm.NodeID]; ok {
		for name := range oldTCP {
			delete(reg.tcpByName, name)
		}
	}

	if len(norm.Routes) == 0 {
		delete(reg.byNode, norm.NodeID)
	} else {
		newHosts := make(map[string]struct{}, len(norm.Routes))
		for _, r := range norm.Routes {
			newHosts[r.Host] = struct{}{}
			reg.byHost[r.Host] = RouteBinding{
				Route:  cloneRoute(r),
				NodeID: norm.NodeID,
				Gen:    norm.Gen,
			}
		}
		reg.byNode[norm.NodeID] = newHosts
	}

	if len(norm.TCPRoutes) == 0 {
		delete(reg.tcpByNode, norm.NodeID)
	} else {
		newTCP := make(map[string]struct{}, len(norm.TCPRoutes))
		for _, tr := range norm.TCPRoutes {
			newTCP[tr.Name] = struct{}{}
			reg.tcpByName[tr.Name] = TCPBinding{
				Route:  cloneTCPRoute(tr),
				NodeID: norm.NodeID,
				Gen:    norm.Gen,
			}
		}
		reg.tcpByNode[norm.NodeID] = newTCP
	}

	reg.nodeGen[norm.NodeID] = norm.Gen
	return nil
}

// Lookup returns a value copy of the RouteBinding for host (stripping any
// optional :port and normalizing case/trailing dots).
func (reg *RouteRegistry) Lookup(host string) (RouteBinding, bool) {
	key := normalizeLookupHost(host)
	if key == "" {
		return RouteBinding{}, false
	}
	reg.mu.RLock()
	binding, ok := reg.byHost[key]
	reg.mu.RUnlock()
	if ok {
		binding.Route = cloneRoute(binding.Route)
	}
	return binding, ok
}

// LookupTCP returns a value copy of the TCPBinding for name.
func (reg *RouteRegistry) LookupTCP(name string) (TCPBinding, bool) {
	if name == "" {
		return TCPBinding{}, false
	}
	reg.mu.RLock()
	binding, ok := reg.tcpByName[name]
	reg.mu.RUnlock()
	if ok {
		binding.Route = cloneTCPRoute(binding.Route)
	}
	return binding, ok
}

// RemoveNode removes all HTTP and TCP routes belonging to nodeID (e.g., when
// all Carriers for that node are offline) and returns the number of removed routes.
func (reg *RouteRegistry) RemoveNode(nodeID string) int {
	reg.mu.Lock()
	defer reg.mu.Unlock()

	count := 0
	if hosts, ok := reg.byNode[nodeID]; ok {
		count += len(hosts)
		for h := range hosts {
			delete(reg.byHost, h)
		}
		delete(reg.byNode, nodeID)
	}
	if tcpNames, ok := reg.tcpByNode[nodeID]; ok {
		count += len(tcpNames)
		for name := range tcpNames {
			delete(reg.tcpByName, name)
		}
		delete(reg.tcpByNode, nodeID)
	}
	delete(reg.nodeGen, nodeID)
	return count
}

// Snapshot returns a sorted copy of all active HTTP route bindings.
func (reg *RouteRegistry) Snapshot() []RouteBinding {
	reg.mu.RLock()
	out := make([]RouteBinding, 0, len(reg.byHost))
	for _, b := range reg.byHost {
		b.Route = cloneRoute(b.Route)
		out = append(out, b)
	}
	reg.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].Route.Host < out[j].Route.Host
	})
	return out
}

// TCPSnapshot returns a sorted copy of all active TCP route bindings.
func (reg *RouteRegistry) TCPSnapshot() []TCPBinding {
	reg.mu.RLock()
	out := make([]TCPBinding, 0, len(reg.tcpByName))
	for _, b := range reg.tcpByName {
		b.Route = cloneTCPRoute(b.Route)
		out = append(out, b)
	}
	reg.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].Route.Name < out[j].Route.Name
	})
	return out
}

// ExportSnapshot returns a deterministic per-node snapshot of all active HTTP
// and TCP routes suitable for hot-state handoff (e.g., SIGUSR2 L3a upgrade).
func (reg *RouteRegistry) ExportSnapshot() []RouteSyncPayload {
	reg.mu.RLock()
	defer reg.mu.RUnlock()

	nodeSet := make(map[string]struct{}, len(reg.byNode)+len(reg.tcpByNode))
	for nodeID := range reg.byNode {
		nodeSet[nodeID] = struct{}{}
	}
	for nodeID := range reg.tcpByNode {
		nodeSet[nodeID] = struct{}{}
	}
	nodeIDs := make([]string, 0, len(nodeSet))
	for nodeID := range nodeSet {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Strings(nodeIDs)

	out := make([]RouteSyncPayload, 0, len(nodeIDs))
	for _, nodeID := range nodeIDs {
		hosts := reg.byNode[nodeID]
		routes := make([]Route, 0, len(hosts))
		for h := range hosts {
			if b, ok := reg.byHost[h]; ok {
				routes = append(routes, cloneRoute(b.Route))
			}
		}
		sort.Slice(routes, func(i, j int) bool {
			return routes[i].Host < routes[j].Host
		})

		tcpNames := reg.tcpByNode[nodeID]
		var tcpRoutes []TCPRoute
		if len(tcpNames) > 0 {
			tcpRoutes = make([]TCPRoute, 0, len(tcpNames))
			for name := range tcpNames {
				if b, ok := reg.tcpByName[name]; ok {
					tcpRoutes = append(tcpRoutes, cloneTCPRoute(b.Route))
				}
			}
			sort.Slice(tcpRoutes, func(i, j int) bool {
				return tcpRoutes[i].Name < tcpRoutes[j].Name
			})
		}

		out = append(out, RouteSyncPayload{
			NodeID:    nodeID,
			Gen:       reg.nodeGen[nodeID],
			Routes:    routes,
			TCPRoutes: tcpRoutes,
		})
	}
	return out
}

// RestoreSnapshot atomically replaces the entire registry state with payloads.
// If any payload is invalid, contains duplicate node IDs, or has host/TCP route
// conflicts across nodes, RestoreSnapshot returns an error and leaves the registry untouched.
func (reg *RouteRegistry) RestoreSnapshot(payloads []RouteSyncPayload) error {
	newByHost := make(map[string]RouteBinding)
	newByNode := make(map[string]map[string]struct{}, len(payloads))
	newTCPByName := make(map[string]TCPBinding)
	newTCPByNode := make(map[string]map[string]struct{}, len(payloads))
	newNodeGen := make(map[string]uint64, len(payloads))

	for i, p := range payloads {
		norm, err := validateRouteSync(p)
		if err != nil {
			return fmt.Errorf("snapshot[%d]: %w", i, err)
		}
		if _, dupNode := newNodeGen[norm.NodeID]; dupNode {
			return fmt.Errorf("%w: duplicate node_id %q in snapshot", ErrInvalidRoute, norm.NodeID)
		}
		newNodeGen[norm.NodeID] = norm.Gen
		if len(norm.Routes) > 0 {
			hosts := make(map[string]struct{}, len(norm.Routes))
			for _, r := range norm.Routes {
				if existing, conflict := newByHost[r.Host]; conflict {
					return fmt.Errorf("%w: host %q owned by %q, rejected for %q",
						ErrHostConflict, r.Host, existing.NodeID, norm.NodeID)
				}
				hosts[r.Host] = struct{}{}
				newByHost[r.Host] = RouteBinding{
					Route:  cloneRoute(r),
					NodeID: norm.NodeID,
					Gen:    norm.Gen,
				}
			}
			newByNode[norm.NodeID] = hosts
		}
		if len(norm.TCPRoutes) > 0 {
			tcpNames := make(map[string]struct{}, len(norm.TCPRoutes))
			for _, tr := range norm.TCPRoutes {
				if existing, conflict := newTCPByName[tr.Name]; conflict {
					return fmt.Errorf("%w: tcp route %q owned by %q, rejected for %q",
						ErrTCPRouteConflict, tr.Name, existing.NodeID, norm.NodeID)
				}
				tcpNames[tr.Name] = struct{}{}
				newTCPByName[tr.Name] = TCPBinding{
					Route:  cloneTCPRoute(tr),
					NodeID: norm.NodeID,
					Gen:    norm.Gen,
				}
			}
			newTCPByNode[norm.NodeID] = tcpNames
		}
	}

	reg.mu.Lock()
	reg.byHost = newByHost
	reg.byNode = newByNode
	reg.tcpByName = newTCPByName
	reg.tcpByNode = newTCPByNode
	reg.nodeGen = newNodeGen
	reg.mu.Unlock()
	return nil
}
