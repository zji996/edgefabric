package edge

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/zji996/edgefabric/pkg/edg2"
	"github.com/zji996/edgefabric/internal/edgeproto"
)

const codingGzip = "gzip"

type plainBypassReason int

const (
	bypassReasonRouteOff plainBypassReason = iota
	bypassReasonSmallBody
	bypassReasonBusy
	bypassReasonChunkedLegacy
	bypassReasonZstdBudget
	bypassReasonCEOther
	bypassReasonNonEDG2Method
	bypassReasonLANForceRaw
	numPlainBypassReasons
)

var plainBypassReasonNames = [numPlainBypassReasons]string{
	bypassReasonRouteOff:      "route_off",
	bypassReasonSmallBody:     "small_body",
	bypassReasonBusy:          "busy",
	bypassReasonChunkedLegacy: "chunked_legacy",
	bypassReasonZstdBudget:    "zstd_budget",
	bypassReasonCEOther:       "ce_other",
	bypassReasonNonEDG2Method: "non_edg2_method",
	bypassReasonLANForceRaw:   "lan_force_raw",
}

type zstdBypassReason int

const (
	zstdBypassBusy zstdBypassReason = iota
	zstdBypassCEOther
	numZstdBypassReasons
)

var zstdBypassReasonNames = [numZstdBypassReasons]string{
	zstdBypassBusy:    "busy",
	zstdBypassCEOther: "ce_other",
}

type reject503Reason int

const (
	reject503Busy reject503Reason = iota
	reject503CEOther
	reject503ZstdBypassTooLarge
	reject503RouteOffStrict
	reject503UpgradeDisallowed
	reject503LANForceRaw
	numReject503Reasons
)

var reject503ReasonNames = [numReject503Reasons]string{
	reject503Busy:               "busy",
	reject503CEOther:            "ce_other",
	reject503ZstdBypassTooLarge: "zstd_bypass_too_large",
	reject503RouteOffStrict:     "route_off_strict",
	reject503UpgradeDisallowed:  "upgrade_disallowed",
	reject503LANForceRaw:        "lan_force_raw",
}

// effectivePolicy holds the resolved strictest(edge.Config, route) guardrail
// policy applied to a single front request.
type effectivePolicy struct {
	StrictDedup         bool
	OnDedupBypass       edgeproto.BypassPolicy
	MaxPlainBypassBytes int64 // < 0 means unbounded (non-strict default)
	MaxZstdBypassBytes  int64
	AllowUpgrade        bool
	RetryAfterSeconds   int
}

func bypassStrictness(p edgeproto.BypassPolicy) int {
	switch p {
	case edgeproto.BypassReject503:
		return 3
	case edgeproto.BypassZstd:
		return 2
	case edgeproto.BypassPlain:
		return 1
	default:
		return 0
	}
}

func strictestBypassPolicy(a, b edgeproto.BypassPolicy) edgeproto.BypassPolicy {
	if bypassStrictness(b) > bypassStrictness(a) {
		return b
	}
	return a
}

// effectiveGuardrail computes strictest(cfg, route):
//   - StrictDedup is true if either side enables strict_dedup.
//   - OnDedupBypass takes the stricter of the two (reject_503 > zstd > plain).
//   - MaxPlainBypassBytes and MaxZstdBypassBytes take the smaller configured cap.
//   - Under StrictDedup, AllowUpgrade defaults to false unless route explicitly
//     sets allow_upgrade: true.
func effectiveGuardrail(cfg Config, route edgeproto.Route) effectivePolicy {
	routeStrict := route.StrictDedup != nil && *route.StrictDedup
	strict := cfg.StrictDedup || routeStrict

	edgeBypass := cfg.OnDedupBypass
	if edgeBypass == "" {
		if cfg.StrictDedup {
			edgeBypass = edgeproto.BypassReject503
		} else {
			edgeBypass = edgeproto.BypassPlain
		}
	}
	routeBypass := route.OnDedupBypass
	if routeBypass == "" && routeStrict {
		routeBypass = edgeproto.BypassReject503
	}
	onBypass := strictestBypassPolicy(edgeBypass, routeBypass)
	if onBypass == "" {
		if strict {
			onBypass = edgeproto.BypassReject503
		} else {
			onBypass = edgeproto.BypassPlain
		}
	}

	// Plain bypass cap: take the smallest cap among sides that constrain it.
	hasEdgePlainCap := cfg.StrictDedup || cfg.MaxPlainBypassKiB > 0
	hasRoutePlainCap := routeStrict || route.MaxPlainBypassKiB != nil
	var maxPlainBytes int64 = -1
	if hasEdgePlainCap {
		kib := cfg.MaxPlainBypassKiB
		if kib < 0 {
			kib = 0
		}
		maxPlainBytes = int64(kib) << 10
	}
	if hasRoutePlainCap {
		var routeKiB int
		if route.MaxPlainBypassKiB != nil {
			routeKiB = *route.MaxPlainBypassKiB
			if routeKiB < 0 {
				routeKiB = 0
			}
		}
		routeBytes := int64(routeKiB) << 10
		if maxPlainBytes < 0 || routeBytes < maxPlainBytes {
			maxPlainBytes = routeBytes
		}
	}

	// Zstd bypass cap: default 8 MiB, tightened by route if smaller.
	zstdMiB := cfg.MaxZstdBypassMiB
	if zstdMiB <= 0 {
		zstdMiB = DefaultMaxZstdBypassMiB
	}
	if route.MaxZstdBypassMiB != nil && *route.MaxZstdBypassMiB >= 0 && *route.MaxZstdBypassMiB < zstdMiB {
		zstdMiB = *route.MaxZstdBypassMiB
	}
	maxZstdBytes := int64(zstdMiB) << 20

	// Upgrade policy: under strict_dedup, disallowed unless route explicitly allows it.
	var allowUpgrade bool
	if route.AllowUpgrade != nil {
		allowUpgrade = *route.AllowUpgrade
	} else {
		allowUpgrade = !strict
	}

	retryAfter := cfg.RetryAfterSeconds
	if retryAfter <= 0 {
		retryAfter = DefaultRetryAfterSeconds
	}

	return effectivePolicy{
		StrictDedup:         strict,
		OnDedupBypass:       onBypass,
		MaxPlainBypassBytes: maxPlainBytes,
		MaxZstdBypassBytes:  maxZstdBytes,
		AllowUpgrade:        allowUpgrade,
		RetryAfterSeconds:   retryAfter,
	}
}

// parseContentEncoding inspects raw Content-Encoding header values and returns
// "" for no coding, "zstd" for single zstd, "gzip" for single gzip, and "other"
// for any unsupported or stacked coding.
func parseContentEncoding(values []string) string {
	switch {
	case len(values) == 0:
		return ""
	case len(values) == 1:
		v := strings.TrimSpace(values[0])
		switch {
		case v == "":
			return ""
		case strings.EqualFold(v, edg2.CodingZstd):
			return edg2.CodingZstd
		case strings.EqualFold(v, codingGzip):
			return codingGzip
		}
	}
	return "other"
}

func writeGuardrail503(w http.ResponseWriter, retryAfterSec int, ns *NodeEncoderState, reason reject503Reason) {
	ns.recordReject503(reason)
	if retryAfterSec <= 0 {
		retryAfterSec = DefaultRetryAfterSeconds
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))
	http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
}

func writeUpgradeForbidden(w http.ResponseWriter, ns *NodeEncoderState) {
	ns.recordReject503(reject503UpgradeDisallowed)
	http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
}
