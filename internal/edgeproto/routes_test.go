package edgeproto

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseRoutesYAMLDefaultsAndOverrides(t *testing.T) {
	yamlData := `
routes:
  - host: "API.Example.COM."
    upstream: "http://127.0.0.1:8080"
  - host: "files.example.com"
    upstream: "https://198.51.100.12:8443"
    dedup: off
    images: webp
    images_wait: 750ms
    max_body_mib: 64
    sse_coalesce_ms: 0
    recv_window_kib: 2048
    fallback_upstream: "http://127.0.0.1:18080"
    canary_pct: 0
    shadow_only: true
`
	cfg, err := ParseRoutesYAML([]byte(yamlData))
	if err != nil {
		t.Fatalf("ParseRoutesYAML: %v", err)
	}
	if len(cfg.Routes) != 2 {
		t.Fatalf("got %d routes, want 2", len(cfg.Routes))
	}

	r0 := cfg.Routes[0]
	if r0.Host != "api.example.com" {
		t.Fatalf("r0.Host = %q, want api.example.com", r0.Host)
	}
	if r0.Dedup != DedupEDG2 || r0.Images != ImageOff || r0.ImagesWait != 500*time.Millisecond {
		t.Fatalf("r0 defaults mismatch: %+v", r0)
	}
	if r0.MaxBodyMiB != 32 || r0.SSECoalesceMS != 3 || r0.RecvWindowKiB != 512 || r0.CanaryPct != 100 || r0.ShadowOnly {
		t.Fatalf("r0 numeric defaults mismatch: %+v", r0)
	}

	r1 := cfg.Routes[1]
	if r1.Dedup != DedupOff || r1.Images != ImageWebP || r1.ImagesWait != 750*time.Millisecond {
		t.Fatalf("r1 overrides mismatch: %+v", r1)
	}
	if r1.MaxBodyMiB != 64 || r1.SSECoalesceMS != 0 || r1.RecvWindowKiB != 2048 || r1.CanaryPct != 0 || !r1.ShadowOnly {
		t.Fatalf("r1 numeric overrides mismatch: %+v", r1)
	}
	if r1.FallbackUpstream != "http://127.0.0.1:18080" {
		t.Fatalf("r1.FallbackUpstream = %q", r1.FallbackUpstream)
	}
}

func TestParseRoutesYAMLValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr error
	}{
		{
			name: "duplicate host after normalization",
			yaml: `
routes:
  - host: "api.example.com"
    upstream: "http://127.0.0.1:8080"
  - host: "API.EXAMPLE.COM."
    upstream: "http://127.0.0.1:8081"
`,
			wantErr: ErrDuplicateHost,
		},
		{
			name: "host with scheme",
			yaml: `
routes:
  - host: "https://api.example.com"
    upstream: "http://127.0.0.1:8080"
`,
			wantErr: ErrInvalidRoute,
		},
		{
			name: "udp upstream forbidden",
			yaml: `
routes:
  - host: "api.example.com"
    upstream: "udp://127.0.0.1:9000"
`,
			wantErr: ErrInvalidRoute,
		},
		{
			name: "unknown dedup mode",
			yaml: `
routes:
  - host: "api.example.com"
    upstream: "http://127.0.0.1:8080"
    dedup: snappy
`,
			wantErr: ErrInvalidRoute,
		},
		{
			name: "unknown image mode",
			yaml: `
routes:
  - host: "api.example.com"
    upstream: "http://127.0.0.1:8080"
    images: avif
`,
			wantErr: ErrInvalidRoute,
		},
		{
			name: "recv window exceeds 2 MiB",
			yaml: `
routes:
  - host: "api.example.com"
    upstream: "http://127.0.0.1:8080"
    recv_window_kib: 4096
`,
			wantErr: ErrInvalidRoute,
		},
		{
			name: "canary pct out of range",
			yaml: `
routes:
  - host: "api.example.com"
    upstream: "http://127.0.0.1:8080"
    canary_pct: 101
`,
			wantErr: ErrInvalidRoute,
		},
		{
			name: "invalid fallback upstream",
			yaml: `
routes:
  - host: "api.example.com"
    upstream: "http://127.0.0.1:8080"
    fallback_upstream: "socks5://127.0.0.1:1080"
`,
			wantErr: ErrInvalidRoute,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseRoutesYAML([]byte(tc.yaml))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestLoadRoutesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "routes.yaml")
	if err := os.WriteFile(path, []byte("routes:\n  - host: a.example.com\n    upstream: http://127.0.0.1:8000\n"), 0o600); err != nil {
		t.Fatalf("write routes.yaml: %v", err)
	}
	cfg, err := LoadRoutesFile(path)
	if err != nil {
		t.Fatalf("LoadRoutesFile: %v", err)
	}
	if len(cfg.Routes) != 1 || cfg.Routes[0].Host != "a.example.com" {
		t.Fatalf("unexpected routes: %+v", cfg.Routes)
	}
}

func TestRouteSyncRoundTripAndRegistryIsolation(t *testing.T) {
	rA1 := DefaultRoute()
	rA1.Host = "API2.Example.Com."
	rA1.Upstream = "http://127.0.0.1:8001"
	rA1.SSECoalesceMS = 0
	rA1.CanaryPct = 25

	payload := RouteSyncPayload{
		NodeID: "lan-8-12",
		Gen:    1,
		Routes: []Route{rA1},
	}

	raw, err := EncodeRouteSync(payload)
	if err != nil {
		t.Fatalf("EncodeRouteSync: %v", err)
	}
	decoded, err := DecodeRouteSync(raw)
	if err != nil {
		t.Fatalf("DecodeRouteSync: %v", err)
	}
	if decoded.NodeID != "lan-8-12" || decoded.Gen != 1 || len(decoded.Routes) != 1 {
		t.Fatalf("unexpected decoded payload: %+v", decoded)
	}
	if decoded.Routes[0].Host != "api2.example.com" || decoded.Routes[0].SSECoalesceMS != 0 || decoded.Routes[0].CanaryPct != 25 {
		t.Fatalf("decoded route fields lost: %+v", decoded.Routes[0])
	}

	reg := NewRouteRegistry()
	if err := reg.ApplySync(decoded); err != nil {
		t.Fatalf("ApplySync node A: %v", err)
	}

	// Lookup normalizes host and strips :port.
	snap1, ok := reg.Lookup("API2.EXAMPLE.COM:443")
	if !ok {
		t.Fatalf("Lookup failed")
	}
	if snap1.NodeID != "lan-8-12" || snap1.Gen != 1 || snap1.Route.Upstream != "http://127.0.0.1:8001" {
		t.Fatalf("unexpected binding: %+v", snap1)
	}

	// Cross-node host hijacking must fail with ErrHostConflict and preserve original route.
	rBConflict := DefaultRoute()
	rBConflict.Host = "api2.example.com"
	rBConflict.Upstream = "http://198.51.100.6:9000"
	rBOther := DefaultRoute()
	rBOther.Host = "lingualink.example.com"
	rBOther.Upstream = "http://198.51.100.6:9001"

	err = reg.ApplySync(RouteSyncPayload{
		NodeID: "lan-8-6",
		Gen:    1,
		Routes: []Route{rBOther, rBConflict},
	})
	if !errors.Is(err, ErrHostConflict) {
		t.Fatalf("expected ErrHostConflict, got %v", err)
	}
	// Atomicity: neither conflicting nor non-conflicting route from failed sync should be added.
	if _, exists := reg.Lookup("lingualink.example.com"); exists {
		t.Fatalf("failed sync partially applied lingualink.example.com")
	}
	if b, ok := reg.Lookup("api2.example.com"); !ok || b.NodeID != "lan-8-12" {
		t.Fatalf("original route damaged after conflict: %+v, ok=%v", b, ok)
	}

	// Same node can atomically update its route set (new upstream + Gen=2).
	rA1v2 := DefaultRoute()
	rA1v2.Host = "api2.example.com"
	rA1v2.Upstream = "http://127.0.0.1:8002"
	if err := reg.ApplySync(RouteSyncPayload{
		NodeID: "lan-8-12",
		Gen:    2,
		Routes: []Route{rA1v2},
	}); err != nil {
		t.Fatalf("same-node update failed: %v", err)
	}

	// Stream-level snapshot isolation: snap1 still holds Gen=1 and old upstream.
	if snap1.Gen != 1 || snap1.Route.Upstream != "http://127.0.0.1:8001" {
		t.Fatalf("existing snapshot was mutated: %+v", snap1)
	}
	snap2, ok := reg.Lookup("api2.example.com")
	if !ok || snap2.Gen != 2 || snap2.Route.Upstream != "http://127.0.0.1:8002" {
		t.Fatalf("updated lookup mismatch: %+v, ok=%v", snap2, ok)
	}
	// Mutating returned snapshot must not affect registry.
	snap2.Route.Upstream = "http://mutated"
	snap3, _ := reg.Lookup("api2.example.com")
	if snap3.Route.Upstream != "http://127.0.0.1:8002" {
		t.Fatalf("registry mutated via returned binding")
	}

	// RemoveNode cleans up all routes for lan-8-12, freeing host for another node.
	if removed := reg.RemoveNode("lan-8-12"); removed != 1 {
		t.Fatalf("RemoveNode removed %d, want 1", removed)
	}
	if _, ok := reg.Lookup("api2.example.com"); ok {
		t.Fatalf("route still present after RemoveNode")
	}
}

func TestValidateLoopbackURL(t *testing.T) {
	valid := []string{
		"http://127.0.0.1:18080",
		"https://127.0.0.1:8443/fallback",
		"http://127.0.0.2:8080",
		"http://[::1]:18080",
		"https://[::1]:8443",
		"http://localhost:8080",
		"https://LOCALHOST.:8443",
	}
	for _, u := range valid {
		if err := ValidateLoopbackURL(u); err != nil {
			t.Errorf("ValidateLoopbackURL(%q) unexpected error: %v", u, err)
		}
	}

	invalid := []string{
		"",
		"http://169.254.169.254/latest/meta-data/",
		"http://169.254.169.254:80",
		"http://8.8.8.8:8080",
		"https://1.1.1.1",
		"http://198.51.100.10:8080",
		"http://0.0.0.0:8080",
		"http://[::]:8080",
		"https://example.com/fallback",
		"ftp://127.0.0.1:21",
	}
	for _, u := range invalid {
		if err := ValidateLoopbackURL(u); !errors.Is(err, ErrInvalidRoute) {
			t.Errorf("ValidateLoopbackURL(%q) got err=%v, want ErrInvalidRoute", u, err)
		}
	}

	// Ensure ParseRoutesYAML and DecodeRouteSync reject non-loopback fallback_upstream.
	for _, badFB := range []string{"http://169.254.169.254/latest/meta-data", "http://8.8.8.8:8080"} {
		yamlData := "routes:\n  - host: api.example.com\n    upstream: http://127.0.0.1:8080\n    fallback_upstream: " + badFB + "\n"
		if _, err := ParseRoutesYAML([]byte(yamlData)); !errors.Is(err, ErrInvalidRoute) {
			t.Fatalf("ParseRoutesYAML(fallback=%q) got err=%v, want ErrInvalidRoute", badFB, err)
		}
		r := DefaultRoute()
		r.Host = "api.example.com"
		r.Upstream = "http://127.0.0.1:8080"
		r.FallbackUpstream = badFB
		if _, err := EncodeRouteSync(RouteSyncPayload{NodeID: "lan-1", Gen: 1, Routes: []Route{r}}); !errors.Is(err, ErrInvalidRoute) {
			t.Fatalf("EncodeRouteSync(fallback=%q) got err=%v, want ErrInvalidRoute", badFB, err)
		}
	}
}

func TestRouteRegistryApplySyncWithTakeover(t *testing.T) {
	reg := NewRouteRegistry()

	r1 := DefaultRoute()
	r1.Host = "api.example.com"
	r1.Upstream = "http://127.0.0.1:8001"
	r2 := DefaultRoute()
	r2.Host = "keep.example.com"
	r2.Upstream = "http://127.0.0.1:8002"

	if err := reg.ApplySync(RouteSyncPayload{
		NodeID: "node-old",
		Gen:    1,
		Routes: []Route{r1, r2},
	}); err != nil {
		t.Fatalf("ApplySync node-old: %v", err)
	}

	rTake := DefaultRoute()
	rTake.Host = "api.example.com"
	rTake.Upstream = "http://127.0.0.1:9001"
	rNew := DefaultRoute()
	rNew.Host = "new.example.com"
	rNew.Upstream = "http://127.0.0.1:9002"

	// When old owner is still online, takeover must fail with ErrHostConflict and remain atomic.
	err := reg.ApplySyncWithTakeover(RouteSyncPayload{
		NodeID: "node-new",
		Gen:    1,
		Routes: []Route{rNew, rTake},
	}, func(oldNodeID string) bool { return false })
	if !errors.Is(err, ErrHostConflict) {
		t.Fatalf("online owner takeover got err=%v, want ErrHostConflict", err)
	}
	if _, ok := reg.Lookup("new.example.com"); ok {
		t.Fatalf("failed takeover partially applied new.example.com")
	}
	if b, ok := reg.Lookup("api.example.com"); !ok || b.NodeID != "node-old" {
		t.Fatalf("original binding damaged: %+v, ok=%v", b, ok)
	}

	// When old owner is offline, takeover succeeds smoothly while preserving uncontested hosts.
	err = reg.ApplySyncWithTakeover(RouteSyncPayload{
		NodeID: "node-new",
		Gen:    2,
		Routes: []Route{rNew, rTake},
	}, func(oldNodeID string) bool { return oldNodeID == "node-old" })
	if err != nil {
		t.Fatalf("offline owner takeover failed: %v", err)
	}

	bAPI, ok := reg.Lookup("api.example.com")
	if !ok || bAPI.NodeID != "node-new" || bAPI.Gen != 2 || bAPI.Route.Upstream != "http://127.0.0.1:9001" {
		t.Fatalf("taken-over host mismatch: %+v, ok=%v", bAPI, ok)
	}
	bNew, ok := reg.Lookup("new.example.com")
	if !ok || bNew.NodeID != "node-new" {
		t.Fatalf("new host mismatch: %+v, ok=%v", bNew, ok)
	}
	bKeep, ok := reg.Lookup("keep.example.com")
	if !ok || bKeep.NodeID != "node-old" {
		t.Fatalf("uncontested host on node-old damaged: %+v, ok=%v", bKeep, ok)
	}

	// Taking over node-old's last remaining host cleans up node-old completely.
	rTakeLast := DefaultRoute()
	rTakeLast.Host = "keep.example.com"
	rTakeLast.Upstream = "http://127.0.0.1:9003"
	if err := reg.ApplySyncWithTakeover(RouteSyncPayload{
		NodeID: "node-new",
		Gen:    3,
		Routes: []Route{rNew, rTake, rTakeLast},
	}, func(oldNodeID string) bool { return oldNodeID == "node-old" }); err != nil {
		t.Fatalf("takeover last host failed: %v", err)
	}
	snap := reg.ExportSnapshot()
	if len(snap) != 1 || snap[0].NodeID != "node-new" || len(snap[0].Routes) != 3 {
		t.Fatalf("expected only node-new with 3 routes after full takeover, got %+v", snap)
	}
}

func TestRouteRegistryExportAndRestoreSnapshot(t *testing.T) {
	src := NewRouteRegistry()

	rA1 := DefaultRoute()
	rA1.Host = "a1.example.com"
	rA1.Upstream = "http://127.0.0.1:8001"
	rA1.FallbackUpstream = "http://127.0.0.1:18001"
	rA2 := DefaultRoute()
	rA2.Host = "a2.example.com"
	rA2.Upstream = "http://127.0.0.1:8002"
	rB1 := DefaultRoute()
	rB1.Host = "b1.example.com"
	rB1.Upstream = "http://127.0.0.1:9001"

	if err := src.ApplySync(RouteSyncPayload{NodeID: "node-a", Gen: 5, Routes: []Route{rA2, rA1}}); err != nil {
		t.Fatalf("ApplySync node-a: %v", err)
	}
	if err := src.ApplySync(RouteSyncPayload{NodeID: "node-b", Gen: 9, Routes: []Route{rB1}}); err != nil {
		t.Fatalf("ApplySync node-b: %v", err)
	}

	exported := src.ExportSnapshot()
	if len(exported) != 2 {
		t.Fatalf("ExportSnapshot len = %d, want 2", len(exported))
	}
	if exported[0].NodeID != "node-a" || exported[0].Gen != 5 || len(exported[0].Routes) != 2 {
		t.Fatalf("unexpected exported[0]: %+v", exported[0])
	}
	if exported[1].NodeID != "node-b" || exported[1].Gen != 9 || len(exported[1].Routes) != 1 {
		t.Fatalf("unexpected exported[1]: %+v", exported[1])
	}

	dst := NewRouteRegistry()
	if err := dst.RestoreSnapshot(exported); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	if len(dst.Snapshot()) != 3 {
		t.Fatalf("dst.Snapshot() len = %d, want 3", len(dst.Snapshot()))
	}
	for _, host := range []string{"a1.example.com", "a2.example.com", "b1.example.com"} {
		want, ok1 := src.Lookup(host)
		got, ok2 := dst.Lookup(host)
		if !ok1 || !ok2 || !reflect.DeepEqual(want, got) {
			t.Fatalf("host %q mismatch after restore: got=%+v (ok=%v), want=%+v (ok=%v)", host, got, ok2, want, ok1)
		}
	}

	// Atomicity: RestoreSnapshot with cross-node conflict must fail and leave dst untouched.
	conflictSnap := []RouteSyncPayload{
		{NodeID: "node-x", Gen: 1, Routes: []Route{rA1}},
		{NodeID: "node-y", Gen: 1, Routes: []Route{rA1}},
	}
	if err := dst.RestoreSnapshot(conflictSnap); !errors.Is(err, ErrHostConflict) {
		t.Fatalf("RestoreSnapshot conflict got err=%v, want ErrHostConflict", err)
	}
	if b, ok := dst.Lookup("b1.example.com"); !ok || b.NodeID != "node-b" {
		t.Fatalf("dst was mutated after failed RestoreSnapshot: %+v, ok=%v", b, ok)
	}
}

func TestRouteGuardrailAndEgressFieldsYAMLJSONAndValidation(t *testing.T) {
	yamlData := `
routes:
  - host: "api.strict.example.com"
    upstream: "http://127.0.0.1:8080"
    strict_dedup: true
    on_dedup_bypass: reject_503
    max_plain_bypass_kib: 0
    max_zstd_bypass_mib: 8
    allow_upgrade: false
    egresses: [" Egress-Public3 ", "egress-hk", "EGRESS-HK", "  "]
    egress_tags: [" RainYun ", "STRICT-DEDUP", "rainyun"]
  - host: "api.legacy.example.com"
    upstream: "http://127.0.0.1:8081"
`
	cfg, err := ParseRoutesYAML([]byte(yamlData))
	if err != nil {
		t.Fatalf("ParseRoutesYAML: %v", err)
	}
	if len(cfg.Routes) != 2 {
		t.Fatalf("got %d routes, want 2", len(cfg.Routes))
	}

	r0 := cfg.Routes[0]
	if r0.StrictDedup == nil || !*r0.StrictDedup {
		t.Fatalf("StrictDedup = %v, want true", r0.StrictDedup)
	}
	if r0.OnDedupBypass != BypassReject503 {
		t.Fatalf("OnDedupBypass = %q, want %q", r0.OnDedupBypass, BypassReject503)
	}
	if r0.MaxPlainBypassKiB == nil || *r0.MaxPlainBypassKiB != 0 {
		t.Fatalf("MaxPlainBypassKiB = %v, want 0", r0.MaxPlainBypassKiB)
	}
	if r0.MaxZstdBypassMiB == nil || *r0.MaxZstdBypassMiB != 8 {
		t.Fatalf("MaxZstdBypassMiB = %v, want 8", r0.MaxZstdBypassMiB)
	}
	if r0.AllowUpgrade == nil || *r0.AllowUpgrade {
		t.Fatalf("AllowUpgrade = %v, want false", r0.AllowUpgrade)
	}
	wantEgresses := []string{"egress-public3", "egress-hk"}
	if !reflect.DeepEqual(r0.Egresses, wantEgresses) {
		t.Fatalf("Egresses = %v, want %v", r0.Egresses, wantEgresses)
	}
	wantTags := []string{"rainyun", "strict-dedup"}
	if !reflect.DeepEqual(r0.EgressTags, wantTags) {
		t.Fatalf("EgressTags = %v, want %v", r0.EgressTags, wantTags)
	}

	// Legacy route leaves all optional guardrail/egress fields unset and omitted in JSON.
	r1 := cfg.Routes[1]
	if r1.StrictDedup != nil || r1.OnDedupBypass != "" || r1.MaxPlainBypassKiB != nil || r1.MaxZstdBypassMiB != nil || r1.AllowUpgrade != nil || r1.Egresses != nil || r1.EgressTags != nil {
		t.Fatalf("legacy route should have nil/empty optional fields: %+v", r1)
	}
	legacyJSON, err := json.Marshal(r1)
	if err != nil {
		t.Fatalf("json.Marshal legacy route: %v", err)
	}
	for _, key := range []string{"strict_dedup", "on_dedup_bypass", "max_plain_bypass_kib", "max_zstd_bypass_mib", "allow_upgrade", "egresses", "egress_tags"} {
		if strings.Contains(string(legacyJSON), key) {
			t.Fatalf("expected %q omitted in legacy route JSON, got %s", key, string(legacyJSON))
		}
	}

	// RouteSync JSON round-trip preserves all new fields (including explicit 0 / false pointers).
	syncRaw, err := EncodeRouteSync(RouteSyncPayload{
		NodeID: "lan-8-12",
		Gen:    3,
		Routes: cfg.Routes,
	})
	if err != nil {
		t.Fatalf("EncodeRouteSync: %v", err)
	}
	syncDec, err := DecodeRouteSync(syncRaw)
	if err != nil {
		t.Fatalf("DecodeRouteSync: %v", err)
	}
	if !reflect.DeepEqual(syncDec.Routes, cfg.Routes) {
		t.Fatalf("RouteSync roundtrip mismatch:\ngot:  %+v\nwant: %+v", syncDec.Routes, cfg.Routes)
	}

	// Invalid guardrail values and edg2_stream in routes.yaml must be rejected.
	badCases := []struct {
		name string
		yaml string
	}{
		{
			name: "edg2_stream_forbidden_in_routes_yaml",
			yaml: `
routes:
  - host: "api.example.com"
    upstream: "http://127.0.0.1:8080"
    dedup: edg2_stream
`,
		},
		{
			name: "invalid_on_dedup_bypass",
			yaml: `
routes:
  - host: "api.example.com"
    upstream: "http://127.0.0.1:8080"
    on_dedup_bypass: drop_silently
`,
		},
		{
			name: "negative_max_plain_bypass_kib",
			yaml: `
routes:
  - host: "api.example.com"
    upstream: "http://127.0.0.1:8080"
    max_plain_bypass_kib: -1
`,
		},
		{
			name: "negative_max_zstd_bypass_mib",
			yaml: `
routes:
  - host: "api.example.com"
    upstream: "http://127.0.0.1:8080"
    max_zstd_bypass_mib: -5
`,
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseRoutesYAML([]byte(tc.yaml)); !errors.Is(err, ErrInvalidRoute) {
				t.Fatalf("ParseRoutesYAML(%s) got err=%v, want ErrInvalidRoute", tc.name, err)
			}
		})
	}
}

func TestRouteMatchesEgressMatrix(t *testing.T) {
	cases := []struct {
		name        string
		route       Route
		egressName  string
		egressTags  []string
		egressHosts []string
		want        bool
	}{
		{
			name:       "empty_rules_default_allow",
			route:      Route{Host: "api.example.com"},
			egressName: "egress-public3",
			want:       true,
		},
		{
			name:        "egress_hosts_match_case_insensitive",
			route:       Route{Host: "API.Example.COM."},
			egressName:  "egress-public3",
			egressHosts: []string{"other.example.com", "api.example.com"},
			want:        true,
		},
		{
			name:        "egress_hosts_mismatch",
			route:       Route{Host: "api.lingualink.example.com"},
			egressName:  "egress-public3",
			egressHosts: []string{"api.example.com"},
			want:        false,
		},
		{
			name:       "egresses_whitelist_match_case_insensitive",
			route:      Route{Host: "api.example.com", Egresses: []string{"Egress-HK", "egress-jp"}},
			egressName: "egress-hk",
			want:       true,
		},
		{
			name:       "egresses_whitelist_mismatch",
			route:      Route{Host: "api.example.com", Egresses: []string{"egress-hk"}},
			egressName: "egress-public3",
			want:       false,
		},
		{
			name:       "egresses_whitelist_empty_egress_name",
			route:      Route{Host: "api.example.com", Egresses: []string{"egress-hk"}},
			egressName: "",
			want:       false,
		},
		{
			name:       "egress_tags_intersection_case_insensitive",
			route:      Route{Host: "api.lingualink.example.com", EgressTags: []string{"HK", "bulk-ok"}},
			egressName: "egress-hk",
			egressTags: []string{"asia", "hk"},
			want:       true,
		},
		{
			name:       "egress_tags_no_intersection",
			route:      Route{Host: "api.lingualink.example.com", EgressTags: []string{"hk"}},
			egressName: "egress-public3",
			egressTags: []string{"rainyun", "strict-dedup"},
			want:       false,
		},
		{
			name:       "egress_tags_required_but_egress_has_none",
			route:      Route{Host: "api.lingualink.example.com", EgressTags: []string{"hk"}},
			egressName: "egress-public3",
			egressTags: nil,
			want:       false,
		},
		{
			name:        "combined_AND_all_match",
			route:       Route{Host: "api.example.com", Egresses: []string{"egress-hk"}, EgressTags: []string{"hk", "bulk-ok"}},
			egressName:  "EGRESS-HK",
			egressTags:  []string{"BULK-OK"},
			egressHosts: []string{"API.EXAMPLE.COM"},
			want:        true,
		},
		{
			name:        "combined_AND_hosts_fail",
			route:       Route{Host: "api.example.com", Egresses: []string{"egress-hk"}, EgressTags: []string{"hk"}},
			egressName:  "egress-hk",
			egressTags:  []string{"hk"},
			egressHosts: []string{"other.example.com"},
			want:        false,
		},
		{
			name:        "combined_AND_egresses_fail",
			route:       Route{Host: "api.example.com", Egresses: []string{"egress-jp"}, EgressTags: []string{"hk"}},
			egressName:  "egress-hk",
			egressTags:  []string{"hk"},
			egressHosts: []string{"api.example.com"},
			want:        false,
		},
		{
			name:        "combined_AND_tags_fail",
			route:       Route{Host: "api.example.com", Egresses: []string{"egress-hk"}, EgressTags: []string{"rainyun"}},
			egressName:  "egress-hk",
			egressTags:  []string{"hk"},
			egressHosts: []string{"api.example.com"},
			want:        false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RouteMatchesEgress(tc.route, tc.egressName, tc.egressTags, tc.egressHosts)
			if got != tc.want {
				t.Fatalf("RouteMatchesEgress(%+v, %q, %v, %v) = %v, want %v",
					tc.route, tc.egressName, tc.egressTags, tc.egressHosts, got, tc.want)
			}
		})
	}
}
