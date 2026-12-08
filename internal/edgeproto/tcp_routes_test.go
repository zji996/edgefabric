package edgeproto

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestTCPRouteValidation(t *testing.T) {
	valid := []TCPRoute{
		{Name: "forgejo-ssh", Upstream: "127.0.0.1:12223"},
		{Name: "forgejo.https_1", Upstream: "198.51.100.6:31443", Egresses: []string{"JP-1", "jp-1"}, EgressTags: []string{"Asia", "PROD"}},
		{Name: "a", Upstream: "[::1]:443"},
		{Name: strings.Repeat("a", 64), Upstream: "localhost:22"},
	}
	for _, tc := range valid {
		r := tc
		if err := r.NormalizeAndValidate(); err != nil {
			t.Errorf("expected valid TCPRoute %+v, got err: %v", tc, err)
		}
	}

	invalid := []struct {
		desc  string
		route TCPRoute
	}{
		{"empty name", TCPRoute{Name: "", Upstream: "127.0.0.1:22"}},
		{"name too long", TCPRoute{Name: strings.Repeat("a", 65), Upstream: "127.0.0.1:22"}},
		{"name leading dash", TCPRoute{Name: "-ssh", Upstream: "127.0.0.1:22"}},
		{"name leading dot", TCPRoute{Name: ".ssh", Upstream: "127.0.0.1:22"}},
		{"name leading underscore", TCPRoute{Name: "_ssh", Upstream: "127.0.0.1:22"}},
		{"name with space", TCPRoute{Name: "forgejo ssh", Upstream: "127.0.0.1:22"}},
		{"name with slash", TCPRoute{Name: "forgejo/ssh", Upstream: "127.0.0.1:22"}},
		{"name with colon", TCPRoute{Name: "forgejo:22", Upstream: "127.0.0.1:22"}},
		{"empty upstream", TCPRoute{Name: "ssh", Upstream: ""}},
		{"upstream with scheme", TCPRoute{Name: "ssh", Upstream: "tcp://127.0.0.1:22"}},
		{"upstream with http scheme", TCPRoute{Name: "ssh", Upstream: "http://127.0.0.1:22"}},
		{"upstream with whitespace", TCPRoute{Name: "ssh", Upstream: " 127.0.0.1:22"}},
		{"upstream missing port", TCPRoute{Name: "ssh", Upstream: "127.0.0.1"}},
		{"upstream missing host", TCPRoute{Name: "ssh", Upstream: ":22"}},
		{"upstream port 0", TCPRoute{Name: "ssh", Upstream: "127.0.0.1:0"}},
		{"upstream port 65536", TCPRoute{Name: "ssh", Upstream: "127.0.0.1:65536"}},
		{"upstream with path", TCPRoute{Name: "ssh", Upstream: "127.0.0.1:22/path"}},
	}
	for _, tc := range invalid {
		r := tc.route
		if err := r.NormalizeAndValidate(); !errors.Is(err, ErrInvalidRoute) {
			t.Errorf("%s: expected ErrInvalidRoute, got %v", tc.desc, err)
		}
	}
}

func TestParseRoutesYAMLWithTCPRoutes(t *testing.T) {
	// Backward compatibility: routes.yaml without tcp_routes still works.
	legacyYAML := `routes:
  - host: app.example.com
    upstream: http://127.0.0.1:8080
`
	cfg, err := ParseRoutesYAML([]byte(legacyYAML))
	if err != nil {
		t.Fatalf("ParseRoutesYAML(legacy): %v", err)
	}
	if len(cfg.Routes) != 1 || len(cfg.TCPRoutes) != 0 {
		t.Fatalf("unexpected legacy parse result: %+v", cfg)
	}

	// Mixed HTTP + TCP routes.
	mixedYAML := `routes:
  - host: app.example.com
    upstream: http://127.0.0.1:8080
tcp_routes:
  - name: forgejo-ssh
    upstream: 127.0.0.1:12223
    egresses: [edge-jp]
    egress_tags: [prod]
  - name: forgejo-https
    upstream: 198.51.100.6:31443
`
	cfg2, err := ParseRoutesYAML([]byte(mixedYAML))
	if err != nil {
		t.Fatalf("ParseRoutesYAML(mixed): %v", err)
	}
	if len(cfg2.Routes) != 1 || len(cfg2.TCPRoutes) != 2 {
		t.Fatalf("unexpected mixed parse result: routes=%d tcp_routes=%d", len(cfg2.Routes), len(cfg2.TCPRoutes))
	}
	if cfg2.TCPRoutes[0].Name != "forgejo-ssh" || cfg2.TCPRoutes[0].Upstream != "127.0.0.1:12223" {
		t.Fatalf("unexpected tcp_route[0]: %+v", cfg2.TCPRoutes[0])
	}

	// Duplicate tcp_routes name must fail with ErrDuplicateTCPRoute.
	dupYAML := `tcp_routes:
  - name: forgejo-ssh
    upstream: 127.0.0.1:12223
  - name: forgejo-ssh
    upstream: 127.0.0.1:12224
`
	if _, err := ParseRoutesYAML([]byte(dupYAML)); !errors.Is(err, ErrDuplicateTCPRoute) {
		t.Fatalf("expected ErrDuplicateTCPRoute, got %v", err)
	}
}

func TestTCPRouteMatchesEgress(t *testing.T) {
	r := TCPRoute{
		Name:       "forgejo-ssh",
		Upstream:   "127.0.0.1:12223",
		Egresses:   []string{"jp-1", "us-1"},
		EgressTags: []string{"prod", "git"},
	}
	if !TCPRouteMatchesEgress(r, "JP-1", []string{"PROD"}) {
		t.Fatal("expected match for JP-1 + PROD")
	}
	if TCPRouteMatchesEgress(r, "eu-1", []string{"prod"}) {
		t.Fatal("expected mismatch for wrong egress name")
	}
	if TCPRouteMatchesEgress(r, "jp-1", []string{"staging"}) {
		t.Fatal("expected mismatch for wrong egress tags")
	}
	if !TCPRouteMatchesEgress(TCPRoute{Name: "any", Upstream: "127.0.0.1:22"}, "", nil) {
		t.Fatal("expected unconstrained TCPRoute to match any egress")
	}
}

func TestRouteSyncPayloadTCPRoutesCompat(t *testing.T) {
	// Legacy JSON without tcp_routes decodes cleanly.
	legacyJSON := `{"node_id":"lan-1","gen":3,"routes":[{"host":"a.example.com","upstream":"http://127.0.0.1:8080"}]}`
	decodedLegacy, err := DecodeRouteSync([]byte(legacyJSON))
	if err != nil {
		t.Fatalf("DecodeRouteSync(legacy): %v", err)
	}
	if len(decodedLegacy.Routes) != 1 || len(decodedLegacy.TCPRoutes) != 0 {
		t.Fatalf("unexpected legacy decode: %+v", decodedLegacy)
	}

	// Payload with tcp_routes round-trips cleanly.
	p := RouteSyncPayload{
		NodeID: "lan-1",
		Gen:    4,
		Routes: []Route{{Host: "a.example.com", Upstream: "http://127.0.0.1:8080"}},
		TCPRoutes: []TCPRoute{
			{Name: "forgejo-ssh", Upstream: "127.0.0.1:12223", Egresses: []string{"jp-1"}},
		},
	}
	raw, err := EncodeRouteSync(p)
	if err != nil {
		t.Fatalf("EncodeRouteSync: %v", err)
	}
	got, err := DecodeRouteSync(raw)
	if err != nil {
		t.Fatalf("DecodeRouteSync: %v", err)
	}
	if len(got.TCPRoutes) != 1 || got.TCPRoutes[0].Name != "forgejo-ssh" || got.TCPRoutes[0].Upstream != "127.0.0.1:12223" {
		t.Fatalf("unexpected decoded tcp_routes: %+v", got.TCPRoutes)
	}

	// Empty TCPRoutes is omitted from JSON (omitempty).
	rawNoTCP, err := EncodeRouteSync(RouteSyncPayload{
		NodeID: "lan-1",
		Gen:    1,
		Routes: []Route{{Host: "a.example.com", Upstream: "http://127.0.0.1:8080"}},
	})
	if err != nil {
		t.Fatalf("EncodeRouteSync(no tcp): %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(rawNoTCP, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, exists := m["tcp_routes"]; exists {
		t.Fatalf("expected tcp_routes omitted when empty, got %s", string(rawNoTCP))
	}
}

func TestStreamOpenMetaTCPMode(t *testing.T) {
	meta := StreamOpenMeta{
		Mode:     StreamModeTCP,
		Host:     "forgejo-ssh",
		RouteGen: 7,
	}
	raw, err := EncodeStreamOpenMeta(meta)
	if err != nil {
		t.Fatalf("EncodeStreamOpenMeta(tcp): %v", err)
	}
	got, err := DecodeStreamOpenMeta(raw)
	if err != nil {
		t.Fatalf("DecodeStreamOpenMeta(tcp): %v", err)
	}
	if got.Mode != StreamModeTCP || got.Host != "forgejo-ssh" || got.Method != "" || got.Path != "" || got.RouteGen != 7 {
		t.Fatalf("unexpected decoded tcp StreamOpenMeta: %+v", got)
	}

	// Invalid TCP route name rejected.
	if _, err := EncodeStreamOpenMeta(StreamOpenMeta{Mode: StreamModeTCP, Host: "../bad"}); !errors.Is(err, ErrInvalidWirePayload) {
		t.Fatalf("expected ErrInvalidWirePayload for invalid tcp host, got %v", err)
	}
	// Unknown mode rejected.
	if _, err := EncodeStreamOpenMeta(StreamOpenMeta{Mode: "udp", Host: "forgejo-ssh"}); !errors.Is(err, ErrInvalidWirePayload) {
		t.Fatalf("expected ErrInvalidWirePayload for unknown mode, got %v", err)
	}
	// Default HTTP mode still rejects empty Method.
	if _, err := EncodeStreamOpenMeta(StreamOpenMeta{Host: "app.example.com", Path: "/"}); !errors.Is(err, ErrInvalidWirePayload) {
		t.Fatalf("expected ErrInvalidWirePayload for empty HTTP method, got %v", err)
	}
}

func TestRouteRegistryTCPRoutesAndSnapshot(t *testing.T) {
	reg := NewRouteRegistry()

	// Pure-TCP node (0 HTTP routes).
	if err := reg.ApplySync(RouteSyncPayload{
		NodeID: "lan-tcp-only",
		Gen:    1,
		TCPRoutes: []TCPRoute{
			{Name: "forgejo-ssh", Upstream: "127.0.0.1:12223"},
			{Name: "forgejo-tls", Upstream: "127.0.0.1:31443"},
		},
	}); err != nil {
		t.Fatalf("ApplySync(pure-tcp): %v", err)
	}

	b, ok := reg.LookupTCP("forgejo-ssh")
	if !ok || b.NodeID != "lan-tcp-only" || b.Route.Upstream != "127.0.0.1:12223" || b.Gen != 1 {
		t.Fatalf("LookupTCP mismatch: ok=%v binding=%+v", ok, b)
	}
	if snap := reg.TCPSnapshot(); len(snap) != 2 || snap[0].Route.Name != "forgejo-ssh" || snap[1].Route.Name != "forgejo-tls" {
		t.Fatalf("unexpected TCPSnapshot: %+v", snap)
	}

	// Conflict with online owner must fail without mutating state.
	err := reg.ApplySync(RouteSyncPayload{
		NodeID: "lan-other",
		Gen:    1,
		TCPRoutes: []TCPRoute{
			{Name: "forgejo-ssh", Upstream: "127.0.0.1:2222"},
		},
	})
	if !errors.Is(err, ErrTCPRouteConflict) {
		t.Fatalf("expected ErrTCPRouteConflict, got %v", err)
	}

	// ExportSnapshot & RestoreSnapshot must preserve pure-TCP nodes.
	exported := reg.ExportSnapshot()
	if len(exported) != 1 || exported[0].NodeID != "lan-tcp-only" || len(exported[0].TCPRoutes) != 2 {
		t.Fatalf("ExportSnapshot lost pure-TCP node: %+v", exported)
	}
	reg2 := NewRouteRegistry()
	if err := reg2.RestoreSnapshot(exported); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	if b2, ok := reg2.LookupTCP("forgejo-tls"); !ok || b2.NodeID != "lan-tcp-only" {
		t.Fatalf("RestoreSnapshot missing forgejo-tls: ok=%v b=%+v", ok, b2)
	}

	// Takeover from offline owner succeeds.
	if err := reg.ApplySyncWithTakeover(RouteSyncPayload{
		NodeID: "lan-new",
		Gen:    2,
		TCPRoutes: []TCPRoute{
			{Name: "forgejo-ssh", Upstream: "127.0.0.1:2222"},
		},
	}, func(oldNodeID string) bool { return oldNodeID == "lan-tcp-only" }); err != nil {
		t.Fatalf("ApplySyncWithTakeover: %v", err)
	}
	if b3, ok := reg.LookupTCP("forgejo-ssh"); !ok || b3.NodeID != "lan-new" || b3.Route.Upstream != "127.0.0.1:2222" {
		t.Fatalf("takeover lookup mismatch: ok=%v b=%+v", ok, b3)
	}

	// RemoveNode cleans up remaining TCP routes.
	if removed := reg.RemoveNode("lan-tcp-only"); removed != 1 {
		t.Fatalf("RemoveNode(lan-tcp-only) = %d, want 1", removed)
	}
	if _, ok := reg.LookupTCP("forgejo-tls"); ok {
		t.Fatal("expected forgejo-tls removed after RemoveNode")
	}
}
