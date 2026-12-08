package main

import (
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestParseNodeIdleTTL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		raw     string
		want    time.Duration
		wantErr bool
	}{
		{name: "empty uses default", raw: "", want: 0},
		{name: "whitespace uses default", raw: "   ", want: 0},
		{name: "positive duration", raw: "45m", want: 45 * time.Minute},
		{name: "negative disables reclaim", raw: "-1s", want: -1 * time.Second},
		{name: "invalid duration", raw: "30minutes", wantErr: true},
		{name: "garbage", raw: "not-a-duration", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseNodeIdleTTL(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseNodeIdleTTL(%q) = %v, nil; want error", tc.raw, got)
				}
				if !strings.Contains(err.Error(), "node_idle_ttl") {
					t.Fatalf("error %q should mention node_idle_ttl", err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("parseNodeIdleTTL(%q) unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("parseNodeIdleTTL(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestEdgeYAMLConfigNodeIdleTTL(t *testing.T) {
	t.Parallel()

	rawYAML := "front_listen: 127.0.0.1:0\nnode_idle_ttl: 15m\n"
	var yc edgeYAMLConfig
	if err := yaml.Unmarshal([]byte(rawYAML), &yc); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	d, err := parseNodeIdleTTL(yc.NodeIdleTTL)
	if err != nil {
		t.Fatalf("parseNodeIdleTTL: %v", err)
	}
	if d != 15*time.Minute {
		t.Fatalf("got %v, want 15m", d)
	}
}
