package main

import (
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
)

func parseGoVersion(ver string) (major, minor int, ok bool) {
	if idx := strings.Index(ver, "go"); idx >= 0 {
		ver = ver[idx+2:]
	} else {
		return 0, 0, false
	}
	dot := strings.IndexByte(ver, '.')
	if dot <= 0 {
		return 0, 0, false
	}
	maj, err := strconv.Atoi(ver[:dot])
	if err != nil {
		return 0, 0, false
	}
	rest := ver[dot+1:]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, 0, false
	}
	min, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 0, 0, false
	}
	return maj, min, true
}

func TestGodebugBuildInfo(t *testing.T) {
	ver := runtime.Version()
	major, minor, ok := parseGoVersion(ver)
	if !ok {
		t.Fatalf("failed to parse runtime.Version() = %q", ver)
	}
	if major == 1 && minor < 25 {
		t.Skipf("toolchain %s is older than Go 1.25; no godebug override expected", ver)
	}

	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("debug.ReadBuildInfo() returned ok=false")
	}

	var defaultGodebug string
	for _, s := range info.Settings {
		if s.Key == "DefaultGODEBUG" {
			defaultGodebug = s.Value
			break
		}
	}

	entries := make(map[string]string)
	if defaultGodebug != "" {
		for _, item := range strings.Split(defaultGodebug, ",") {
			k, v, found := strings.Cut(item, "=")
			if found {
				entries[k] = v
			}
		}
	}

	for _, forbidden := range []struct {
		key, val string
	}{
		{"tlssha1", "1"},
		{"tlsmlkem", "0"},
		{"tlssecpmlkem", "0"},
		{"tlsrsakex", "1"},
		{"tls3des", "1"},
		{"tls10server", "1"},
	} {
		if entries[forbidden.key] == forbidden.val {
			t.Fatalf("toolchain %s compiled with TLS downgrade %s=%s (DefaultGODEBUG=%q); check godebug*.go build tags",
				ver, forbidden.key, forbidden.val, defaultGodebug)
		}
	}

	if major == 1 && minor >= 25 && minor <= 27 {
		var unexpected []string
		for k, v := range entries {
			if k == "fips140" {
				continue
			}
			unexpected = append(unexpected, k+"="+v)
		}
		if len(unexpected) > 0 {
			t.Fatalf("toolchain %s has unexpected DefaultGODEBUG overrides %v (full=%q); expected matching //go:debug default=go%d.%d",
				ver, unexpected, defaultGodebug, major, minor)
		}
	}
}

func TestGodebugTLSClientHello(t *testing.T) {
	ver := runtime.Version()
	major, minor, ok := parseGoVersion(ver)
	if !ok {
		t.Fatalf("failed to parse runtime.Version() = %q", ver)
	}
	if major == 1 && minor < 25 {
		t.Skipf("toolchain %s is older than Go 1.25", ver)
	}
	if os.Getenv("GODEBUG") != "" {
		t.Skipf("skipping live TLS ClientHello check because GODEBUG=%q is set in environment", os.Getenv("GODEBUG"))
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	helloCh := make(chan *tls.ClientHelloInfo, 1)
	stopErr := errors.New("captured client hello")

	srv := tls.Server(serverConn, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			helloCh <- hello
			return nil, stopErr
		},
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(helloCh)
		_ = srv.Handshake()
		_ = serverConn.Close()
	}()

	cli := tls.Client(clientConn, &tls.Config{
		ServerName: "example.com",
	})
	_ = cli.Handshake()

	hello := <-helloCh
	_ = clientConn.Close()
	<-done
	if hello == nil {
		t.Fatal("did not capture ClientHelloInfo")
	}
	for _, sig := range hello.SignatureSchemes {
		if sig == tls.PKCS1WithSHA1 || sig == tls.ECDSAWithSHA1 {
			t.Fatalf("toolchain %s advertised SHA-1 signature scheme %v in ClientHello", ver, sig)
		}
	}
	hasPQ := false
	for _, curve := range hello.SupportedCurves {
		if curve == tls.X25519MLKEM768 {
			hasPQ = true
			break
		}
	}
	if !hasPQ {
		t.Fatalf("toolchain %s did not advertise X25519MLKEM768 in ClientHello SupportedCurves=%v", ver, hello.SupportedCurves)
	}
}

func TestGodebugVersionDirectives(t *testing.T) {
	cases := []struct {
		file      string
		buildLine string
		debugLine string
	}{
		{
			file:      "godebug.go",
			buildLine: "//go:build go1.27",
			debugLine: "//go:debug default=go1.27",
		},
		{
			file:      "godebug_go126.go",
			buildLine: "//go:build go1.26 && !go1.27",
			debugLine: "//go:debug default=go1.26",
		},
		{
			file:      "godebug_go125.go",
			buildLine: "//go:build go1.25 && !go1.26",
			debugLine: "//go:debug default=go1.25",
		},
	}

	for _, tc := range cases {
		data, err := os.ReadFile(filepath.Join(".", tc.file))
		if err != nil {
			t.Fatalf("read %s: %v", tc.file, err)
		}
		text := string(data)
		if !strings.Contains(text, tc.buildLine+"\n") {
			t.Errorf("%s missing expected build constraint %q", tc.file, tc.buildLine)
		}
		if !strings.Contains(text, tc.debugLine+"\n") {
			t.Errorf("%s missing expected directive %q", tc.file, tc.debugLine)
		}
	}
}
