package web

import (
	"io/fs"
	"strings"
	"testing"
)

func TestEmbeddedFSAssets(t *testing.T) {
	assets := FS()
	for _, name := range []string{"index.html", "style.css", "app.js", "qr.js"} {
		data, err := fs.ReadFile(assets, name)
		if err != nil {
			t.Fatalf("read embedded %s: %v", name, err)
		}
		if len(data) == 0 {
			t.Fatalf("embedded %s is empty", name)
		}
	}
}

func TestWebAssetsNoXSSOrExternalAPIs(t *testing.T) {
	assets := FS()

	appJS, err := fs.ReadFile(assets, "app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	appStr := string(appJS)
	if strings.Contains(appStr, "innerHTML") || strings.Contains(appStr, "outerHTML") || strings.Contains(appStr, "document.write") {
		t.Fatalf("app.js must not use innerHTML/outerHTML/document.write")
	}
	if strings.Contains(appStr, "http://") || strings.Contains(appStr, "https://") {
		t.Fatalf("app.js must not reference external http/https URLs")
	}

	qrJS, err := fs.ReadFile(assets, "qr.js")
	if err != nil {
		t.Fatalf("read qr.js: %v", err)
	}
	qrStr := string(qrJS)
	if strings.Contains(qrStr, "innerHTML") {
		t.Fatalf("qr.js must not use innerHTML")
	}
	// Only the standard SVG XML namespace URI is permitted in qr.js.
	cleanedQR := strings.ReplaceAll(qrStr, "http://www.w3.org/2000/svg", "")
	if strings.Contains(cleanedQR, "http://") || strings.Contains(cleanedQR, "https://") {
		t.Fatalf("qr.js must not call any external QR API")
	}

	indexHTML, err := fs.ReadFile(assets, "index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	if strings.Contains(string(indexHTML), "http://") || strings.Contains(string(indexHTML), "https://") {
		t.Fatalf("index.html must not load external CDN resources")
	}
}

func TestWebConsoleStructureAndContracts(t *testing.T) {
	assets := FS()

	htmlBytes, err := fs.ReadFile(assets, "index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	html := string(htmlBytes)
	requiredHTML := []string{
		`data-tab="keys"`,
		`data-tab="connections"`,
		`data-tab="audit"`,
		`id="status-capsule"`,
		`id="deploy-popover"`,
		`class="metrics-strip"`,
		`id="panel-keys"`,
		`id="panel-connections"`,
		`id="panel-audit"`,
		`id="key-modal"`,
		`id="key-max-conns"`,
		`id="key-reset-traffic"`,
		`id="export-modal"`,
		`id="export-qr-box"`,
		`id="export-uri-text"`,
		`id="export-uri-copy-btn"`,
		`id="export-host"`,
		`id="export-sni"`,
		`data-icon="check"`,
		`data-export-tab="singbox"`,
		`data-export-tab="mihomo"`,
		`data-export-tab="shadowrocket"`,
		`data-export-tab="v2rayn"`,
		`id="export-download-btn"`,
		`id="password-modal"`,
		`id="confirm-modal"`,
	}
	for _, needle := range requiredHTML {
		if !strings.Contains(html, needle) {
			t.Errorf("index.html missing expected landmark %q", needle)
		}
	}
	if strings.Contains(html, `data-export-tab="uri"`) {
		t.Errorf("index.html must not keep isolated URI tab; direct link should be unified with QR card")
	}

	cssBytes, err := fs.ReadFile(assets, "style.css")
	if err != nil {
		t.Fatalf("read style.css: %v", err)
	}
	css := string(cssBytes)
	for _, needle := range []string{"tabular-nums", "#0b0e14", "#f8fafc", ".metrics-strip", ".prog-track"} {
		if !strings.Contains(css, needle) {
			t.Errorf("style.css missing expected design token/rule %q", needle)
		}
	}

	appBytes, err := fs.ReadFile(assets, "app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	app := string(appBytes)
	for _, needle := range []string{
		"/api/v1/auth/password",
		"/api/v1/connections",
		"/rotate",
		"PATCH",
		"Authorization",
		"X-CSRF-Token",
	} {
		if !strings.Contains(app, needle) {
			t.Errorf("app.js missing expected API contract token %q", needle)
		}
	}
}
