package anytlsconsole

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestAdminAPIAuthSecurityLifecycleAndPersistence(t *testing.T) {
	tmpDir := t.TempDir()
	statePath := filepath.Join(tmpDir, "state.json")
	legacyPwdPath := filepath.Join(tmpDir, "server.password")
	const legacySecret = "legacy-prod-secret-do-not-leak-9988"
	if err := os.WriteFile(legacyPwdPath, []byte(legacySecret+"\n"), 0o600); err != nil {
		t.Fatalf("write legacy password file: %v", err)
	}

	store, err := NewStore(StoreConfig{StatePath: statePath, FlushInterval: time.Hour})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	auth, err := NewAdminAuth(store, AdminAuthConfig{
		InitialPassword:   "super-secret-admin-pass",
		MaxFailedAttempts: 3,
		RateLimitWindow:   time.Minute,
	})
	if err != nil {
		t.Fatalf("NewAdminAuth: %v", err)
	}

	srv, err := NewServer(store, ServerConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	webFS := fstest.MapFS{
		"index.html": {Data: []byte("<html><body>AnyTLS Console SPA</body></html>")},
		"app.js":     {Data: []byte("console.log('ok');")},
	}

	api := NewAPI(store, auth, srv, APIConfig{
		Version:            "1.0.0-test",
		PublicHost:         "edge.example.test",
		PublicPort:         9443,
		ServerName:         "edge.example.test",
		LegacyPasswordFile: legacyPwdPath,
		ProbeLegacy8443:    func() bool { return true },
	})
	ts := httptest.NewServer(api.Handler(webFS))
	defer ts.Close()

	// 0. Static SPA serving check
	resp, err := http.Get(ts.URL + "/keys/dashboard")
	if err != nil {
		t.Fatalf("GET SPA route: %v", err)
	}
	spaBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(spaBody), "AnyTLS Console SPA") {
		t.Fatalf("unexpected SPA response: status=%d body=%q", resp.StatusCode, string(spaBody))
	}

	// 1. Unauthenticated access must fail with 401
	resp, err = http.Get(ts.URL + "/api/v1/keys")
	if err != nil {
		t.Fatalf("GET unauth: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", resp.StatusCode)
	}

	// 2. Login rate limiting: 3 failures -> 4th attempt returns 429
	for i := 0; i < 3; i++ {
		r := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{"password": "wrong"}, nil)
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, r.StatusCode)
		}
	}
	r429 := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{"password": "super-secret-admin-pass"}, nil)
	r429.Body.Close()
	if r429.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 3 failures, got %d", r429.StatusCode)
	}

	// Clear rate limit window for subsequent login test by resetting failures map for test IP.
	auth.mu.Lock()
	clear(auth.failuresByIP)
	auth.mu.Unlock()

	// 3. Successful login -> verify HttpOnly + SameSite=Strict cookie + token + csrf_token
	loginResp := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{"password": "super-secret-admin-pass"}, nil)
	var loginData struct {
		Token     string `json:"token"`
		CSRFToken string `json:"csrf_token"`
	}
	decodeResp(t, loginResp, http.StatusOK, &loginData)
	if loginData.Token == "" || loginData.CSRFToken == "" {
		t.Fatalf("expected non-empty token and csrf_token")
	}
	var sessionCookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == SessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("invalid session cookie: %+v", sessionCookie)
	}

	// 4. GET /api/v1/auth/me works with Cookie and Bearer
	meCookie := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/auth/me", nil, func(req *http.Request) {
		req.AddCookie(sessionCookie)
	})
	meCookie.Body.Close()
	if meCookie.StatusCode != http.StatusOK {
		t.Fatalf("auth/me with cookie: got %d", meCookie.StatusCode)
	}
	meBearer := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/auth/me", nil, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	meBearer.Body.Close()
	if meBearer.StatusCode != http.StatusOK {
		t.Fatalf("auth/me with bearer: got %d", meBearer.StatusCode)
	}

	// 5. CSRF defense tests for Cookie-authenticated write requests
	// 5a. Missing X-CSRF-Token and missing Origin/Sec-Fetch-Site -> 403
	csrfMissing := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys", map[string]any{"name": "blocked"}, func(req *http.Request) {
		req.AddCookie(sessionCookie)
	})
	csrfMissing.Body.Close()
	if csrfMissing.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when CSRF headers missing, got %d", csrfMissing.StatusCode)
	}

	// 5b. Wrong X-CSRF-Token -> 403
	csrfWrong := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys", map[string]any{"name": "blocked2"}, func(req *http.Request) {
		req.AddCookie(sessionCookie)
		req.Header.Set(CSRFHeaderName, "wrong-csrf-token")
	})
	csrfWrong.Body.Close()
	if csrfWrong.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when X-CSRF-Token mismatches, got %d", csrfWrong.StatusCode)
	}

	// 5c. Cross-site Origin -> 403
	csrfCross := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys", map[string]any{"name": "blocked3"}, func(req *http.Request) {
		req.AddCookie(sessionCookie)
		req.Header.Set("Origin", "https://evil.example")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
	})
	csrfCross.Body.Close()
	if csrfCross.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site origin, got %d", csrfCross.StatusCode)
	}

	// 5d. Valid X-CSRF-Token -> 201 Created (auto-generated 32-char secret)
	createResp := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys", map[string]any{
		"name":                "alice-phone",
		"note":                "primary device",
		"expires_in_hours":    24,
		"traffic_limit_bytes": 1024 * 1024,
	}, func(req *http.Request) {
		req.AddCookie(sessionCookie)
		req.Header.Set(CSRFHeaderName, loginData.CSRFToken)
	})
	var created struct {
		Key KeyRecord `json:"key"`
	}
	decodeResp(t, createResp, http.StatusCreated, &created)
	if created.Key.ID == "" || len(created.Key.Secret) != 32 || created.Key.Status != KeyStatusActive {
		t.Fatalf("unexpected created key: %+v", created.Key)
	}
	if created.Key.ExpiresAt == nil || created.Key.TrafficLimitBytes != 1024*1024 {
		t.Fatalf("expected expiry and limit to be set: %+v", created.Key)
	}

	// 6. GET /api/v1/keys masks secret by default, shows plaintext with ?include_secret=true
	listMaskedResp := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/keys", nil, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	var listMasked struct {
		Keys []KeyRecord `json:"keys"`
	}
	decodeResp(t, listMaskedResp, http.StatusOK, &listMasked)
	if len(listMasked.Keys) != 1 || !strings.Contains(listMasked.Keys[0].Secret, "****") {
		t.Fatalf("expected masked secret in default list, got %+v", listMasked.Keys)
	}

	listPlainResp := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/keys?include_secret=true", nil, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	var listPlain struct {
		Keys []KeyRecord `json:"keys"`
	}
	decodeResp(t, listPlainResp, http.StatusOK, &listPlain)
	if len(listPlain.Keys) != 1 || listPlain.Keys[0].Secret != created.Key.Secret {
		t.Fatalf("expected plaintext secret when include_secret=true")
	}

	// 7. Export endpoint validates anytls:// URI, Sing-box JSON, and Mihomo YAML
	exportResp := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/keys/"+created.Key.ID+"/export", nil, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	var exp struct {
		URI        string         `json:"uri"`
		Singbox    map[string]any `json:"singbox"`
		MihomoYAML string         `json:"mihomo_yaml"`
	}
	decodeResp(t, exportResp, http.StatusOK, &exp)
	u, err := url.Parse(exp.URI)
	if err != nil || u.Scheme != "anytls" || u.User.Username() != created.Key.Secret || u.Host != "edge.example.test:9443" {
		t.Fatalf("invalid exported URI: %q (err=%v)", exp.URI, err)
	}
	if exp.Singbox["type"] != "anytls" || exp.Singbox["password"] != created.Key.Secret {
		t.Fatalf("invalid singbox export: %+v", exp.Singbox)
	}
	if !strings.Contains(exp.MihomoYAML, "type: anytls") || !strings.Contains(exp.MihomoYAML, created.Key.Secret) {
		t.Fatalf("invalid mihomo yaml export: %s", exp.MihomoYAML)
	}

	// 8. Disable -> Enable succeeds; Revoke -> Enable fails with 409 Conflict
	disResp := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys/"+created.Key.ID+"/disable", nil, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	var disData struct {
		Key            KeyRecord `json:"key"`
		KickedSessions int       `json:"kicked_sessions"`
	}
	decodeResp(t, disResp, http.StatusOK, &disData)
	if disData.Key.Status != KeyStatusDisabled {
		t.Fatalf("expected disabled status, got %s", disData.Key.Status)
	}

	enResp := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys/"+created.Key.ID+"/enable", nil, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	var enData struct {
		Key KeyRecord `json:"key"`
	}
	decodeResp(t, enResp, http.StatusOK, &enData)
	if enData.Key.Status != KeyStatusActive {
		t.Fatalf("expected active after enable, got %s", enData.Key.Status)
	}

	// Connect a live AnyTLS v2 session with created.Key, then revoke via API and verify kicked_sessions == 1!
	liveClient, _, _ := dialAnyTLSV2(t, ln.Addr().String(), created.Key.Secret, 8, defaultPktPadRulesMD5)
	defer liveClient.Close()

	revResp := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys/"+created.Key.ID+"/revoke", nil, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	var revData struct {
		Key            KeyRecord `json:"key"`
		KickedSessions int       `json:"kicked_sessions"`
	}
	decodeResp(t, revResp, http.StatusOK, &revData)
	if revData.Key.Status != KeyStatusRevoked || revData.KickedSessions != 1 {
		t.Fatalf("expected revoked & kicked=1, got status=%s kicked=%d", revData.Key.Status, revData.KickedSessions)
	}

	reEnableRevoked := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys/"+created.Key.ID+"/enable", nil, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	reEnableRevoked.Body.Close()
	if reEnableRevoked.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when re-enabling revoked key, got %d", reEnableRevoked.StatusCode)
	}

	// 9. Import legacy password file twice -> idempotent!
	imp1 := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys/import-legacy", map[string]string{}, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	var imp1Data struct {
		Key      KeyRecord `json:"key"`
		Imported bool      `json:"imported"`
	}
	decodeResp(t, imp1, http.StatusCreated, &imp1Data)
	if !imp1Data.Imported || imp1Data.Key.Status != KeyStatusActive {
		t.Fatalf("expected first legacy import imported=true, got %+v", imp1Data)
	}

	imp2 := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys/import-legacy", map[string]string{}, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	var imp2Data struct {
		Key      KeyRecord `json:"key"`
		Imported bool      `json:"imported"`
	}
	decodeResp(t, imp2, http.StatusOK, &imp2Data)
	if imp2Data.Imported || imp2Data.Key.ID != imp1Data.Key.ID {
		t.Fatalf("expected second legacy import idempotent imported=false same ID, got %+v", imp2Data)
	}

	// 10. Overview & Audit endpoints (verify zero plaintext secrets in audit log!)
	ovResp := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/overview", nil, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	var ov map[string]any
	decodeResp(t, ovResp, http.StatusOK, &ov)
	if ov["status"] != "running" || ov["legacy_port_8443_detected"] != true {
		t.Fatalf("unexpected overview: %+v", ov)
	}

	auditResp := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/audit?limit=50", nil, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	auditRaw, _ := io.ReadAll(auditResp.Body)
	auditResp.Body.Close()
	if auditResp.StatusCode != http.StatusOK {
		t.Fatalf("audit status=%d", auditResp.StatusCode)
	}
	if strings.Contains(string(auditRaw), created.Key.Secret) ||
		strings.Contains(string(auditRaw), legacySecret) ||
		strings.Contains(string(auditRaw), "super-secret-admin-pass") {
		t.Fatalf("audit log leaked plaintext secret: %s", string(auditRaw))
	}

	// 11. Delete key via API
	delResp := doJSONRequest(t, ts.Client(), http.MethodDelete, ts.URL+"/api/v1/keys/"+created.Key.ID, nil, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("delete key status=%d", delResp.StatusCode)
	}

	// 12. ResetPassword invalidates active session
	if err := auth.ResetPassword("new-strong-admin-pass", "admin"); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	afterReset := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/auth/me", nil, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	afterReset.Body.Close()
	if afterReset.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after ResetPassword, got %d", afterReset.StatusCode)
	}

	// 13. Restart persistence verification (state.json 0600, keys + audit + admin hash restored)
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
	fi, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat state.json: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected state.json perm 0600, got %o", fi.Mode().Perm())
	}

	reopened, err := NewStore(StoreConfig{StatePath: statePath, FlushInterval: time.Hour})
	if err != nil {
		t.Fatalf("reopen NewStore: %v", err)
	}
	defer reopened.Close()

	keysAfter := reopened.ListKeys()
	if len(keysAfter) != 1 || keysAfter[0].ID != imp1Data.Key.ID || keysAfter[0].Secret != legacySecret {
		t.Fatalf("unexpected keys after restart: %+v", keysAfter)
	}
	if len(reopened.ListAudit(100)) == 0 {
		t.Fatalf("expected audit events restored after restart")
	}
	reopenedAuth, err := NewAdminAuth(reopened, AdminAuthConfig{})
	if err != nil {
		t.Fatalf("reopen NewAdminAuth without InitialPassword: %v", err)
	}
	if _, err := reopenedAuth.Login("new-strong-admin-pass", "127.0.0.1:12345"); err != nil {
		t.Fatalf("login with reset password after restart failed: %v", err)
	}
}

func doJSONRequest(t *testing.T, client *http.Client, method, target string, body any, mutate func(*http.Request)) *http.Response {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, target, rdr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if mutate != nil {
		mutate(req)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do %s %s: %v", method, target, err)
	}
	return resp
}

func decodeResp(t *testing.T, resp *http.Response, wantStatus int, dst any) {
	t.Helper()
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read resp body: %v", err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("status=%d want=%d body=%s", resp.StatusCode, wantStatus, string(raw))
	}
	if dst != nil {
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("unmarshal resp %s: %v", string(raw), err)
		}
	}
}

func TestConsoleUpgradePatchRotatePasswordConnectionsAndExport(t *testing.T) {
	tmpDir := t.TempDir()
	statePath := filepath.Join(tmpDir, "state.json")
	adminPath := filepath.Join(tmpDir, "admin.json")

	store, err := NewStore(StoreConfig{StatePath: statePath, FlushInterval: time.Hour})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	auth, err := NewAdminAuth(store, AdminAuthConfig{
		InitialPassword: "initial-strong-pass-123",
		AdminFile:       adminPath,
	})
	if err != nil {
		t.Fatalf("NewAdminAuth: %v", err)
	}

	srv, err := NewServer(store, ServerConfig{
		ListenAddr:            "127.0.0.1:0",
		AllowLoopbackOutbound: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	api := NewAPI(store, auth, srv, APIConfig{
		Version:         "2.0.0-test",
		PublicHost:      "edge.example.test",
		PublicPort:      9443,
		ServerName:      "edge.example.test",
		ProbeLegacy8443: func() bool { return false },
	})
	ts := httptest.NewServer(api.Handler(nil))
	defer ts.Close()

	// Login two separate sessions (sess1 and sess2) to test password-change session revocation.
	login1 := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{"password": "initial-strong-pass-123"}, nil)
	var s1 struct {
		Token     string `json:"token"`
		CSRFToken string `json:"csrf_token"`
	}
	decodeResp(t, login1, http.StatusOK, &s1)

	login2 := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{"password": "initial-strong-pass-123"}, nil)
	var s2 struct {
		Token string `json:"token"`
	}
	decodeResp(t, login2, http.StatusOK, &s2)

	bearer := func(tok string) func(*http.Request) {
		return func(req *http.Request) {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}

	// 1. Create two keys
	k1Resp := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys", map[string]any{
		"name":        "alpha",
		"quota_bytes": 10000,
		"max_conns":   3,
	}, bearer(s1.Token))
	var k1Data struct {
		Key KeyRecord `json:"key"`
	}
	decodeResp(t, k1Resp, http.StatusCreated, &k1Data)
	if k1Data.Key.QuotaBytes != 10000 || k1Data.Key.TrafficLimitBytes != 10000 || k1Data.Key.MaxConns != 3 {
		t.Fatalf("unexpected created key fields: %+v", k1Data.Key)
	}

	k2Resp := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys", map[string]any{
		"name": "beta",
	}, bearer(s1.Token))
	var k2Data struct {
		Key KeyRecord `json:"key"`
	}
	decodeResp(t, k2Resp, http.StatusCreated, &k2Data)

	// 2. PATCH /api/v1/keys/{id}: duplicate name -> 409, empty name -> 400
	dupResp := doJSONRequest(t, ts.Client(), http.MethodPatch, ts.URL+"/api/v1/keys/"+k1Data.Key.ID, map[string]any{
		"name": "beta",
	}, bearer(s1.Token))
	dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate name, got %d", dupResp.StatusCode)
	}

	emptyResp := doJSONRequest(t, ts.Client(), http.MethodPatch, ts.URL+"/api/v1/keys/"+k1Data.Key.ID, map[string]any{
		"name": "   ",
	}, bearer(s1.Token))
	emptyResp.Body.Close()
	if emptyResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty name, got %d", emptyResp.StatusCode)
	}

	// Simulate some traffic on k1, then PATCH with reset_traffic + fields
	store.mu.Lock()
	store.keysByID[k1Data.Key.ID].addTraffic(500, 700, time.Now().UTC())
	store.mu.Unlock()

	expFuture := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	patchResp := doJSONRequest(t, ts.Client(), http.MethodPatch, ts.URL+"/api/v1/keys/"+k1Data.Key.ID, map[string]any{
		"name":          "alpha-renamed",
		"note":          "updated note",
		"expires_at":    expFuture.Format(time.RFC3339),
		"quota_bytes":   20480,
		"max_conns":     5,
		"reset_traffic": true,
	}, bearer(s1.Token))
	var patched struct {
		Key KeyRecord `json:"key"`
	}
	decodeResp(t, patchResp, http.StatusOK, &patched)
	if patched.Key.Name != "alpha-renamed" || patched.Key.Note != "updated note" ||
		patched.Key.QuotaBytes != 20480 || patched.Key.MaxConns != 5 ||
		patched.Key.BytesUp != 0 || patched.Key.BytesDown != 0 ||
		patched.Key.ExpiresAt == nil || !patched.Key.ExpiresAt.Equal(expFuture) {
		t.Fatalf("unexpected patched key: %+v", patched.Key)
	}

	// Clear expiry via expires_in_hours: 0
	clearExpResp := doJSONRequest(t, ts.Client(), http.MethodPatch, ts.URL+"/api/v1/keys/"+k1Data.Key.ID, map[string]any{
		"expires_in_hours": 0,
	}, bearer(s1.Token))
	var cleared struct {
		Key KeyRecord `json:"key"`
	}
	decodeResp(t, clearExpResp, http.StatusOK, &cleared)
	if cleared.Key.ExpiresAt != nil {
		t.Fatalf("expected ExpiresAt to be cleared, got %v", cleared.Key.ExpiresAt)
	}

	// 3. Connections list & single-connection kick
	c1, _, _ := dialAnyTLSV2(t, ln.Addr().String(), k1Data.Key.Secret, 8, defaultPktPadRulesMD5)
	defer c1.Close()
	c1.Heartbeat(t, 1)

	connsResp := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/connections", nil, bearer(s1.Token))
	var connsData struct {
		Connections []ConnectionInfo `json:"connections"`
	}
	decodeResp(t, connsResp, http.StatusOK, &connsData)
	if len(connsData.Connections) != 1 || !strings.HasPrefix(connsData.Connections[0].ConnID, "conn_") ||
		connsData.Connections[0].KeyID != k1Data.Key.ID || connsData.Connections[0].KeyName != "alpha-renamed" {
		t.Fatalf("unexpected connections list: %+v", connsData.Connections)
	}
	connID := connsData.Connections[0].ConnID

	keyConnsResp := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/keys/"+k1Data.Key.ID+"/connections", nil, bearer(s1.Token))
	var keyConnsData struct {
		Connections []ConnectionInfo `json:"connections"`
	}
	decodeResp(t, keyConnsResp, http.StatusOK, &keyConnsData)
	if len(keyConnsData.Connections) != 1 || keyConnsData.Connections[0].ConnID != connID {
		t.Fatalf("unexpected per-key connections: %+v", keyConnsData.Connections)
	}

	kickResp := doJSONRequest(t, ts.Client(), http.MethodDelete, ts.URL+"/api/v1/connections/"+connID, nil, bearer(s1.Token))
	var kickData struct {
		Kicked bool   `json:"kicked"`
		ConnID string `json:"conn_id"`
	}
	decodeResp(t, kickResp, http.StatusOK, &kickData)
	if !kickData.Kicked || kickData.ConnID != connID {
		t.Fatalf("unexpected kick response: %+v", kickData)
	}

	// 4. Rotate key secret: live connection kicked, old secret rejected, new secret works, export updated
	c2, _, _ := dialAnyTLSV2(t, ln.Addr().String(), k1Data.Key.Secret, 8, defaultPktPadRulesMD5)
	defer c2.Close()
	c2.Heartbeat(t, 2)

	rotResp := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys/"+k1Data.Key.ID+"/rotate", nil, bearer(s1.Token))
	var rotData struct {
		Key         KeyRecord      `json:"key"`
		KickedConns int            `json:"kicked_conns"`
		Export      map[string]any `json:"export"`
	}
	decodeResp(t, rotResp, http.StatusOK, &rotData)
	if rotData.KickedConns != 1 || len(rotData.Key.Secret) != 32 || rotData.Key.Secret == k1Data.Key.Secret {
		t.Fatalf("unexpected rotate response: kicked=%d secret=%q", rotData.KickedConns, rotData.Key.Secret)
	}
	if !strings.Contains(rotData.Export["uri"].(string), url.User(rotData.Key.Secret).String()) {
		t.Fatalf("rotate export URI does not contain new secret: %v", rotData.Export["uri"])
	}

	// Verify new secret works immediately
	c3, _, _ := dialAnyTLSV2(t, ln.Addr().String(), rotData.Key.Secret, 8, defaultPktPadRulesMD5)
	defer c3.Close()
	c3.Heartbeat(t, 3)

	// 5. Export query overrides & new fields
	expResp := doJSONRequest(t, ts.Client(), http.MethodGet,
		ts.URL+"/api/v1/keys/"+k1Data.Key.ID+"/export?host=override.example.test&sni=sni.example.test&insecure=false",
		nil, bearer(s1.Token))
	var expData struct {
		ServerHost     string         `json:"server_host"`
		ServerPort     int            `json:"server_port"`
		SNI            string         `json:"sni"`
		SkipCertVerify bool           `json:"skip_cert_verify"`
		URI            string         `json:"uri"`
		Singbox        map[string]any `json:"singbox"`
		MihomoYAML     string         `json:"mihomo_yaml"`
		Mihomo         string         `json:"mihomo"`
		Shadowrocket   string         `json:"shadowrocket"`
		V2RayN         string         `json:"v2rayn"`
	}
	decodeResp(t, expResp, http.StatusOK, &expData)
	if expData.ServerHost != "override.example.test" || expData.ServerPort != 9443 ||
		expData.SNI != "sni.example.test" || expData.SkipCertVerify {
		t.Fatalf("unexpected export metadata: %+v", expData)
	}
	if !strings.Contains(expData.URI, "insecure=0") ||
		!strings.Contains(expData.Shadowrocket, "allowInsecure=0") ||
		!strings.Contains(expData.MihomoYAML, "skip-cert-verify: false") ||
		!strings.Contains(expData.MihomoYAML, "udp: false") ||
		strings.Contains(expData.MihomoYAML, "udp: true") ||
		expData.Mihomo != expData.MihomoYAML {
		t.Fatalf("export formats did not respect insecure=false / udp: false: %+v", expData)
	}
	var parsedV2 map[string]any
	if err := json.Unmarshal([]byte(expData.V2RayN), &parsedV2); err != nil || parsedV2["type"] != "anytls" {
		t.Fatalf("invalid v2rayn JSON snippet: %q (err=%v)", expData.V2RayN, err)
	}

	// 6. Overview new fields
	ovResp := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/overview", nil, bearer(s1.Token))
	var ovData struct {
		TLSMode             string `json:"tls_mode"`
		DedupBackendEnabled bool   `json:"dedup_backend_enabled"`
		FallbackCount       int64  `json:"fallback_count"`
		AuthFailCount       int64  `json:"auth_fail_count"`
		RateUpBps           int64  `json:"rate_up_bps"`
		RateDownBps         int64  `json:"rate_down_bps"`
	}
	decodeResp(t, ovResp, http.StatusOK, &ovData)
	if ovData.TLSMode != "self-signed" || ovData.DedupBackendEnabled {
		t.Fatalf("unexpected overview tls/dedup: %+v", ovData)
	}

	// 7. POST /api/v1/auth/password
	// 7a. Too short -> 400
	shortPwd := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/auth/password", map[string]string{
		"current_password": "initial-strong-pass-123",
		"new_password":     "short",
	}, bearer(s1.Token))
	shortPwd.Body.Close()
	if shortPwd.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for short password, got %d", shortPwd.StatusCode)
	}

	// 7b. Wrong current password -> 400
	wrongPwd := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/auth/password", map[string]string{
		"current_password": "wrong-current-password",
		"new_password":     "brand-new-strong-password-456",
	}, bearer(s1.Token))
	wrongPwd.Body.Close()
	if wrongPwd.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong current password, got %d", wrongPwd.StatusCode)
	}

	// 7c. Valid password change -> atomic admin.json (0600), revokes s2, returns new session
	chgResp := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/auth/password", map[string]string{
		"current_password": "initial-strong-pass-123",
		"new_password":     "brand-new-strong-password-456",
	}, bearer(s1.Token))
	var chgData struct {
		Token     string    `json:"token"`
		CSRFToken string    `json:"csrf_token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	decodeResp(t, chgResp, http.StatusOK, &chgData)
	if chgData.Token == "" || chgData.CSRFToken == "" || chgData.ExpiresAt.IsZero() {
		t.Fatalf("unexpected change-password session: %+v", chgData)
	}

	// Check admin.json permissions and content
	st, err := os.Stat(adminPath)
	if err != nil {
		t.Fatalf("stat admin.json: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("admin.json mode=%o want 0600", st.Mode().Perm())
	}
	rawAdmin, err := os.ReadFile(adminPath)
	if err != nil {
		t.Fatalf("read admin.json: %v", err)
	}
	var cred AdminCredentialFile
	if err := json.Unmarshal(rawAdmin, &cred); err != nil || !VerifyPassword("brand-new-strong-password-456", cred.PasswordHash) {
		t.Fatalf("admin.json did not persist new password hash: %s (err=%v)", string(rawAdmin), err)
	}

	// Other session s2 AND old session s1 must BOTH be revoked (401)
	s1Check := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/auth/me", nil, bearer(s1.Token))
	s1Check.Body.Close()
	if s1Check.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old session s1 to be revoked (401) after ChangePassword, got %d", s1Check.StatusCode)
	}

	s2Check := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/auth/me", nil, bearer(s2.Token))
	s2Check.Body.Close()
	if s2Check.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected other session s2 to be revoked (401), got %d", s2Check.StatusCode)
	}

	// New session works
	newCheck := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/auth/me", nil, bearer(chgData.Token))
	newCheck.Body.Close()
	if newCheck.StatusCode != http.StatusOK {
		t.Fatalf("expected new session to work (200), got %d", newCheck.StatusCode)
	}

	// Verify audit trail contains key.update, conn.kick, key.rotate, admin.password_change and no plaintext secrets
	auditResp := doJSONRequest(t, ts.Client(), http.MethodGet, ts.URL+"/api/v1/audit?limit=50", nil, bearer(chgData.Token))
	var auditData struct {
		Events []AuditEvent `json:"events"`
	}
	decodeResp(t, auditResp, http.StatusOK, &auditData)
	seen := make(map[string]bool)
	for _, ev := range auditData.Events {
		seen[ev.Action] = true
		if strings.Contains(ev.Detail, rotData.Key.Secret) {
			t.Fatalf("audit leaked rotated plaintext secret: %+v", ev)
		}
	}
	for _, want := range []string{AuditKeyUpdate, AuditConnKick, AuditKeyRotate, AuditAdminPwdChange} {
		if !seen[want] {
			t.Fatalf("missing expected audit action %q in %+v", want, seen)
		}
	}
}

func TestSecurityHardeningImportLegacyCSPAndRateLimit(t *testing.T) {
	tmpDir := t.TempDir()
	configuredLegacy := filepath.Join(tmpDir, "legacy.password")
	sensitiveFile := filepath.Join(tmpDir, "sensitive.secret")
	if err := os.WriteFile(configuredLegacy, []byte("configured-legacy-secret-ok\n"), 0o600); err != nil {
		t.Fatalf("write legacy: %v", err)
	}
	if err := os.WriteFile(sensitiveFile, []byte("TOP-SECRET-DO-NOT-READ\n"), 0o600); err != nil {
		t.Fatalf("write sensitive: %v", err)
	}

	store, err := NewStore(StoreConfig{StatePath: filepath.Join(tmpDir, "state.json"), FlushInterval: time.Hour})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	auth, err := NewAdminAuth(store, AdminAuthConfig{
		InitialPassword:   "strong-admin-password-999",
		MaxFailedAttempts: 3,
		RateLimitWindow:   5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewAdminAuth: %v", err)
	}

	api := NewAPI(store, auth, nil, APIConfig{
		LegacyPasswordFile: configuredLegacy,
		ProbeLegacy8443:    func() bool { return false },
	})
	handler := api.Handler(nil)
	ts := httptest.NewServer(handler)
	defer ts.Close()

	// 1. Security headers (CSP + X-Frame-Options) present on responses.
	loginResp := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{
		"password": "strong-admin-password-999",
	}, nil)
	if got := loginResp.Header.Get("Content-Security-Policy"); got != "default-src 'self'; frame-ancestors 'none'" {
		t.Fatalf("CSP header = %q, want default-src 'self'; frame-ancestors 'none'", got)
	}
	if got := loginResp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", got)
	}
	var loginData struct {
		Token string `json:"token"`
	}
	decodeResp(t, loginResp, http.StatusOK, &loginData)

	// 2. [P1-4] POST /api/v1/keys/import-legacy ignores attacker-supplied "path" and only reads LegacyPasswordFile.
	impResp := doJSONRequest(t, ts.Client(), http.MethodPost, ts.URL+"/api/v1/keys/import-legacy", map[string]string{
		"path": sensitiveFile,
		"name": "attempted-lfi",
	}, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+loginData.Token)
	})
	var impData struct {
		Key      KeyRecord `json:"key"`
		Imported bool      `json:"imported"`
	}
	decodeResp(t, impResp, http.StatusCreated, &impData)
	fullRec, ok := store.GetKey(impData.Key.ID)
	if !ok {
		t.Fatalf("imported key not found")
	}
	if fullRec.Secret == "TOP-SECRET-DO-NOT-READ" {
		t.Fatalf("SECURITY VULNERABILITY: import-legacy read attacker-supplied path!")
	}
	if fullRec.Secret != "configured-legacy-secret-ok" {
		t.Fatalf("imported secret = %q, want configured-legacy-secret-ok", fullRec.Secret)
	}

	// 3. [P1-7] Rate-limited requests only write 1 audit entry per window (no audit/fsync flood),
	// and X-Real-IP is honored ONLY when RemoteAddr is loopback.
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"password":"wrong"}`))
		r.RemoteAddr = "127.0.0.1:40001"
		r.Header.Set("X-Real-IP", "198.51.100.10")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status=%d want 401", i, w.Code)
		}
	}
	// Fire 5 more rate-limited requests from 198.51.100.10; only 1 rate_limited audit event should be recorded.
	for i := 0; i < 5; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"password":"wrong"}`))
		r.RemoteAddr = "127.0.0.1:40002"
		r.Header.Set("X-Real-IP", "198.51.100.10")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("rate-limited attempt %d status=%d want 429", i, w.Code)
		}
	}
	rateLimitAudits := 0
	for _, ev := range store.ListAudit(100) {
		if ev.Action == AuditAuthLoginFailed && strings.Contains(ev.Detail, "reason=rate_limited") && strings.Contains(ev.Detail, "198.51.100.10") {
			rateLimitAudits++
		}
	}
	if rateLimitAudits != 1 {
		t.Fatalf("expected exactly 1 rate_limited audit event for 198.51.100.10, got %d", rateLimitAudits)
	}

	// Another client IP behind loopback Caddy proxy must NOT be locked out!
	rOther := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"password":"strong-admin-password-999"}`))
	rOther.RemoteAddr = "127.0.0.1:40003"
	rOther.Header.Set("X-Real-IP", "198.51.100.20")
	wOther := httptest.NewRecorder()
	handler.ServeHTTP(wOther, rOther)
	if wOther.Code != http.StatusOK {
		t.Fatalf("different X-Real-IP behind loopback proxy should succeed, got %d", wOther.Code)
	}

	// Non-loopback RemoteAddr MUST ignore spoofed X-Real-IP!
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"password":"wrong"}`))
		r.RemoteAddr = "203.0.113.55:50000"
		r.Header.Set("X-Real-IP", "198.51.100."+strconv.Itoa(50+i)) // spoofed rotating IP
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("non-loopback fail %d status=%d want 401", i, w.Code)
		}
	}
	rBlocked := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"password":"strong-admin-password-999"}`))
	rBlocked.RemoteAddr = "203.0.113.55:50001"
	rBlocked.Header.Set("X-Real-IP", "198.51.100.99")
	wBlocked := httptest.NewRecorder()
	handler.ServeHTTP(wBlocked, rBlocked)
	if wBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("non-loopback client spoofing X-Real-IP must still be rate-limited (429), got %d", wBlocked.Code)
	}
}
