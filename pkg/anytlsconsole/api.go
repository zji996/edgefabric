package anytlsconsole

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// APIConfig configures the console REST API and export defaults.
type APIConfig struct {
	Version            string
	ConsoleAddr        string
	PublicHost         string
	PublicPort         int
	ServerName         string
	LegacyPasswordFile string
	ProbeLegacy8443    func() bool
}

// API implements the AnyTLS Console REST API and optional static SPA handler.
type API struct {
	store     *Store
	auth      *AdminAuth
	server    *Server
	cfg       APIConfig
	startedAt time.Time
}

// NewAPI constructs a Console API bound to store, auth, and an optional data-plane server.
func NewAPI(store *Store, auth *AdminAuth, server *Server, cfg APIConfig) *API {
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	if cfg.ConsoleAddr == "" {
		cfg.ConsoleAddr = DefaultConsoleAddr
	}
	if cfg.LegacyPasswordFile == "" {
		cfg.LegacyPasswordFile = "/etc/anytls/server.password"
	}
	if cfg.ProbeLegacy8443 == nil {
		cfg.ProbeLegacy8443 = probeLocalPort8443
	}
	return &API{
		store:     store,
		auth:      auth,
		server:    server,
		cfg:       cfg,
		startedAt: time.Now().UTC(),
	}
}

// Handler builds the HTTP handler serving /api/v1/* and, when webFS != nil, the embedded Web UI SPA.
func (a *API) Handler(webFS fs.FS) http.Handler {
	mux := http.NewServeMux()

	// Auth endpoints
	mux.HandleFunc("POST /api/v1/auth/login", a.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", a.requireAuth(a.handleLogout))
	mux.HandleFunc("GET /api/v1/auth/me", a.requireAuth(a.handleMe))
	mux.HandleFunc("POST /api/v1/auth/password", a.requireAuth(a.handleChangePassword))

	// Overview, connections & audit
	mux.HandleFunc("GET /api/v1/overview", a.requireAuth(a.handleOverview))
	mux.HandleFunc("GET /api/v1/audit", a.requireAuth(a.handleListAudit))
	mux.HandleFunc("GET /api/v1/connections", a.requireAuth(a.handleListConnections))
	mux.HandleFunc("DELETE /api/v1/connections/{conn_id}", a.requireAuth(a.handleKickConnection))

	// Key lifecycle
	mux.HandleFunc("GET /api/v1/keys", a.requireAuth(a.handleListKeys))
	mux.HandleFunc("POST /api/v1/keys", a.requireAuth(a.handleCreateKey))
	mux.HandleFunc("PATCH /api/v1/keys/{id}", a.requireAuth(a.handleUpdateKey))
	mux.HandleFunc("POST /api/v1/keys/import-legacy", a.requireAuth(a.handleImportLegacy))
	mux.HandleFunc("POST /api/v1/keys/{id}/rotate", a.requireAuth(a.handleRotateKey))
	mux.HandleFunc("POST /api/v1/keys/{id}/revoke", a.requireAuth(a.handleRevokeKey))
	mux.HandleFunc("POST /api/v1/keys/{id}/disable", a.requireAuth(a.handleDisableKey))
	mux.HandleFunc("POST /api/v1/keys/{id}/enable", a.requireAuth(a.handleEnableKey))
	mux.HandleFunc("DELETE /api/v1/keys/{id}", a.requireAuth(a.handleDeleteKey))
	mux.HandleFunc("GET /api/v1/keys/{id}/export", a.requireAuth(a.handleExportKey))
	mux.HandleFunc("GET /api/v1/keys/{id}/connections", a.requireAuth(a.handleListKeyConnections))

	if webFS != nil {
		mux.Handle("/", spaHandler(webFS))
	} else {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			writeJSONError(w, http.StatusNotFound, "not found")
		})
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

type authedHandler func(w http.ResponseWriter, r *http.Request, sess *AdminSession)

func (a *API) requireAuth(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, src, ok := a.auth.AuthenticateRequest(r)
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !a.auth.ValidateCSRF(r, sess, src) {
			writeJSONError(w, http.StatusForbidden, "csrf validation failed")
			return
		}
		next(w, r, sess)
	}
}

func (a *API) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	sess, err := a.auth.Login(req.Password, extractClientIP(r))
	if err != nil {
		switch {
		case errors.Is(err, ErrRateLimited):
			writeJSONError(w, http.StatusTooManyRequests, "too many failed login attempts, try again later")
		default:
			writeJSONError(w, http.StatusUnauthorized, "invalid password")
		}
		return
	}

	a.auth.SetSessionCookie(w, sess)
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      sess.Token,
		"csrf_token": sess.CSRFToken,
		"actor":      sess.Actor,
		"expires_at": sess.ExpiresAt,
	})
}

func (a *API) handleLogout(w http.ResponseWriter, r *http.Request, sess *AdminSession) {
	a.auth.Logout(sess.Token)
	a.auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (a *API) handleMe(w http.ResponseWriter, r *http.Request, sess *AdminSession) {
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"actor":         sess.Actor,
		"csrf_token":    sess.CSRFToken,
		"expires_at":    sess.ExpiresAt,
	})
}

func (a *API) handleChangePassword(w http.ResponseWriter, r *http.Request, sess *AdminSession) {
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	newSess, err := a.auth.ChangePassword(body.CurrentPassword, body.NewPassword, sess.Token, sess.Actor)
	if err != nil {
		switch {
		case errors.Is(err, ErrPasswordTooShort):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, ErrInvalidCredentials):
			writeJSONError(w, http.StatusBadRequest, "current password is incorrect")
		default:
			writeJSONError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}

	a.auth.SetSessionCookie(w, newSess)
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      newSess.Token,
		"csrf_token": newSess.CSRFToken,
		"expires_at": newSess.ExpiresAt,
	})
}

func (a *API) handleOverview(w http.ResponseWriter, r *http.Request, _ *AdminSession) {
	now := time.Now().UTC()
	sum := a.store.Summary(now)

	status := "stopped"
	listenAddr := DefaultListenAddr
	var fallbackCount, authFailCount int64
	tlsMode := "self-signed"
	dedupEnabled := false
	if a.server != nil {
		listenAddr = a.server.ListenAddr()
		if a.server.Running() {
			status = "running"
		}
		fallbackCount = a.server.FallbackCount()
		authFailCount = a.server.AuthFailCount()
		if m := a.server.TLSMode(); m != "" {
			tlsMode = m
		}
		dedupEnabled = a.server.DedupBackendEnabled()
	}

	legacy8443 := a.cfg.ProbeLegacy8443()
	hint := ""
	if legacy8443 {
		hint = "detected service listening on local :8443; keep multi-key data plane on a separate port (default :9443) for zero-downtime coexistence"
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":                    status,
		"version":                   a.cfg.Version,
		"listen_addr":               listenAddr,
		"console_addr":              a.cfg.ConsoleAddr,
		"legacy_port_8443_detected": legacy8443,
		"coexistence_hint":          hint,
		"active_keys":               sum.ActiveKeys,
		"total_keys":                sum.TotalKeys,
		"active_conns":              sum.ActiveConns,
		"total_bytes_up":            sum.TotalBytesUp,
		"total_bytes_down":          sum.TotalBytesDown,
		"rate_up_bps":               sum.RateUpBps,
		"rate_down_bps":             sum.RateDownBps,
		"fallback_count":            fallbackCount,
		"auth_fail_count":           authFailCount,
		"tls_mode":                  tlsMode,
		"dedup_backend_enabled":     dedupEnabled,
		"started_at":                a.startedAt,
		"uptime_seconds":            int64(now.Sub(a.startedAt).Seconds()),
		"memory_rss_bytes":          readMemoryRSSBytes(),
	})
}

func (a *API) handleListConnections(w http.ResponseWriter, r *http.Request, _ *AdminSession) {
	conns := make([]ConnectionInfo, 0)
	if a.server != nil {
		conns = a.server.Tracker().ListConnections("")
	}
	writeJSON(w, http.StatusOK, map[string]any{"connections": conns})
}

func (a *API) handleListKeyConnections(w http.ResponseWriter, r *http.Request, _ *AdminSession) {
	id := r.PathValue("id")
	if _, ok := a.store.GetKey(id); !ok {
		writeJSONError(w, http.StatusNotFound, ErrKeyNotFound.Error())
		return
	}
	conns := make([]ConnectionInfo, 0)
	if a.server != nil {
		conns = a.server.Tracker().ListConnections(id)
	}
	writeJSON(w, http.StatusOK, map[string]any{"connections": conns})
}

func (a *API) handleKickConnection(w http.ResponseWriter, r *http.Request, sess *AdminSession) {
	connID := r.PathValue("conn_id")
	if a.server == nil {
		writeJSONError(w, http.StatusNotFound, "connection not found")
		return
	}
	info, ok := a.server.Tracker().KickConn(connID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "connection not found")
		return
	}
	a.store.RecordAudit(AuditConnKick, sess.Actor, info.KeyID, info.KeyName, fmt.Sprintf("conn_id=%s remote=%s", info.ConnID, info.RemoteAddr))
	writeJSON(w, http.StatusOK, map[string]any{
		"kicked":  true,
		"conn_id": connID,
	})
}

func (a *API) handleListKeys(w http.ResponseWriter, r *http.Request, _ *AdminSession) {
	includeSecret := r.URL.Query().Get("include_secret") == "true"
	keys := a.store.ListKeys()
	if !includeSecret {
		for i := range keys {
			keys[i] = keys[i].MaskedCopy()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (a *API) handleCreateKey(w http.ResponseWriter, r *http.Request, sess *AdminSession) {
	var body struct {
		Name              string     `json:"name"`
		Note              string     `json:"note"`
		Secret            string     `json:"secret"`
		ExpiresInHours    float64    `json:"expires_in_hours"`
		ExpiresAt         *time.Time `json:"expires_at"`
		TrafficLimitBytes *int64     `json:"traffic_limit_bytes"`
		QuotaBytes        *int64     `json:"quota_bytes"`
		MaxConns          int        `json:"max_conns"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	expiresAt := body.ExpiresAt
	if expiresAt == nil && body.ExpiresInHours > 0 {
		t := time.Now().UTC().Add(time.Duration(body.ExpiresInHours * float64(time.Hour)))
		expiresAt = &t
	}
	var limit int64
	if body.QuotaBytes != nil {
		limit = *body.QuotaBytes
	} else if body.TrafficLimitBytes != nil {
		limit = *body.TrafficLimitBytes
	}

	rec, err := a.store.CreateKey(CreateKeyRequest{
		Name:              body.Name,
		Note:              body.Note,
		Secret:            body.Secret,
		ExpiresAt:         expiresAt,
		TrafficLimitBytes: limit,
		MaxConns:          body.MaxConns,
	}, sess.Actor)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidKeyInput):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, ErrKeyDuplicate):
			writeJSONError(w, http.StatusConflict, err.Error())
		default:
			writeJSONError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"key": rec})
}

func (a *API) handleUpdateKey(w http.ResponseWriter, r *http.Request, sess *AdminSession) {
	id := r.PathValue("id")
	var body struct {
		Name              *string         `json:"name"`
		Note              *string         `json:"note"`
		ExpiresAt         json.RawMessage `json:"expires_at"`
		ExpiresInHours    *float64        `json:"expires_in_hours"`
		QuotaBytes        *int64          `json:"quota_bytes"`
		TrafficLimitBytes *int64          `json:"traffic_limit_bytes"`
		MaxConns          *int            `json:"max_conns"`
		ResetTraffic      bool            `json:"reset_traffic"`
	}
	if err := decodeJSONBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	req := UpdateKeyRequest{
		Name:         body.Name,
		Note:         body.Note,
		MaxConns:     body.MaxConns,
		ResetTraffic: body.ResetTraffic,
	}
	if body.QuotaBytes != nil {
		req.TrafficLimitBytes = body.QuotaBytes
	} else if body.TrafficLimitBytes != nil {
		req.TrafficLimitBytes = body.TrafficLimitBytes
	}

	if body.ExpiresInHours != nil {
		if *body.ExpiresInHours < 0 {
			writeJSONError(w, http.StatusBadRequest, "expires_in_hours must be non-negative")
			return
		}
		if *body.ExpiresInHours == 0 {
			req.ClearExpiresAt = true
		} else {
			t := time.Now().UTC().Add(time.Duration(*body.ExpiresInHours * float64(time.Hour)))
			req.ExpiresAt = &t
		}
	} else if len(body.ExpiresAt) > 0 {
		raw := strings.TrimSpace(string(body.ExpiresAt))
		if raw == "null" || raw == `""` {
			req.ClearExpiresAt = true
		} else {
			var s string
			if err := json.Unmarshal(body.ExpiresAt, &s); err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid expires_at: must be RFC3339 string or null")
				return
			}
			s = strings.TrimSpace(s)
			if s == "" {
				req.ClearExpiresAt = true
			} else {
				parsed, err := time.Parse(time.RFC3339Nano, s)
				if err != nil {
					parsed, err = time.Parse(time.RFC3339, s)
					if err != nil {
						writeJSONError(w, http.StatusBadRequest, "invalid expires_at: must be RFC3339 timestamp")
						return
					}
				}
				t := parsed.UTC()
				req.ExpiresAt = &t
			}
		}
	}

	rec, err := a.store.UpdateKey(id, req, sess.Actor)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"key": rec.MaskedCopy()})
}

func (a *API) handleRotateKey(w http.ResponseWriter, r *http.Request, sess *AdminSession) {
	id := r.PathValue("id")
	var body struct {
		Secret string `json:"secret"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONBody(r, &body); err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	rec, err := a.store.RotateKey(id, body.Secret, sess.Actor)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	kicked := 0
	if a.server != nil {
		kicked = a.server.Tracker().KickKey(id)
	}
	exportPayload := a.buildExportPayload(rec, r)
	writeJSON(w, http.StatusOK, map[string]any{
		"key":          rec,
		"kicked_conns": kicked,
		"export":       exportPayload,
	})
}

func (a *API) handleRevokeKey(w http.ResponseWriter, r *http.Request, sess *AdminSession) {
	id := r.PathValue("id")
	rec, err := a.store.SetKeyStatus(id, KeyStatusRevoked, sess.Actor)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	kicked := 0
	if a.server != nil {
		kicked = a.server.Tracker().KickKey(id)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"key":             rec.MaskedCopy(),
		"kicked_sessions": kicked,
	})
}

func (a *API) handleDisableKey(w http.ResponseWriter, r *http.Request, sess *AdminSession) {
	id := r.PathValue("id")
	rec, err := a.store.SetKeyStatus(id, KeyStatusDisabled, sess.Actor)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	kicked := 0
	if a.server != nil {
		kicked = a.server.Tracker().KickKey(id)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"key":             rec.MaskedCopy(),
		"kicked_sessions": kicked,
	})
}

func (a *API) handleEnableKey(w http.ResponseWriter, r *http.Request, sess *AdminSession) {
	id := r.PathValue("id")
	rec, err := a.store.SetKeyStatus(id, KeyStatusActive, sess.Actor)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"key": rec.MaskedCopy(),
	})
}

func (a *API) handleDeleteKey(w http.ResponseWriter, r *http.Request, sess *AdminSession) {
	id := r.PathValue("id")
	_, err := a.store.DeleteKey(id, sess.Actor)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	kicked := 0
	if a.server != nil {
		kicked = a.server.Tracker().KickKey(id)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":         true,
		"id":              id,
		"kicked_sessions": kicked,
	})
}

func (a *API) handleExportKey(w http.ResponseWriter, r *http.Request, _ *AdminSession) {
	id := r.PathValue("id")
	rec, ok := a.store.GetKey(id)
	if !ok {
		writeJSONError(w, http.StatusNotFound, ErrKeyNotFound.Error())
		return
	}
	writeJSON(w, http.StatusOK, a.buildExportPayload(rec, r))
}

func (a *API) buildExportPayload(rec *KeyRecord, r *http.Request) map[string]any {
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		host = a.cfg.PublicHost
	}
	if host == "" {
		host = requestHostname(r)
	}
	if host == "" {
		host = "127.0.0.1"
	}

	port := a.resolveExportPort(r.URL.Query().Get("port"))
	sni := strings.TrimSpace(r.URL.Query().Get("sni"))
	if sni == "" {
		sni = a.cfg.ServerName
	}
	if sni == "" {
		sni = host
	}

	skipCertVerify := a.resolveSkipCertVerify(r.URL.Query().Get("insecure"))

	uri := buildAnyTLSURI(rec.Secret, host, port, sni, rec.Name, skipCertVerify)
	singbox := map[string]any{
		"type":        "anytls",
		"tag":         rec.Name,
		"server":      host,
		"server_port": port,
		"password":    rec.Secret,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": sni,
			"insecure":    skipCertVerify,
		},
	}
	mihomoYAML := buildMihomoYAML(rec.Name, host, port, rec.Secret, sni, skipCertVerify)
	shadowrocket := buildShadowrocketURI(rec.Secret, host, port, sni, rec.Name, skipCertVerify)
	v2rayn := buildV2RayNJSON(singbox)

	return map[string]any{
		"id":               rec.ID,
		"name":             rec.Name,
		"server_host":      host,
		"server_port":      port,
		"sni":              sni,
		"skip_cert_verify": skipCertVerify,
		"uri":              uri,
		"singbox":          singbox,
		"mihomo_yaml":      mihomoYAML,
		"mihomo":           mihomoYAML,
		"shadowrocket":     shadowrocket,
		"v2rayn":           v2rayn,
	}
}

func (a *API) resolveSkipCertVerify(queryInsecure string) bool {
	switch strings.ToLower(strings.TrimSpace(queryInsecure)) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default: // "auto" or empty
		if a.server != nil && a.server.TLSMode() == "custom" {
			return false
		}
		return true
	}
}

func (a *API) resolveExportPort(queryPort string) int {
	if queryPort != "" {
		if p, err := strconv.Atoi(queryPort); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	if a.cfg.PublicPort > 0 {
		return a.cfg.PublicPort
	}
	listenAddr := DefaultListenAddr
	if a.server != nil {
		listenAddr = a.server.ListenAddr()
	}
	if _, portStr, err := net.SplitHostPort(listenAddr); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
			return p
		}
	}
	return 9443
}

func (a *API) handleImportLegacy(w http.ResponseWriter, r *http.Request, sess *AdminSession) {
	var body struct {
		Name string `json:"name"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONBody(r, &body); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	filePath := a.cfg.LegacyPasswordFile

	rec, imported, err := a.store.ImportLegacyPasswordFile(filePath, body.Name, sess.Actor)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		if errors.Is(err, ErrInvalidKeyInput) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	status := http.StatusOK
	if imported {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{
		"key":      rec.MaskedCopy(),
		"imported": imported,
	})
}

func (a *API) handleListAudit(w http.ResponseWriter, r *http.Request, _ *AdminSession) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = min(n, maxAuditEvents)
		}
	}
	events := a.store.ListAudit(limit)
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func buildAnyTLSURI(secret, host string, port int, sni, name string, skipCertVerify bool) string {
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	q := url.Values{}
	if sni != "" {
		q.Set("sni", sni)
	}
	if skipCertVerify {
		q.Set("insecure", "1")
	} else {
		q.Set("insecure", "0")
	}
	return fmt.Sprintf("anytls://%s@%s/?%s#%s",
		url.User(secret).String(),
		hostPort,
		q.Encode(),
		url.QueryEscape(name),
	)
}

func buildShadowrocketURI(secret, host string, port int, sni, name string, skipCertVerify bool) string {
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	q := url.Values{}
	if sni != "" {
		q.Set("peer", sni)
		q.Set("sni", sni)
	}
	if skipCertVerify {
		q.Set("allowInsecure", "1")
	} else {
		q.Set("allowInsecure", "0")
	}
	return fmt.Sprintf("anytls://%s@%s?%s#%s",
		url.User(secret).String(),
		hostPort,
		q.Encode(),
		url.QueryEscape(name),
	)
}

func buildV2RayNJSON(singbox map[string]any) string {
	b, err := json.MarshalIndent(singbox, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(b)
}

func buildMihomoYAML(name, host string, port int, secret, sni string, skipCertVerify bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "- name: %s\n", yamlQuote(name))
	fmt.Fprintf(&b, "  type: anytls\n")
	fmt.Fprintf(&b, "  server: %s\n", yamlQuote(host))
	fmt.Fprintf(&b, "  port: %d\n", port)
	fmt.Fprintf(&b, "  password: %s\n", yamlQuote(secret))
	if sni != "" {
		fmt.Fprintf(&b, "  sni: %s\n", yamlQuote(sni))
	}
	fmt.Fprintf(&b, "  skip-cert-verify: %t\n", skipCertVerify)
	fmt.Fprintf(&b, "  udp: false\n")
	return b.String()
}

func extractClientIP(r *http.Request) string {
	remoteIP := normalizeIP(r.RemoteAddr)
	if addr, err := netip.ParseAddr(remoteIP); err == nil && addr.Unmap().IsLoopback() {
		if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
			if parsed, err := netip.ParseAddr(realIP); err == nil {
				return parsed.Unmap().String()
			}
		}
	}
	return remoteIP
}

func yamlQuote(s string) string {
	return strconv.Quote(s)
}

func requestHostname(r *http.Request) string {
	h := r.Host
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrKeyNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrKeyRevoked), errors.Is(err, ErrKeyDuplicate), errors.Is(err, ErrKeyNameDuplicate):
		writeJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrInvalidKeyStatus), errors.Is(err, ErrInvalidKeyInput):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	default:
		writeJSONError(w, http.StatusInternalServerError, err.Error())
	}
}

func decodeJSONBody(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("empty request body")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid json: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func probeLocalPort8443() bool {
	c, err := net.DialTimeout("tcp", "127.0.0.1:8443", 50*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func readMemoryRSSBytes() uint64 {
	if raw, err := os.ReadFile("/proc/self/statm"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 2 {
			if pages, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				return pages * uint64(os.Getpagesize())
			}
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.Sys
}

func spaHandler(webFS fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(webFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSONError(w, http.StatusNotFound, "not found")
			return
		}
		clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if clean == "" {
			clean = "index.html"
		}
		if f, err := webFS.Open(clean); err == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}
		// Fallback to index.html for client-side SPA routing.
		indexBytes, err := fs.ReadFile(webFS, "index.html")
		if err != nil {
			writeJSONError(w, http.StatusNotFound, "not found")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexBytes)
	})
}
