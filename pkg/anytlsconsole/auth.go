package anytlsconsole

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pbkdf2Iterations   = 100_000
	pbkdf2SaltLen      = 16
	pbkdf2KeyLen       = 32
	pbkdf2SchemePrefix = "pbkdf2-sha256"

	SessionCookieName     = "anytls_console_session"
	CSRFHeaderName        = "X-CSRF-Token"
	defaultSessionTTL     = 24 * time.Hour
	defaultMaxLoginFails  = 10
	defaultRateWindow     = 5 * time.Minute
	maxTrackedFailureIPs  = 4096
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrRateLimited        = errors.New("too many failed login attempts")
	ErrWeakPassword       = errors.New("password must not be empty")
	ErrPasswordTooShort   = errors.New("new password must be at least 12 characters")
)

const MinAdminPasswordLength = 12

// AdminCredentialFile is the JSON structure persisted to admin.json (0600).
type AdminCredentialFile struct {
	Version      int       `json:"version"`
	PasswordHash string    `json:"password_hash"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// WriteAdminCredentialFile atomically writes an admin password hash file with 0600 permissions.
func WriteAdminCredentialFile(path, hash string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create admin dir: %w", err)
	}
	cred := AdminCredentialFile{
		Version:      1,
		PasswordHash: hash,
		UpdatedAt:    time.Now().UTC(),
	}
	data, err := json.MarshalIndent(cred, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal admin file: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".admin-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp admin file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp admin file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp admin file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp admin file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp admin file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename admin file: %w", err)
	}
	cleanup = false
	return nil
}

// pbkdf2SHA256 implements RFC 2898 PBKDF2 with HMAC-SHA256 using only the Go standard library.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)

	var blockIdx [4]byte
	for block := 1; block <= numBlocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		binary.BigEndian.PutUint32(blockIdx[:], uint32(block))
		mac.Write(blockIdx[:])
		u := mac.Sum(nil)

		t := make([]byte, len(u))
		copy(t, u)

		for i := 2; i <= iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// HashPassword hashes a plaintext password with PBKDF2-HMAC-SHA256 (100,000 iterations, 16B random salt).
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", ErrWeakPassword
	}
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	dk := pbkdf2SHA256([]byte(password), salt, pbkdf2Iterations, pbkdf2KeyLen)
	return fmt.Sprintf("%s$%d$%s$%s",
		pbkdf2SchemePrefix,
		pbkdf2Iterations,
		hex.EncodeToString(salt),
		hex.EncodeToString(dk),
	), nil
}

// VerifyPassword verifies a plaintext password against a PBKDF2-HMAC-SHA256 hash string.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != pbkdf2SchemePrefix {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 {
		return false
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := hex.DecodeString(parts[3])
	if err != nil || len(expected) == 0 {
		return false
	}
	actual := pbkdf2SHA256([]byte(password), salt, iter, len(expected))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// AdminAuthConfig configures admin authentication, cookies, and login rate limiting.
type AdminAuthConfig struct {
	InitialPassword     string
	InitialPasswordHash string
	AdminFile           string
	SessionTTL          time.Duration
	SecureCookie        bool
	MaxFailedAttempts   int
	RateLimitWindow     time.Duration
	Now                 func() time.Time
}

// AdminSession represents an active authenticated console session.
type AdminSession struct {
	Token     string    `json:"token"`
	CSRFToken string    `json:"csrf_token"`
	Actor     string    `json:"actor"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type authSource int

const (
	authSourceNone authSource = iota
	authSourceCookie
	authSourceBearer
)

type ipFailureState struct {
	attempts      []time.Time
	auditLoggedAt time.Time
}

// AdminAuth handles admin password hashing/verification, sessions, CSRF validation, and IP rate limiting.
type AdminAuth struct {
	store             *Store
	adminFile         string
	sessionTTL        time.Duration
	secureCookie      bool
	maxFailedAttempts int
	rateWindow        time.Duration
	nowFn             func() time.Time

	mu           sync.Mutex
	passwordHash string
	sessions     map[string]*AdminSession
	failuresByIP map[string]*ipFailureState
}

// NewAdminAuth creates an AdminAuth instance backed by an optional Store for hash persistence and audit logs.
func NewAdminAuth(store *Store, cfg AdminAuthConfig) (*AdminAuth, error) {
	ttl := cfg.SessionTTL
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	maxFails := cfg.MaxFailedAttempts
	if maxFails <= 0 {
		maxFails = defaultMaxLoginFails
	}
	window := cfg.RateLimitWindow
	if window <= 0 {
		window = defaultRateWindow
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	var hash string
	if store != nil {
		hash = store.AdminPasswordHash()
	}
	if hash == "" {
		if cfg.InitialPasswordHash != "" {
			hash = cfg.InitialPasswordHash
		} else if cfg.InitialPassword != "" {
			var err error
			hash, err = HashPassword(cfg.InitialPassword)
			if err != nil {
				return nil, err
			}
			if store != nil {
				if err := store.SetAdminPasswordHash(hash, "system", false); err != nil {
					return nil, err
				}
			}
		} else {
			return nil, errors.New("admin password or persisted hash is required")
		}
	}

	return &AdminAuth{
		store:             store,
		adminFile:         cfg.AdminFile,
		sessionTTL:        ttl,
		secureCookie:      cfg.SecureCookie,
		maxFailedAttempts: maxFails,
		rateWindow:        window,
		nowFn:             nowFn,
		passwordHash:      hash,
		sessions:          make(map[string]*AdminSession),
		failuresByIP:      make(map[string]*ipFailureState),
	}, nil
}

// ResetPassword replaces the admin password hash, invalidates all active sessions, and logs an audit event.
func (a *AdminAuth) ResetPassword(newPassword, actor string) error {
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	if a.adminFile != "" {
		if err := WriteAdminCredentialFile(a.adminFile, hash); err != nil {
			return err
		}
	}
	a.mu.Lock()
	a.passwordHash = hash
	clear(a.sessions)
	a.mu.Unlock()

	if a.store != nil {
		return a.store.SetAdminPasswordHash(hash, actor, true)
	}
	return nil
}

// ChangePassword verifies currentPassword, enforces newPassword length >= 12,
// atomically writes admin.json (when configured), updates the in-memory hash,
// revokes all existing sessions (including currentToken), issues a fresh session, and logs an audit event.
func (a *AdminAuth) ChangePassword(currentPassword, newPassword, currentToken, actor string) (*AdminSession, error) {
	_ = currentToken
	if len(newPassword) < MinAdminPasswordLength {
		return nil, ErrPasswordTooShort
	}

	a.mu.Lock()
	curHash := a.passwordHash
	a.mu.Unlock()

	if !VerifyPassword(currentPassword, curHash) {
		return nil, ErrInvalidCredentials
	}

	newHash, err := HashPassword(newPassword)
	if err != nil {
		return nil, err
	}

	tokBytes := make([]byte, 32)
	if _, err := rand.Read(tokBytes); err != nil {
		return nil, err
	}
	csrfBytes := make([]byte, 16)
	if _, err := rand.Read(csrfBytes); err != nil {
		return nil, err
	}

	now := a.nowFn()
	if actor == "" {
		actor = "admin"
	}
	newSess := &AdminSession{
		Token:     hex.EncodeToString(tokBytes),
		CSRFToken: hex.EncodeToString(csrfBytes),
		Actor:     actor,
		CreatedAt: now,
		ExpiresAt: now.Add(a.sessionTTL),
	}

	a.mu.Lock()
	if a.passwordHash != curHash {
		a.mu.Unlock()
		return nil, ErrInvalidCredentials
	}
	if a.adminFile != "" {
		if err := WriteAdminCredentialFile(a.adminFile, newHash); err != nil {
			a.mu.Unlock()
			return nil, fmt.Errorf("persist admin credential file: %w", err)
		}
	}
	a.passwordHash = newHash
	clear(a.sessions)
	a.sessions[newSess.Token] = newSess
	a.mu.Unlock()

	if a.store != nil {
		if err := a.store.SetAdminPasswordHash(newHash, actor, false); err != nil {
			return nil, err
		}
		a.store.RecordAudit(AuditAdminPwdChange, actor, "admin", "admin", "password changed via console")
	}

	cp := *newSess
	return &cp, nil
}

// Login authenticates an admin password with per-IP sliding-window rate limiting.
func (a *AdminAuth) Login(password, clientIP string) (*AdminSession, error) {
	now := a.nowFn()
	ip := normalizeIP(clientIP)

	a.mu.Lock()
	if limited, shouldAudit := a.checkRateLimitLocked(ip, now); limited {
		a.mu.Unlock()
		if shouldAudit && a.store != nil {
			a.store.RecordAudit(AuditAuthLoginFailed, "admin", "", "", fmt.Sprintf("ip=%s reason=rate_limited", ip))
		}
		return nil, ErrRateLimited
	}
	hash := a.passwordHash
	a.mu.Unlock()

	if !VerifyPassword(password, hash) {
		a.mu.Lock()
		alreadyLimited, shouldAuditLimit := a.checkRateLimitLocked(ip, now)
		if !alreadyLimited {
			a.recordFailureLocked(ip, now)
		}
		a.mu.Unlock()
		if alreadyLimited {
			if shouldAuditLimit && a.store != nil {
				a.store.RecordAudit(AuditAuthLoginFailed, "admin", "", "", fmt.Sprintf("ip=%s reason=rate_limited", ip))
			}
			return nil, ErrRateLimited
		}
		if a.store != nil {
			a.store.RecordAudit(AuditAuthLoginFailed, "admin", "", "", fmt.Sprintf("ip=%s reason=invalid_password", ip))
		}
		return nil, ErrInvalidCredentials
	}

	tokBytes := make([]byte, 32)
	if _, err := rand.Read(tokBytes); err != nil {
		return nil, err
	}
	csrfBytes := make([]byte, 16)
	if _, err := rand.Read(csrfBytes); err != nil {
		return nil, err
	}

	sess := &AdminSession{
		Token:     hex.EncodeToString(tokBytes),
		CSRFToken: hex.EncodeToString(csrfBytes),
		Actor:     "admin",
		CreatedAt: now,
		ExpiresAt: now.Add(a.sessionTTL),
	}

	a.mu.Lock()
	if a.passwordHash != hash {
		a.mu.Unlock()
		return nil, ErrInvalidCredentials
	}
	if limited, shouldAudit := a.checkRateLimitLocked(ip, now); limited {
		a.mu.Unlock()
		if shouldAudit && a.store != nil {
			a.store.RecordAudit(AuditAuthLoginFailed, "admin", "", "", fmt.Sprintf("ip=%s reason=rate_limited", ip))
		}
		return nil, ErrRateLimited
	}
	delete(a.failuresByIP, ip)
	a.pruneExpiredSessionsLocked(now)
	a.sessions[sess.Token] = sess
	a.mu.Unlock()

	if a.store != nil {
		a.store.RecordAudit(AuditAuthLogin, sess.Actor, "", "", fmt.Sprintf("ip=%s", ip))
	}
	cp := *sess
	return &cp, nil
}

// Logout invalidates a session token.
func (a *AdminAuth) Logout(token string) {
	if token == "" {
		return
	}
	a.mu.Lock()
	delete(a.sessions, token)
	a.mu.Unlock()
}

// AuthenticateRequest extracts and validates a session from Authorization Bearer or Cookie.
func (a *AdminAuth) AuthenticateRequest(r *http.Request) (*AdminSession, authSource, bool) {
	var token string
	var src authSource

	if authz := strings.TrimSpace(r.Header.Get("Authorization")); authz != "" {
		if after, ok := strings.CutPrefix(authz, "Bearer "); ok {
			token = strings.TrimSpace(after)
			src = authSourceBearer
		}
	}
	if token == "" {
		if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
			token = c.Value
			src = authSourceCookie
		}
	}
	if token == "" {
		return nil, authSourceNone, false
	}

	now := a.nowFn()
	a.mu.Lock()
	sess, ok := a.sessions[token]
	if ok && now.After(sess.ExpiresAt) {
		delete(a.sessions, token)
		ok = false
	}
	var cp AdminSession
	if ok {
		cp = *sess
	}
	a.mu.Unlock()

	if !ok {
		return nil, authSourceNone, false
	}
	return &cp, src, true
}

// ValidateCSRF checks CSRF defenses on state-changing requests authenticated via Cookie.
// Safe methods and Authorization: Bearer requests are allowed without CSRF headers.
func (a *AdminAuth) ValidateCSRF(r *http.Request, sess *AdminSession, src authSource) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if src == authSourceBearer {
		return true
	}
	if sess == nil {
		return false
	}

	// 1. Explicit X-CSRF-Token check if provided.
	if csrfHeader := strings.TrimSpace(r.Header.Get(CSRFHeaderName)); csrfHeader != "" {
		return subtle.ConstantTimeCompare([]byte(csrfHeader), []byte(sess.CSRFToken)) == 1
	}

	// 2. Fallback to Fetch Metadata / Origin same-origin verification.
	secFetch := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if secFetch == "" && origin == "" {
		return false
	}
	if secFetch != "" && secFetch != "same-origin" {
		return false
	}
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	return true
}

// SetSessionCookie writes the HttpOnly, SameSite=Strict session cookie to w.
func (a *AdminAuth) SetSessionCookie(w http.ResponseWriter, sess *AdminSession) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sess.Token,
		Path:     "/",
		Expires:  sess.ExpiresAt,
		MaxAge:   int(time.Until(sess.ExpiresAt).Seconds()),
		HttpOnly: true,
		Secure:   a.secureCookie,
		SameSite: http.SameSiteStrictMode,
	})
}

// ClearSessionCookie expires the session cookie on the client.
func (a *AdminAuth) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.secureCookie,
		SameSite: http.SameSiteStrictMode,
	})
}

func (a *AdminAuth) checkRateLimitLocked(ip string, now time.Time) (limited bool, shouldAudit bool) {
	st, ok := a.failuresByIP[ip]
	if !ok {
		return false, false
	}
	cutoff := now.Add(-a.rateWindow)
	kept := st.attempts[:0]
	for _, t := range st.attempts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(a.failuresByIP, ip)
		return false, false
	}
	st.attempts = kept
	if len(kept) < a.maxFailedAttempts {
		return false, false
	}
	if st.auditLoggedAt.IsZero() || !st.auditLoggedAt.After(cutoff) {
		st.auditLoggedAt = now
		return true, true
	}
	return true, false
}

func (a *AdminAuth) recordFailureLocked(ip string, now time.Time) {
	cutoff := now.Add(-a.rateWindow)
	st, ok := a.failuresByIP[ip]
	if !ok {
		if len(a.failuresByIP) >= maxTrackedFailureIPs {
			a.evictFailuresLocked(cutoff)
		}
		st = &ipFailureState{}
		a.failuresByIP[ip] = st
	}
	kept := st.attempts[:0]
	for _, t := range st.attempts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	st.attempts = append(kept, now)
}

func (a *AdminAuth) evictFailuresLocked(cutoff time.Time) {
	var oldestIP string
	var oldestTime time.Time
	for k, st := range a.failuresByIP {
		kept := st.attempts[:0]
		for _, t := range st.attempts {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(a.failuresByIP, k)
			continue
		}
		st.attempts = kept
		last := kept[len(kept)-1]
		if oldestIP == "" || last.Before(oldestTime) {
			oldestIP = k
			oldestTime = last
		}
	}
	if len(a.failuresByIP) >= maxTrackedFailureIPs && oldestIP != "" {
		delete(a.failuresByIP, oldestIP)
	}
}

func (a *AdminAuth) pruneExpiredSessionsLocked(now time.Time) {
	for tok, sess := range a.sessions {
		if now.After(sess.ExpiresAt) {
			delete(a.sessions, tok)
		}
	}
}

func normalizeIP(remoteAddr string) string {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}
