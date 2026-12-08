package edgeproto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// HTTP authentication headers carried on Carrier connections (§5.1).
const (
	HeaderNode   = "X-Edge-Node"
	HeaderTarget = "X-Edge-Target"
	HeaderTs     = "X-Edge-Ts"
	HeaderNonce  = "X-Edge-Nonce"
	HeaderSig    = "X-Edge-Sig"
)

const (
	DefaultMaxClockSkew    = 60 * time.Second
	DefaultNonceTTL        = 3 * time.Minute
	DefaultMaxNonceEntries = 65536

	MaxNodeIDLen = 64
	MinNonceLen  = 8
	MaxNonceLen  = 128
)

var (
	ErrAuthMissingHeader    = errors.New("edgeproto: missing authentication header")
	ErrAuthInvalidNode      = errors.New("edgeproto: invalid node id")
	ErrAuthInvalidTimestamp = errors.New("edgeproto: invalid timestamp")
	ErrAuthClockSkew        = errors.New("edgeproto: timestamp outside allowed skew")
	ErrAuthInvalidNonce     = errors.New("edgeproto: invalid nonce")
	ErrAuthInvalidSignature = errors.New("edgeproto: invalid signature")
	ErrAuthReplay           = errors.New("edgeproto: replayed nonce")
	ErrAuthNoKeys           = errors.New("edgeproto: keyring has no active keys")
	ErrNonceCacheFull       = errors.New("edgeproto: nonce cache capacity exceeded")
	ErrKeyFilePermissions   = errors.New("edgeproto: key file permissions too permissive (require 0600)")
	ErrInvalidKeyFile       = errors.New("edgeproto: invalid key file format")
)

// KeyFileOptions configures key file loading behavior.
type KeyFileOptions struct {
	// SkipPermCheck disables the strict 0600 (no group/other access) permission
	// check. Leave false in production; intended only for tests on filesystems
	// that do not support POSIX file modes.
	SkipPermCheck bool
}

// ValidateNodeID checks that nodeID is non-empty, bounded, and contains only
// safe identifier characters ([a-zA-Z0-9._-]).
func ValidateNodeID(nodeID string) error {
	if len(nodeID) == 0 || len(nodeID) > MaxNodeIDLen {
		return ErrAuthInvalidNode
	}
	for i := 0; i < len(nodeID); i++ {
		c := nodeID[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return ErrAuthInvalidNode
		}
	}
	return nil
}

func validateNonce(nonce string) error {
	if len(nonce) < MinNonceLen || len(nonce) > MaxNonceLen {
		return ErrAuthInvalidNonce
	}
	for i := 0; i < len(nonce); i++ {
		c := nonce[i]
		if c <= 0x20 || c >= 0x7f {
			return ErrAuthInvalidNonce
		}
	}
	return nil
}

// KeyRing holds a current secret and an optional next secret for zero-downtime
// overlapping key rotation. Secrets are never included in errors or logs.
type KeyRing struct {
	mu      sync.RWMutex
	current []byte
	next    []byte
}

// NewKeyRing constructs an in-memory KeyRing. current must be non-empty.
func NewKeyRing(current, next []byte) (*KeyRing, error) {
	kr := &KeyRing{}
	if err := kr.SetKeys(current, next); err != nil {
		return nil, err
	}
	return kr, nil
}

// LoadKeyRing loads a KeyRing from path. Unless opts.SkipPermCheck is true,
// the file must not grant any group or other permissions (mode & 0077 == 0).
func LoadKeyRing(path string, opts *KeyFileOptions) (*KeyRing, error) {
	kr := &KeyRing{}
	if err := kr.ReloadFile(path, opts); err != nil {
		return nil, err
	}
	return kr, nil
}

// ReloadFile atomically reloads current and optional next secrets from path.
// On any error, the previously loaded keys remain intact.
func (kr *KeyRing) ReloadFile(path string, opts *KeyFileOptions) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("edgeproto: stat key file: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("%w: path is a directory", ErrInvalidKeyFile)
	}
	skipPerm := opts != nil && opts.SkipPermCheck
	if !skipPerm && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: mode %04o", ErrKeyFilePermissions, info.Mode().Perm())
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("edgeproto: read key file: %w", err)
	}
	cur, nxt, err := parseKeyFile(data)
	if err != nil {
		return err
	}
	return kr.SetKeys(cur, nxt)
}

// SetKeys atomically replaces the active keys. current must be non-empty.
func (kr *KeyRing) SetKeys(current, next []byte) error {
	cur := bytes.TrimSpace(current)
	nxt := bytes.TrimSpace(next)
	if len(cur) == 0 {
		return fmt.Errorf("%w: missing current key", ErrInvalidKeyFile)
	}
	curCopy := make([]byte, len(cur))
	copy(curCopy, cur)

	var nxtCopy []byte
	if len(nxt) > 0 {
		nxtCopy = make([]byte, len(nxt))
		copy(nxtCopy, nxt)
	}

	kr.mu.Lock()
	kr.current = curCopy
	kr.next = nxtCopy
	kr.mu.Unlock()
	return nil
}

// Current returns a copy of the current active secret.
func (kr *KeyRing) Current() []byte {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	if len(kr.current) == 0 {
		return nil
	}
	out := make([]byte, len(kr.current))
	copy(out, kr.current)
	return out
}

// HasNext reports whether a secondary overlapping key is configured.
func (kr *KeyRing) HasNext() bool {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	return len(kr.next) > 0
}

func (kr *KeyRing) snapshot() (current, next []byte) {
	kr.mu.RLock()
	current = kr.current
	next = kr.next
	kr.mu.RUnlock()
	return current, next
}

// parseKeyFile parses either YAML (current: ... / next: ...) or line-based
// key=value format (current=... / next=...). It deliberately never echoes raw
// file content or secret values in returned errors.
func parseKeyFile(data []byte) (current, next []byte, err error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil, fmt.Errorf("%w: empty key file", ErrInvalidKeyFile)
	}

	// First try key=value line format if lines contain '=' without YAML mapping colons.
	if cur, nxt, ok, parseErr := parseKVKeyFile(trimmed); ok {
		if parseErr != nil {
			return nil, nil, parseErr
		}
		return cur, nxt, nil
	}

	// Otherwise parse as YAML mapping.
	var doc struct {
		Current string `yaml:"current"`
		Next    string `yaml:"next"`
	}
	var node yaml.Node
	if yamlErr := yaml.Unmarshal(trimmed, &node); yamlErr != nil {
		return nil, nil, fmt.Errorf("%w: malformed yaml", ErrInvalidKeyFile)
	}
	if err := node.Decode(&doc); err != nil {
		return nil, nil, fmt.Errorf("%w: malformed yaml structure", ErrInvalidKeyFile)
	}
	cur := strings.TrimSpace(doc.Current)
	nxt := strings.TrimSpace(doc.Next)
	if cur == "" {
		return nil, nil, fmt.Errorf("%w: missing current key", ErrInvalidKeyFile)
	}
	return []byte(cur), []byte(nxt), nil
}

func parseKVKeyFile(data []byte) (current, next []byte, matched bool, err error) {
	lines := strings.Split(string(data), "\n")
	var cur, nxt string
	sawKV := false
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		colon := strings.IndexByte(line, ':')
		if eq <= 0 || (colon > 0 && colon < eq) {
			if sawKV {
				return nil, nil, true, fmt.Errorf("%w: invalid key=value line", ErrInvalidKeyFile)
			}
			return nil, nil, false, nil
		}
		sawKV = true
		k := strings.ToLower(strings.TrimSpace(line[:eq]))
		v := strings.TrimSpace(line[eq+1:])
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		switch k {
		case "current":
			cur = v
		case "next":
			nxt = v
		default:
			return nil, nil, true, fmt.Errorf("%w: unknown key field", ErrInvalidKeyFile)
		}
	}
	if !sawKV {
		return nil, nil, false, nil
	}
	if cur == "" {
		return nil, nil, true, fmt.Errorf("%w: missing current key", ErrInvalidKeyFile)
	}
	return []byte(cur), []byte(nxt), true, nil
}

func normalizeAuthHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if hn, port, err := net.SplitHostPort(h); err == nil {
		hn = strings.ToLower(strings.TrimRight(hn, "."))
		return net.JoinHostPort(hn, port)
	}
	return strings.ToLower(strings.TrimRight(h, "."))
}

func computeSignatureMAC(method, host, path, rawQuery, nodeID, ts, nonce string, secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(method))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(host))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(path))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(rawQuery))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(nodeID))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(ts))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(nonce))
	return mac.Sum(nil)
}

func computeDialSignatureMAC(method, host, path, rawQuery, clientID, target, ts, nonce string, secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("DIAL\n"))
	mac.Write([]byte(method))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(host))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(path))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(rawQuery))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(clientID))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(target))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(ts))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(nonce))
	return mac.Sum(nil)
}

// SignRequest populates X-Edge-Node, X-Edge-Ts, X-Edge-Nonce (generating a
// random 128-bit hex nonce if not already set on req.Header), and X-Edge-Sig.
func SignRequest(req *http.Request, nodeID string, secret []byte, now time.Time) error {
	if req == nil || req.URL == nil {
		return ErrAuthMissingHeader
	}
	if err := ValidateNodeID(nodeID); err != nil {
		return err
	}
	if len(secret) == 0 {
		return ErrAuthNoKeys
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}

	nonce := req.Header.Get(HeaderNonce)
	if nonce == "" {
		var rnd [16]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return fmt.Errorf("edgeproto: generate nonce: %w", err)
		}
		nonce = hex.EncodeToString(rnd[:])
	} else if err := validateNonce(nonce); err != nil {
		return err
	}

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	normHost := normalizeAuthHost(host)

	ts := strconv.FormatInt(now.Unix(), 10)
	sig := computeSignatureMAC(req.Method, normHost, req.URL.Path, req.URL.RawQuery, nodeID, ts, nonce, secret)

	req.Header.Set(HeaderNode, nodeID)
	req.Header.Set(HeaderTs, ts)
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderSig, hex.EncodeToString(sig))
	return nil
}

// SignDialRequest populates X-Edge-Node (with clientID), X-Edge-Target,
// X-Edge-Ts, X-Edge-Nonce (generating a random 128-bit hex nonce if not
// already set on req.Header), and X-Edge-Sig using the domain-separated
// "DIAL\n" HMAC-SHA256 construction.
func SignDialRequest(req *http.Request, clientID, target string, secret []byte, now time.Time) error {
	if req == nil || req.URL == nil {
		return ErrAuthMissingHeader
	}
	if err := ValidateNodeID(clientID); err != nil {
		return err
	}
	if err := ValidateTCPRouteName(target); err != nil {
		return err
	}
	if len(secret) == 0 {
		return ErrAuthNoKeys
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}

	nonce := req.Header.Get(HeaderNonce)
	if nonce == "" {
		var rnd [16]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return fmt.Errorf("edgeproto: generate nonce: %w", err)
		}
		nonce = hex.EncodeToString(rnd[:])
	} else if err := validateNonce(nonce); err != nil {
		return err
	}

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	normHost := normalizeAuthHost(host)

	ts := strconv.FormatInt(now.Unix(), 10)
	sig := computeDialSignatureMAC(req.Method, normHost, req.URL.Path, req.URL.RawQuery, clientID, target, ts, nonce, secret)

	req.Header.Set(HeaderNode, clientID)
	req.Header.Set(HeaderTarget, target)
	req.Header.Set(HeaderTs, ts)
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderSig, hex.EncodeToString(sig))
	return nil
}

// AuthenticatorConfig configures Carrier authentication and replay protection.
type AuthenticatorConfig struct {
	MaxClockSkew    time.Duration
	NonceTTL        time.Duration
	MaxNonceEntries int
}

// Authenticator verifies HMAC-SHA256 Carrier requests and enforces a bounded
// replay cache. Verification strictly validates headers, nodeID, timestamp, and
// constant-time HMAC BEFORE reading or writing the nonce cache.
type Authenticator struct {
	keys            *KeyRing
	maxClockSkew    time.Duration
	nonceTTL        time.Duration
	maxNonceEntries int

	mu     sync.Mutex
	nonces map[string]time.Time
}

// NewAuthenticator creates an Authenticator backed by keys.
func NewAuthenticator(keys *KeyRing, cfg *AuthenticatorConfig) *Authenticator {
	maxSkew := DefaultMaxClockSkew
	nonceTTL := DefaultNonceTTL
	maxEntries := DefaultMaxNonceEntries
	if cfg != nil {
		if cfg.MaxClockSkew > 0 {
			maxSkew = cfg.MaxClockSkew
		}
		if cfg.NonceTTL > 0 {
			nonceTTL = cfg.NonceTTL
		}
		if cfg.MaxNonceEntries > 0 {
			maxEntries = cfg.MaxNonceEntries
		}
	}
	if minTTL := 2*maxSkew + 30*time.Second; nonceTTL < minTTL {
		nonceTTL = minTTL
	}
	return &Authenticator{
		keys:            keys,
		maxClockSkew:    maxSkew,
		nonceTTL:        nonceTTL,
		maxNonceEntries: maxEntries,
		nonces:          make(map[string]time.Time),
	}
}

// Verify authenticates req at time now and returns the verified nodeID.
//
// Strict verification order (§5.1):
//  1. Required headers present + nodeID and nonce syntax validation
//  2. Timestamp parse + |now - ts| <= MaxClockSkew (default 60s)
//  3. Constant-time HMAC-SHA256 verification against current/next keys
//  4. Bounded replay-cache lookup and insertion (ONLY after step 3 passes)
func (a *Authenticator) Verify(req *http.Request, now time.Time) (string, error) {
	if req == nil || req.URL == nil {
		return "", ErrAuthMissingHeader
	}

	nodeID := req.Header.Get(HeaderNode)
	tsStr := req.Header.Get(HeaderTs)
	nonce := req.Header.Get(HeaderNonce)
	sigHex := req.Header.Get(HeaderSig)
	if nodeID == "" || tsStr == "" || nonce == "" || sigHex == "" {
		return "", ErrAuthMissingHeader
	}
	if err := ValidateNodeID(nodeID); err != nil {
		return "", err
	}
	if err := validateNonce(nonce); err != nil {
		return "", err
	}

	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return "", ErrAuthInvalidTimestamp
	}
	skew := now.Sub(time.Unix(tsSec, 0))
	if skew < -a.maxClockSkew || skew > a.maxClockSkew {
		return "", ErrAuthClockSkew
	}

	if len(sigHex) != sha256.Size*2 {
		return "", ErrAuthInvalidSignature
	}
	gotSig, err := hex.DecodeString(sigHex)
	if err != nil || len(gotSig) != sha256.Size {
		return "", ErrAuthInvalidSignature
	}

	if a.keys == nil {
		return "", ErrAuthNoKeys
	}
	cur, nxt := a.keys.snapshot()
	if len(cur) == 0 {
		return "", ErrAuthNoKeys
	}

	normHost := normalizeAuthHost(req.Host)
	expectedCur := computeSignatureMAC(req.Method, normHost, req.URL.Path, req.URL.RawQuery, nodeID, tsStr, nonce, cur)
	valid := hmac.Equal(gotSig, expectedCur)
	if !valid && len(nxt) > 0 {
		expectedNext := computeSignatureMAC(req.Method, normHost, req.URL.Path, req.URL.RawQuery, nodeID, tsStr, nonce, nxt)
		valid = hmac.Equal(gotSig, expectedNext)
	}
	if !valid {
		return "", ErrAuthInvalidSignature
	}

	// Only reach the nonce cache after full cryptographic verification succeeds.
	cacheKey := nodeID + "\x00" + nonce
	a.mu.Lock()
	defer a.mu.Unlock()

	if exp, exists := a.nonces[cacheKey]; exists {
		if now.Before(exp) {
			return "", ErrAuthReplay
		}
		delete(a.nonces, cacheKey)
	}

	if len(a.nonces) >= a.maxNonceEntries {
		a.pruneLocked(now)
	}
	if len(a.nonces) >= a.maxNonceEntries {
		return "", ErrNonceCacheFull
	}

	a.nonces[cacheKey] = now.Add(a.nonceTTL)
	return nodeID, nil
}

// VerifyDial authenticates a Named TCP Dial request at time now and returns
// the verified clientID and target TCP route name.
//
// Strict verification order (identical to Verify, with domain separation):
//  1. Required headers present + clientID, target, and nonce syntax validation
//  2. Timestamp parse + |now - ts| <= MaxClockSkew
//  3. Constant-time HMAC-SHA256 verification against current/next keys using "DIAL\n" prefix
//  4. Bounded replay-cache lookup and insertion (ONLY after step 3 passes)
func (a *Authenticator) VerifyDial(req *http.Request, now time.Time) (clientID, target string, err error) {
	if req == nil || req.URL == nil {
		return "", "", ErrAuthMissingHeader
	}

	clientID = req.Header.Get(HeaderNode)
	target = req.Header.Get(HeaderTarget)
	tsStr := req.Header.Get(HeaderTs)
	nonce := req.Header.Get(HeaderNonce)
	sigHex := req.Header.Get(HeaderSig)
	if clientID == "" || target == "" || tsStr == "" || nonce == "" || sigHex == "" {
		return "", "", ErrAuthMissingHeader
	}
	if err := ValidateNodeID(clientID); err != nil {
		return "", "", err
	}
	if err := ValidateTCPRouteName(target); err != nil {
		return "", "", err
	}
	if err := validateNonce(nonce); err != nil {
		return "", "", err
	}

	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return "", "", ErrAuthInvalidTimestamp
	}
	skew := now.Sub(time.Unix(tsSec, 0))
	if skew < -a.maxClockSkew || skew > a.maxClockSkew {
		return "", "", ErrAuthClockSkew
	}

	if len(sigHex) != sha256.Size*2 {
		return "", "", ErrAuthInvalidSignature
	}
	gotSig, err := hex.DecodeString(sigHex)
	if err != nil || len(gotSig) != sha256.Size {
		return "", "", ErrAuthInvalidSignature
	}

	if a.keys == nil {
		return "", "", ErrAuthNoKeys
	}
	cur, nxt := a.keys.snapshot()
	if len(cur) == 0 {
		return "", "", ErrAuthNoKeys
	}

	normHost := normalizeAuthHost(req.Host)
	expectedCur := computeDialSignatureMAC(req.Method, normHost, req.URL.Path, req.URL.RawQuery, clientID, target, tsStr, nonce, cur)
	valid := hmac.Equal(gotSig, expectedCur)
	if !valid && len(nxt) > 0 {
		expectedNext := computeDialSignatureMAC(req.Method, normHost, req.URL.Path, req.URL.RawQuery, clientID, target, tsStr, nonce, nxt)
		valid = hmac.Equal(gotSig, expectedNext)
	}
	if !valid {
		return "", "", ErrAuthInvalidSignature
	}

	// Only reach the nonce cache after full cryptographic verification succeeds.
	cacheKey := "dial\x00" + clientID + "\x00" + nonce
	a.mu.Lock()
	defer a.mu.Unlock()

	if exp, exists := a.nonces[cacheKey]; exists {
		if now.Before(exp) {
			return "", "", ErrAuthReplay
		}
		delete(a.nonces, cacheKey)
	}

	if len(a.nonces) >= a.maxNonceEntries {
		a.pruneLocked(now)
	}
	if len(a.nonces) >= a.maxNonceEntries {
		return "", "", ErrNonceCacheFull
	}

	a.nonces[cacheKey] = now.Add(a.nonceTTL)
	return clientID, target, nil
}

// NonceCount returns the current number of entries stored in the replay cache.
func (a *Authenticator) NonceCount() int {
	a.mu.Lock()
	n := len(a.nonces)
	a.mu.Unlock()
	return n
}

// PruneNonces removes all nonce entries expired at or before now and returns
// the number of removed entries.
func (a *Authenticator) PruneNonces(now time.Time) int {
	a.mu.Lock()
	removed := a.pruneLocked(now)
	a.mu.Unlock()
	return removed
}

func (a *Authenticator) pruneLocked(now time.Time) int {
	removed := 0
	for k, exp := range a.nonces {
		if !now.Before(exp) {
			delete(a.nonces, k)
			removed++
		}
	}
	return removed
}
