package anytlsconsole

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// KeyStatus represents the lifecycle state of an AnyTLS access key.
type KeyStatus string

const (
	KeyStatusActive   KeyStatus = "active"
	KeyStatusDisabled KeyStatus = "disabled"
	KeyStatusRevoked  KeyStatus = "revoked"
)

// Audit action constants.
const (
	AuditKeyCreate       = "key.create"
	AuditKeyUpdate       = "key.update"
	AuditKeyRotate       = "key.rotate"
	AuditKeyRevoke       = "key.revoke"
	AuditKeyDisable      = "key.disable"
	AuditKeyEnable       = "key.enable"
	AuditKeyDelete       = "key.delete"
	AuditKeyImportLegacy = "key.import_legacy"
	AuditConnKick        = "conn.kick"
	AuditAuthLogin       = "auth.login"
	AuditAuthLoginFailed = "auth.login_failed"
	AuditAdminPwdReset   = "admin.password_reset"
	AuditAdminPwdChange  = "admin.password_change"
)

// Sentinel errors returned by Store operations.
var (
	ErrKeyNotFound      = errors.New("key not found")
	ErrKeyDuplicate     = errors.New("key secret already exists")
	ErrKeyNameDuplicate = errors.New("key name already exists")
	ErrKeyRevoked       = errors.New("revoked key cannot be re-enabled")
	ErrInvalidKeyStatus = errors.New("invalid key status transition")
	ErrInvalidKeyInput  = errors.New("invalid key input")
)

const (
	defaultFlushInterval = 10 * time.Second
	maxAuditEvents       = 1000
)

// KeyRecord is the external representation of an AnyTLS access key.
type KeyRecord struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	Note              string     `json:"note,omitempty"`
	Secret            string     `json:"secret,omitempty"`
	SHA256Hash        [32]byte   `json:"-"`
	SHA256Hex         string     `json:"sha256_hex"`
	Status            KeyStatus  `json:"status"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	TrafficLimitBytes int64      `json:"traffic_limit_bytes"`
	QuotaBytes        int64      `json:"quota_bytes"`
	MaxConns          int        `json:"max_conns"`
	BytesUp           int64      `json:"bytes_up"`
	BytesDown         int64      `json:"bytes_down"`
	RateUpBps         int64      `json:"rate_up_bps"`
	RateDownBps       int64      `json:"rate_down_bps"`
	LastSeenAt        *time.Time `json:"last_seen_at,omitempty"`
	ActiveConns       int64      `json:"active_conns"`
}

// MaskedCopy returns a copy of KeyRecord with Secret masked.
func (k KeyRecord) MaskedCopy() KeyRecord {
	k.Secret = MaskSecret(k.Secret)
	return k
}

// MaskSecret redacts a secret while keeping a short prefix/suffix for operator recognition.
func MaskSecret(secret string) string {
	n := len(secret)
	if n == 0 {
		return ""
	}
	if n <= 8 {
		return strings.Repeat("*", n)
	}
	return secret[:4] + "****" + secret[n-4:]
}

// AuditEvent records an administrative or authentication action without ever logging plaintext secrets.
type AuditEvent struct {
	ID         string    `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	Action     string    `json:"action"`
	Actor      string    `json:"actor"`
	TargetID   string    `json:"target_id,omitempty"`
	TargetName string    `json:"target_name,omitempty"`
	Detail     string    `json:"detail,omitempty"`
}

// CreateKeyRequest describes parameters for creating a new AnyTLS key.
type CreateKeyRequest struct {
	Name              string
	Note              string
	Secret            string // Optional: if empty, a secure 32-char random secret is generated.
	ExpiresAt         *time.Time
	TrafficLimitBytes int64
	MaxConns          int
}

// UpdateKeyRequest describes mutable fields for in-place key updates.
type UpdateKeyRequest struct {
	Name              *string
	Note              *string
	ExpiresAt         *time.Time
	ClearExpiresAt    bool
	TrafficLimitBytes *int64
	MaxConns          *int
	ResetTraffic      bool
}

const rateWindowSeconds = 5

type rateWindow struct {
	mu      sync.Mutex
	buckets [rateWindowSeconds]struct {
		sec   int64
		bytes int64
	}
}

func (rw *rateWindow) Add(n int64, now time.Time) {
	if n <= 0 {
		return
	}
	sec := now.Unix()
	idx := int(sec % rateWindowSeconds)
	if idx < 0 {
		idx += rateWindowSeconds
	}
	rw.mu.Lock()
	if rw.buckets[idx].sec != sec {
		rw.buckets[idx].sec = sec
		rw.buckets[idx].bytes = 0
	}
	rw.buckets[idx].bytes += n
	rw.mu.Unlock()
}

func (rw *rateWindow) RateBps(now time.Time) int64 {
	sec := now.Unix()
	var total int64
	rw.mu.Lock()
	for i := range rw.buckets {
		b := rw.buckets[i]
		if b.sec > sec-rateWindowSeconds && b.sec <= sec {
			total += b.bytes
		}
	}
	rw.mu.Unlock()
	return total / rateWindowSeconds
}

// StoreConfig configures Store persistence and background flushing.
type StoreConfig struct {
	StatePath     string
	FlushInterval time.Duration
}

// liveKey holds runtime-mutable atomic counters and locked key metadata
// referenced directly from the lock-free handshake lookup map.
type liveKey struct {
	id        string
	createdAt time.Time

	// Protected by metaMu when updated via PATCH / rotate / status transitions.
	metaMu     sync.RWMutex
	name       string
	note       string
	secret     string
	sha256Hash [32]byte
	expiresAt  *time.Time
	status     KeyStatus
	updatedAt  time.Time

	// Hot-path atomic counters and limits (lock-free).
	statusCode        atomic.Int32 // 0=active, 1=disabled, 2=revoked, 3=deleted
	expiresAtUnixNano atomic.Int64 // 0 means no expiry
	trafficLimitBytes atomic.Int64
	maxConns          atomic.Int64
	bytesUp           atomic.Int64
	bytesDown         atomic.Int64
	lastSeenUnixNano  atomic.Int64
	activeConns       atomic.Int64
	dirty             atomic.Bool

	rateUp   rateWindow
	rateDown rateWindow
}

const (
	statusCodeActive   int32 = 0
	statusCodeDisabled int32 = 1
	statusCodeRevoked  int32 = 2
	statusCodeDeleted  int32 = 3
)

func statusToCode(s KeyStatus) int32 {
	switch s {
	case KeyStatusActive:
		return statusCodeActive
	case KeyStatusDisabled:
		return statusCodeDisabled
	case KeyStatusRevoked:
		return statusCodeRevoked
	default:
		return statusCodeRevoked
	}
}

func (lk *liveKey) getName() string {
	lk.metaMu.RLock()
	name := lk.name
	lk.metaMu.RUnlock()
	return name
}

func (lk *liveKey) isAllowed(now time.Time) bool {
	if lk.statusCode.Load() != statusCodeActive {
		return false
	}
	if exp := lk.expiresAtUnixNano.Load(); exp > 0 && now.UnixNano() >= exp {
		return false
	}
	if limit := lk.trafficLimitBytes.Load(); limit > 0 && (lk.bytesUp.Load()+lk.bytesDown.Load()) >= limit {
		return false
	}
	return true
}

func (lk *liveKey) addTraffic(up, down int64, now time.Time) bool {
	if up > 0 {
		lk.bytesUp.Add(up)
		lk.rateUp.Add(up, now)
		lk.dirty.Store(true)
	}
	if down > 0 {
		lk.bytesDown.Add(down)
		lk.rateDown.Add(down, now)
		lk.dirty.Store(true)
	}
	if up > 0 || down > 0 {
		lk.lastSeenUnixNano.Store(now.UnixNano())
	}
	return lk.isAllowed(now)
}

func (lk *liveKey) snapshot() KeyRecord {
	now := time.Now().UTC()
	lk.metaMu.RLock()
	name := lk.name
	note := lk.note
	secret := lk.secret
	hash := lk.sha256Hash
	status := lk.status
	updatedAt := lk.updatedAt
	var exp *time.Time
	if lk.expiresAt != nil {
		t := *lk.expiresAt
		exp = &t
	}
	lk.metaMu.RUnlock()

	var lastSeen *time.Time
	if ns := lk.lastSeenUnixNano.Load(); ns > 0 {
		t := time.Unix(0, ns).UTC()
		lastSeen = &t
	}
	limit := lk.trafficLimitBytes.Load()

	return KeyRecord{
		ID:                lk.id,
		Name:              name,
		Note:              note,
		Secret:            secret,
		SHA256Hash:        hash,
		SHA256Hex:         hex.EncodeToString(hash[:]),
		Status:            status,
		CreatedAt:         lk.createdAt,
		UpdatedAt:         updatedAt,
		ExpiresAt:         exp,
		TrafficLimitBytes: limit,
		QuotaBytes:        limit,
		MaxConns:          int(lk.maxConns.Load()),
		BytesUp:           lk.bytesUp.Load(),
		BytesDown:         lk.bytesDown.Load(),
		RateUpBps:         lk.rateUp.RateBps(now),
		RateDownBps:       lk.rateDown.RateBps(now),
		LastSeenAt:        lastSeen,
		ActiveConns:       lk.activeConns.Load(),
	}
}

type persistedState struct {
	Version           int          `json:"version"`
	AdminPasswordHash string       `json:"admin_password_hash,omitempty"`
	Keys              []KeyRecord  `json:"keys"`
	Audit             []AuditEvent `json:"audit"`
}

// Store manages persistent AnyTLS keys, audit events, admin password hash,
// and an atomic read-only handshake lookup table.
type Store struct {
	statePath     string
	flushInterval time.Duration

	lookup atomic.Pointer[map[[32]byte]*liveKey]

	mu                sync.Mutex
	keysByID          map[string]*liveKey
	keysByHash        map[[32]byte]*liveKey
	audit             []AuditEvent
	adminPasswordHash string

	stopCh    chan struct{}
	doneCh    chan struct{}
	closeOnce sync.Once
}

// NewStore opens or initializes a Store backed by cfg.StatePath.
// If StatePath is empty, the store operates in memory only.
func NewStore(cfg StoreConfig) (*Store, error) {
	flushInterval := cfg.FlushInterval
	if flushInterval <= 0 {
		flushInterval = defaultFlushInterval
	}

	s := &Store{
		statePath:     cfg.StatePath,
		flushInterval: flushInterval,
		keysByID:      make(map[string]*liveKey),
		keysByHash:    make(map[[32]byte]*liveKey),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}

	if err := s.loadLocked(); err != nil {
		return nil, err
	}
	s.rebuildLookupLocked()

	go s.flushLoop()
	return s, nil
}

func (s *Store) loadLocked() error {
	if s.statePath == "" {
		return nil
	}
	raw, err := os.ReadFile(s.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read state file: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}

	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("parse state file: %w", err)
	}

	s.adminPasswordHash = st.AdminPasswordHash
	for _, rec := range st.Keys {
		if rec.ID == "" || rec.Secret == "" {
			continue
		}
		hash := sha256.Sum256([]byte(rec.Secret))
		lk := newLiveKeyFromRecord(rec, hash)
		s.keysByID[lk.id] = lk
		s.keysByHash[hash] = lk
	}
	if len(st.Audit) > maxAuditEvents {
		st.Audit = st.Audit[len(st.Audit)-maxAuditEvents:]
	}
	s.audit = st.Audit
	return nil
}

func newLiveKeyFromRecord(rec KeyRecord, hash [32]byte) *liveKey {
	limit := rec.TrafficLimitBytes
	if limit == 0 && rec.QuotaBytes > 0 {
		limit = rec.QuotaBytes
	}
	lk := &liveKey{
		id:         rec.ID,
		name:       rec.Name,
		note:       rec.Note,
		secret:     rec.Secret,
		sha256Hash: hash,
		createdAt:  rec.CreatedAt.UTC(),
		status:     rec.Status,
		updatedAt:  rec.UpdatedAt.UTC(),
	}
	if rec.ExpiresAt != nil {
		t := rec.ExpiresAt.UTC()
		lk.expiresAt = &t
		lk.expiresAtUnixNano.Store(t.UnixNano())
	}
	lk.trafficLimitBytes.Store(limit)
	lk.maxConns.Store(int64(rec.MaxConns))
	lk.statusCode.Store(statusToCode(rec.Status))
	lk.bytesUp.Store(rec.BytesUp)
	lk.bytesDown.Store(rec.BytesDown)
	if rec.LastSeenAt != nil {
		lk.lastSeenUnixNano.Store(rec.LastSeenAt.UTC().UnixNano())
	}
	return lk
}

func (s *Store) rebuildLookupLocked() {
	m := make(map[[32]byte]*liveKey, len(s.keysByHash))
	for h, lk := range s.keysByHash {
		m[h] = lk
	}
	s.lookup.Store(&m)
}

func (s *Store) persistLocked() error {
	if s.statePath == "" {
		return nil
	}
	dir := filepath.Dir(s.statePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}

	keys := make([]KeyRecord, 0, len(s.keysByID))
	for _, lk := range s.keysByID {
		rec := lk.snapshot()
		rec.ActiveConns = 0
		rec.RateUpBps = 0
		rec.RateDownBps = 0
		keys = append(keys, rec)
		lk.dirty.Store(false)
	}
	slices.SortFunc(keys, func(a, b KeyRecord) int {
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})

	st := persistedState{
		Version:           1,
		AdminPasswordHash: s.adminPasswordHash,
		Keys:              keys,
		Audit:             s.audit,
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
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
		return fmt.Errorf("chmod temp state file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmpPath, s.statePath); err != nil {
		return fmt.Errorf("rename state file: %w", err)
	}
	cleanup = false
	return nil
}

func (s *Store) flushLoop() {
	defer close(s.doneCh)
	ticker := time.NewTicker(s.flushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			_ = s.flushIfDirty()
		case <-s.stopCh:
			_ = s.Flush()
			return
		}
	}
}

func (s *Store) flushIfDirty() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dirty := false
	for _, lk := range s.keysByID {
		if lk.dirty.Load() {
			dirty = true
			break
		}
	}
	if !dirty {
		return nil
	}
	return s.persistLocked()
}

// Flush immediately persists the current state and accumulated traffic counters.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.persistLocked()
}

// Close stops the periodic flusher and writes a final consistent snapshot to disk.
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		close(s.stopCh)
	})
	<-s.doneCh
	return nil
}

// AuthenticateKey validates a handshake SHA-256 hash lock-free against the atomic lookup table.
func (s *Store) AuthenticateKey(hash [32]byte, now time.Time) (*KeyRecord, bool) {
	lk, ok := s.authenticateLive(hash, now)
	if !ok {
		return nil, false
	}
	snap := lk.snapshot()
	return &snap, true
}

func (s *Store) authenticateLive(hash [32]byte, now time.Time) (*liveKey, bool) {
	mPtr := s.lookup.Load()
	if mPtr == nil {
		return nil, false
	}
	lk, ok := (*mPtr)[hash]
	if !ok || !lk.isAllowed(now) {
		return nil, false
	}
	return lk, true
}

// CreateKey creates a new active key, persists it atomically, and records an audit event.
func (s *Store) CreateKey(req CreateKeyRequest, actor string) (*KeyRecord, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: name is required", ErrInvalidKeyInput)
	}
	if req.TrafficLimitBytes < 0 {
		return nil, fmt.Errorf("%w: traffic limit must be non-negative", ErrInvalidKeyInput)
	}
	if req.MaxConns < 0 {
		return nil, fmt.Errorf("%w: max_conns must be non-negative", ErrInvalidKeyInput)
	}
	secret := req.Secret
	if secret == "" {
		var err error
		secret, err = generateRandomSecret(32)
		if err != nil {
			return nil, fmt.Errorf("generate secret: %w", err)
		}
	}
	if strings.ContainsAny(secret, "\r\n") {
		return nil, fmt.Errorf("%w: secret must not contain newlines", ErrInvalidKeyInput)
	}

	hash := sha256.Sum256([]byte(secret))
	now := time.Now().UTC()
	id, err := generateID("key")
	if err != nil {
		return nil, fmt.Errorf("generate key id: %w", err)
	}

	rec := KeyRecord{
		ID:                id,
		Name:              name,
		Note:              strings.TrimSpace(req.Note),
		Secret:            secret,
		SHA256Hash:        hash,
		Status:            KeyStatusActive,
		CreatedAt:         now,
		UpdatedAt:         now,
		ExpiresAt:         req.ExpiresAt,
		TrafficLimitBytes: req.TrafficLimitBytes,
		QuotaBytes:        req.TrafficLimitBytes,
		MaxConns:          req.MaxConns,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.keysByHash[hash]; exists {
		return nil, ErrKeyDuplicate
	}

	lk := newLiveKeyFromRecord(rec, hash)
	s.keysByID[lk.id] = lk
	s.keysByHash[hash] = lk
	s.rebuildLookupLocked()
	s.appendAuditLocked(AuditKeyCreate, actor, lk.id, lk.getName(), fmt.Sprintf("limit=%d max_conns=%d", lk.trafficLimitBytes.Load(), lk.maxConns.Load()))
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	snap := lk.snapshot()
	return &snap, nil
}

// UpdateKey updates mutable metadata, quota, max_conns, expiry, or resets traffic counters in place.
func (s *Store) UpdateKey(id string, req UpdateKeyRequest, actor string) (*KeyRecord, error) {
	if req.TrafficLimitBytes != nil && *req.TrafficLimitBytes < 0 {
		return nil, fmt.Errorf("%w: quota_bytes must be non-negative", ErrInvalidKeyInput)
	}
	if req.MaxConns != nil && *req.MaxConns < 0 {
		return nil, fmt.Errorf("%w: max_conns must be non-negative", ErrInvalidKeyInput)
	}

	var trimmedName string
	if req.Name != nil {
		trimmedName = strings.TrimSpace(*req.Name)
		if trimmedName == "" {
			return nil, fmt.Errorf("%w: name must not be empty", ErrInvalidKeyInput)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	lk, ok := s.keysByID[id]
	if !ok {
		return nil, ErrKeyNotFound
	}

	if req.Name != nil {
		for otherID, other := range s.keysByID {
			if otherID != id && other.getName() == trimmedName {
				return nil, ErrKeyNameDuplicate
			}
		}
	}

	var changes []string
	lk.metaMu.Lock()
	if req.Name != nil {
		lk.name = trimmedName
		changes = append(changes, "name="+trimmedName)
	}
	if req.Note != nil {
		lk.note = strings.TrimSpace(*req.Note)
		changes = append(changes, "note_updated")
	}
	if req.ClearExpiresAt {
		lk.expiresAt = nil
		lk.expiresAtUnixNano.Store(0)
		changes = append(changes, "expires_at=never")
	} else if req.ExpiresAt != nil {
		t := req.ExpiresAt.UTC()
		lk.expiresAt = &t
		lk.expiresAtUnixNano.Store(t.UnixNano())
		changes = append(changes, "expires_at="+t.Format(time.RFC3339))
	}
	if req.TrafficLimitBytes != nil {
		lk.trafficLimitBytes.Store(*req.TrafficLimitBytes)
		changes = append(changes, fmt.Sprintf("quota_bytes=%d", *req.TrafficLimitBytes))
	}
	if req.MaxConns != nil {
		lk.maxConns.Store(int64(*req.MaxConns))
		changes = append(changes, fmt.Sprintf("max_conns=%d", *req.MaxConns))
	}
	if req.ResetTraffic {
		lk.bytesUp.Store(0)
		lk.bytesDown.Store(0)
		lk.dirty.Store(true)
		changes = append(changes, "reset_traffic=true")
	}
	lk.updatedAt = time.Now().UTC()
	curName := lk.name
	lk.metaMu.Unlock()

	detail := strings.Join(changes, " ")
	if detail == "" {
		detail = "no-op"
	}
	s.appendAuditLocked(AuditKeyUpdate, actor, lk.id, curName, detail)
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	snap := lk.snapshot()
	return &snap, nil
}

// RotateKey atomically replaces a key's secret, updates the SHA-256 lookup index,
// persists state, and records a masked audit event.
func (s *Store) RotateKey(id, customSecret, actor string) (*KeyRecord, error) {
	newSecret := customSecret
	if newSecret == "" {
		var err error
		newSecret, err = generateRandomSecret(32)
		if err != nil {
			return nil, fmt.Errorf("generate secret: %w", err)
		}
	}
	if strings.ContainsAny(newSecret, "\r\n") {
		return nil, fmt.Errorf("%w: secret must not contain newlines", ErrInvalidKeyInput)
	}
	newHash := sha256.Sum256([]byte(newSecret))

	s.mu.Lock()
	defer s.mu.Unlock()
	lk, ok := s.keysByID[id]
	if !ok {
		return nil, ErrKeyNotFound
	}
	if lk.statusCode.Load() == statusCodeRevoked {
		return nil, ErrKeyRevoked
	}
	if existing, exists := s.keysByHash[newHash]; exists && existing.id != id {
		return nil, ErrKeyDuplicate
	}

	lk.metaMu.Lock()
	oldHash := lk.sha256Hash
	lk.secret = newSecret
	lk.sha256Hash = newHash
	lk.updatedAt = time.Now().UTC()
	curName := lk.name
	lk.metaMu.Unlock()

	delete(s.keysByHash, oldHash)
	s.keysByHash[newHash] = lk
	s.rebuildLookupLocked()
	s.appendAuditLocked(AuditKeyRotate, actor, lk.id, curName, fmt.Sprintf("rotated=%s", MaskSecret(newSecret)))
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	snap := lk.snapshot()
	return &snap, nil
}

// ListKeys returns snapshots of all keys sorted by creation time (newest first).
func (s *Store) ListKeys() []KeyRecord {
	s.mu.Lock()
	lks := make([]*liveKey, 0, len(s.keysByID))
	for _, lk := range s.keysByID {
		lks = append(lks, lk)
	}
	s.mu.Unlock()

	out := make([]KeyRecord, 0, len(lks))
	for _, lk := range lks {
		out = append(out, lk.snapshot())
	}
	slices.SortFunc(out, func(a, b KeyRecord) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// GetKey returns a snapshot of a single key by ID.
func (s *Store) GetKey(id string) (*KeyRecord, bool) {
	s.mu.Lock()
	lk, ok := s.keysByID[id]
	s.mu.Unlock()
	if !ok {
		return nil, false
	}
	snap := lk.snapshot()
	return &snap, true
}

// SetKeyStatus transitions a key to active, disabled, or revoked.
// Revoked keys cannot be re-enabled.
func (s *Store) SetKeyStatus(id string, status KeyStatus, actor string) (*KeyRecord, error) {
	if status != KeyStatusActive && status != KeyStatusDisabled && status != KeyStatusRevoked {
		return nil, ErrInvalidKeyStatus
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	lk, ok := s.keysByID[id]
	if !ok {
		return nil, ErrKeyNotFound
	}

	lk.metaMu.Lock()
	prev := lk.status
	if prev == KeyStatusRevoked && status != KeyStatusRevoked {
		lk.metaMu.Unlock()
		return nil, ErrKeyRevoked
	}
	lk.status = status
	lk.updatedAt = time.Now().UTC()
	lk.statusCode.Store(statusToCode(status))
	lk.metaMu.Unlock()

	var action string
	switch status {
	case KeyStatusRevoked:
		action = AuditKeyRevoke
	case KeyStatusDisabled:
		action = AuditKeyDisable
	case KeyStatusActive:
		action = AuditKeyEnable
	}
	s.appendAuditLocked(action, actor, lk.id, lk.getName(), fmt.Sprintf("%s -> %s", prev, status))
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	snap := lk.snapshot()
	return &snap, nil
}

// DeleteKey permanently removes a key from the store and lookup table.
func (s *Store) DeleteKey(id string, actor string) (*KeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lk, ok := s.keysByID[id]
	if !ok {
		return nil, ErrKeyNotFound
	}
	lk.statusCode.Store(statusCodeDeleted)
	snap := lk.snapshot()
	delete(s.keysByID, id)
	delete(s.keysByHash, snap.SHA256Hash)
	s.rebuildLookupLocked()
	s.appendAuditLocked(AuditKeyDelete, actor, lk.id, snap.Name, "deleted")
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return &snap, nil
}

// ImportLegacyPasswordFile imports a legacy single-password file (such as /etc/anytls/server.password).
// It is idempotent: if a key with the same SHA-256 hash already exists, it returns (existing, false, nil).
func (s *Store) ImportLegacyPasswordFile(path, name, actor string) (*KeyRecord, bool, error) {
	if strings.TrimSpace(path) == "" {
		return nil, false, fmt.Errorf("%w: legacy password file path is required", ErrInvalidKeyInput)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("read legacy password file: %w", err)
	}
	secret := strings.TrimSuffix(string(raw), "\n")
	secret = strings.TrimSuffix(secret, "\r")
	if secret == "" {
		return nil, false, fmt.Errorf("%w: legacy password file is empty", ErrInvalidKeyInput)
	}
	if strings.ContainsAny(secret, "\r\n") {
		return nil, false, fmt.Errorf("%w: legacy password must not contain newlines", ErrInvalidKeyInput)
	}
	if strings.TrimSpace(name) == "" {
		name = "legacy-anytls"
	}

	hash := sha256.Sum256([]byte(secret))

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.keysByHash[hash]; ok {
		snap := existing.snapshot()
		return &snap, false, nil
	}

	now := time.Now().UTC()
	id, err := generateID("key")
	if err != nil {
		return nil, false, fmt.Errorf("generate key id: %w", err)
	}
	rec := KeyRecord{
		ID:         id,
		Name:       strings.TrimSpace(name),
		Note:       "imported from legacy password file",
		Secret:     secret,
		SHA256Hash: hash,
		Status:     KeyStatusActive,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	lk := newLiveKeyFromRecord(rec, hash)
	s.keysByID[lk.id] = lk
	s.keysByHash[hash] = lk
	s.rebuildLookupLocked()
	s.appendAuditLocked(AuditKeyImportLegacy, actor, lk.id, lk.getName(), fmt.Sprintf("source=%s", filepath.Base(path)))
	if err := s.persistLocked(); err != nil {
		return nil, false, err
	}
	snap := lk.snapshot()
	return &snap, true, nil
}

// RecordAudit appends an audit event and persists state.
func (s *Store) RecordAudit(action, actor, targetID, targetName, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appendAuditLocked(action, actor, targetID, targetName, detail)
	_ = s.persistLocked()
}

func (s *Store) appendAuditLocked(action, actor, targetID, targetName, detail string) {
	if actor == "" {
		actor = "system"
	}
	id, _ := generateID("evt")
	ev := AuditEvent{
		ID:         id,
		Timestamp:  time.Now().UTC(),
		Action:     action,
		Actor:      actor,
		TargetID:   targetID,
		TargetName: targetName,
		Detail:     detail,
	}
	s.audit = append(s.audit, ev)
	if len(s.audit) > maxAuditEvents {
		s.audit = s.audit[len(s.audit)-maxAuditEvents:]
	}
}

// ListAudit returns up to limit most recent audit events, newest first.
func (s *Store) ListAudit(limit int) []AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := len(s.audit)
	if limit <= 0 || limit > total {
		limit = total
	}
	out := make([]AuditEvent, 0, limit)
	for i := total - 1; i >= total-limit; i-- {
		out = append(out, s.audit[i])
	}
	return out
}

// AdminPasswordHash returns the persisted admin password hash (if any).
func (s *Store) AdminPasswordHash() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.adminPasswordHash
}

// SetAdminPasswordHash updates and persists the admin password hash.
func (s *Store) SetAdminPasswordHash(hash, actor string, recordAudit bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.adminPasswordHash = hash
	if recordAudit {
		s.appendAuditLocked(AuditAdminPwdReset, actor, "admin", "admin", "password updated")
	}
	return s.persistLocked()
}

// StatsSummary aggregates live counts and byte totals across all keys.
type StatsSummary struct {
	TotalKeys      int
	ActiveKeys     int
	ActiveConns    int64
	TotalBytesUp   int64
	TotalBytesDown int64
	RateUpBps      int64
	RateDownBps    int64
}

// Summary computes an aggregate summary across all keys.
func (s *Store) Summary(now time.Time) StatsSummary {
	s.mu.Lock()
	lks := make([]*liveKey, 0, len(s.keysByID))
	for _, lk := range s.keysByID {
		lks = append(lks, lk)
	}
	s.mu.Unlock()

	var sum StatsSummary
	sum.TotalKeys = len(lks)
	for _, lk := range lks {
		if lk.isAllowed(now) {
			sum.ActiveKeys++
		}
		sum.ActiveConns += lk.activeConns.Load()
		sum.TotalBytesUp += lk.bytesUp.Load()
		sum.TotalBytesDown += lk.bytesDown.Load()
		sum.RateUpBps += lk.rateUp.RateBps(now)
		sum.RateDownBps += lk.rateDown.RateBps(now)
	}
	return sum
}

func generateID(prefix string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(b[:]), nil
}

func generateRandomSecret(length int) (string, error) {
	// 24 random bytes -> 32 URL-safe base64 characters without padding.
	rawLen := (length*3 + 3) / 4
	b := make([]byte, rawLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	s := base64.RawURLEncoding.EncodeToString(b)
	if len(s) > length {
		s = s[:length]
	}
	return s, nil
}
