package edgeproto

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuthDualKeyRotationAndReload(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "edge.key")

	sec1 := "super-secret-current-key-v1"
	sec2 := "super-secret-next-key-v2"
	sec3 := "super-secret-future-key-v3"

	// YAML format with 0600 permissions.
	yamlContent := "current: \"" + sec1 + "\"\nnext: \"" + sec2 + "\"\n"
	if err := os.WriteFile(keyPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	kr, err := LoadKeyRing(keyPath, nil)
	if err != nil {
		t.Fatalf("LoadKeyRing YAML: %v", err)
	}
	if string(kr.Current()) != sec1 || !kr.HasNext() {
		t.Fatalf("unexpected keyring state")
	}

	auth := NewAuthenticator(kr, nil)
	now := time.Unix(1700000000, 0)

	// Both current and next keys must verify.
	for i, sec := range [][]byte{[]byte(sec1), []byte(sec2)} {
		req := httptest.NewRequest(http.MethodPost, "https://edge.example.com/api/v1/_sync/carrier", nil)
		if err := SignRequest(req, "lan-node-1", sec, now); err != nil {
			t.Fatalf("SignRequest[%d]: %v", i, err)
		}
		node, err := auth.Verify(req, now)
		if err != nil {
			t.Fatalf("Verify[%d]: %v", i, err)
		}
		if node != "lan-node-1" {
			t.Fatalf("got node %q, want lan-node-1", node)
		}
	}

	// Hot reload with key=value format rotating sec2 -> current, sec3 -> next.
	kvContent := "# rotated keys\ncurrent=" + sec2 + "\nnext=" + sec3 + "\n"
	if err := os.WriteFile(keyPath, []byte(kvContent), 0o600); err != nil {
		t.Fatalf("overwrite key file: %v", err)
	}
	if err := kr.ReloadFile(keyPath, nil); err != nil {
		t.Fatalf("ReloadFile KV: %v", err)
	}

	// sec1 should now fail; sec2 and sec3 should succeed.
	reqOld := httptest.NewRequest(http.MethodPost, "https://edge.example.com/api/v1/_sync/carrier", nil)
	_ = SignRequest(reqOld, "lan-node-1", []byte(sec1), now)
	if _, err := auth.Verify(reqOld, now); !errors.Is(err, ErrAuthInvalidSignature) {
		t.Fatalf("old key got err=%v, want ErrAuthInvalidSignature", err)
	}

	for i, sec := range [][]byte{[]byte(sec2), []byte(sec3)} {
		req := httptest.NewRequest(http.MethodPost, "https://edge.example.com/api/v1/_sync/carrier", nil)
		_ = SignRequest(req, "lan-node-1", sec, now)
		if _, err := auth.Verify(req, now); err != nil {
			t.Fatalf("rotated Verify[%d]: %v", i, err)
		}
	}
}

func TestAuthClockSkewAndReplay(t *testing.T) {
	kr, err := NewKeyRing([]byte("secret-abc-123"), nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	auth := NewAuthenticator(kr, &AuthenticatorConfig{
		MaxClockSkew: 60 * time.Second,
		NonceTTL:     2 * time.Minute,
	})
	base := time.Unix(1700000100, 0)

	// Exact +60s and -60s boundaries must succeed.
	for _, delta := range []time.Duration{-60 * time.Second, 0, 60 * time.Second} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/_sync/carrier", nil)
		if err := SignRequest(req, "lan-a", kr.Current(), base.Add(delta)); err != nil {
			t.Fatalf("SignRequest delta=%v: %v", delta, err)
		}
		if _, err := auth.Verify(req, base); err != nil {
			t.Fatalf("Verify delta=%v: %v", delta, err)
		}
	}

	// +61s and -61s must fail with ErrAuthClockSkew and MUST NOT touch nonce cache.
	beforeCount := auth.NonceCount()
	for _, delta := range []time.Duration{-61 * time.Second, 61 * time.Second} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/_sync/carrier", nil)
		_ = SignRequest(req, "lan-a", kr.Current(), base.Add(delta))
		if _, err := auth.Verify(req, base); !errors.Is(err, ErrAuthClockSkew) {
			t.Fatalf("Verify delta=%v got %v, want ErrAuthClockSkew", delta, err)
		}
	}
	if got := auth.NonceCount(); got != beforeCount {
		t.Fatalf("clock-skew rejected requests polluted nonce cache: got %d, want %d", got, beforeCount)
	}

	// Replay detection: second use of identical signed request must fail with ErrAuthReplay.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/_sync/carrier", nil)
	_ = SignRequest(req, "lan-a", kr.Current(), base)
	if _, err := auth.Verify(req, base); err != nil {
		t.Fatalf("first verify failed: %v", err)
	}
	if _, err := auth.Verify(req, base.Add(10*time.Second)); !errors.Is(err, ErrAuthReplay) {
		t.Fatalf("replay verify got %v, want ErrAuthReplay", err)
	}

	// NonceTTL=2m is clamped to 2*MaxClockSkew+30s = 2m30s, so at +2m1s it must NOT expire yet.
	if pruned := auth.PruneNonces(base.Add(2*time.Minute + time.Second)); pruned != 0 || auth.NonceCount() == 0 {
		t.Fatalf("nonces pruned too early before clamped TTL: pruned=%d remaining=%d", pruned, auth.NonceCount())
	}

	// After clamped NonceTTL (2m30s) expires, pruning clears it.
	pruned := auth.PruneNonces(base.Add(2*time.Minute + 31*time.Second))
	if pruned == 0 || auth.NonceCount() != 0 {
		t.Fatalf("expected all nonces pruned, pruned=%d remaining=%d", pruned, auth.NonceCount())
	}
}

func TestAuthHostAndQueryBinding(t *testing.T) {
	kr, err := NewKeyRing([]byte("shared-multi-egress-secret"), nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	auth := NewAuthenticator(kr, nil)
	now := time.Unix(1700003000, 0)

	// 1. Cross-Host replay must be rejected.
	reqA := httptest.NewRequest(http.MethodPost, "https://egress-a.example.com/api/v1/_sync/carrier", nil)
	if err := SignRequest(reqA, "lan-node-1", kr.Current(), now); err != nil {
		t.Fatalf("SignRequest egress-a: %v", err)
	}
	reqB := httptest.NewRequest(http.MethodPost, "https://egress-b.example.com/api/v1/_sync/carrier", nil)
	reqB.Header = reqA.Header.Clone()
	if _, err := auth.Verify(reqB, now); !errors.Is(err, ErrAuthInvalidSignature) {
		t.Fatalf("cross-host replay got err=%v, want ErrAuthInvalidSignature", err)
	}

	// 2. Host normalization: SignRequest falls back to req.URL.Host when req.Host is empty,
	// lowercases and strips trailing dot while preserving port.
	reqNorm, err := http.NewRequest(http.MethodPost, "https://EGRESS-A.Example.COM.:8443/api/v1/_sync/carrier?slot=1", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	reqNorm.Host = "" // force fallback to req.URL.Host
	if err := SignRequest(reqNorm, "lan-node-1", kr.Current(), now); err != nil {
		t.Fatalf("SignRequest norm: %v", err)
	}
	reqSrv := httptest.NewRequest(http.MethodPost, "https://egress-a.example.com:8443/api/v1/_sync/carrier?slot=1", nil)
	reqSrv.Header = reqNorm.Header.Clone()
	if node, err := auth.Verify(reqSrv, now); err != nil || node != "lan-node-1" {
		t.Fatalf("normalized host+query verify failed: node=%q err=%v", node, err)
	}

	// 3. Cross-Query replay must be rejected.
	reqQ1 := httptest.NewRequest(http.MethodPost, "https://egress-a.example.com/api/v1/_sync/carrier?slot=1", nil)
	if err := SignRequest(reqQ1, "lan-node-1", kr.Current(), now); err != nil {
		t.Fatalf("SignRequest query1: %v", err)
	}
	reqQ2 := httptest.NewRequest(http.MethodPost, "https://egress-a.example.com/api/v1/_sync/carrier?slot=2", nil)
	reqQ2.Header = reqQ1.Header.Clone()
	if _, err := auth.Verify(reqQ2, now); !errors.Is(err, ErrAuthInvalidSignature) {
		t.Fatalf("cross-query replay got err=%v, want ErrAuthInvalidSignature", err)
	}
	reqNoQ := httptest.NewRequest(http.MethodPost, "https://egress-a.example.com/api/v1/_sync/carrier", nil)
	reqNoQ.Header = reqQ1.Header.Clone()
	if _, err := auth.Verify(reqNoQ, now); !errors.Is(err, ErrAuthInvalidSignature) {
		t.Fatalf("stripped-query replay got err=%v, want ErrAuthInvalidSignature", err)
	}
}

func TestAuthNonceTTLClampAndDefault(t *testing.T) {
	if DefaultNonceTTL != 3*time.Minute {
		t.Fatalf("DefaultNonceTTL = %v, want 3m", DefaultNonceTTL)
	}
	kr, err := NewKeyRing([]byte("clamp-secret"), nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	// Default config uses 3m (>= 2*60s + 30s = 2m30s).
	authDef := NewAuthenticator(kr, nil)
	if authDef.nonceTTL != 3*time.Minute {
		t.Fatalf("default nonceTTL = %v, want 3m", authDef.nonceTTL)
	}

	// Undersized NonceTTL is clamped to 2*MaxClockSkew + 30s.
	authClamped := NewAuthenticator(kr, &AuthenticatorConfig{
		MaxClockSkew: 90 * time.Second,
		NonceTTL:     60 * time.Second,
	})
	wantMin := 2*90*time.Second + 30*time.Second
	if authClamped.nonceTTL != wantMin {
		t.Fatalf("clamped nonceTTL = %v, want %v", authClamped.nonceTTL, wantMin)
	}
}

func TestAuthStrictOrderNoNoncePollutionOnInvalidSig(t *testing.T) {
	kr, err := NewKeyRing([]byte("real-production-secret-key"), nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	auth := NewAuthenticator(kr, nil)
	now := time.Unix(1700001000, 0)
	wrongSecret := []byte("attacker-wrong-secret-key")

	const floodCount = 10000
	var rnd [16]byte
	for i := 0; i < floodCount; i++ {
		_, _ = rand.Read(rnd[:])
		req := httptest.NewRequest(http.MethodPost, "/api/v1/_sync/carrier", nil)
		req.Header.Set(HeaderNonce, hex.EncodeToString(rnd[:]))
		if err := SignRequest(req, "attacker-node", wrongSecret, now); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		if _, err := auth.Verify(req, now); !errors.Is(err, ErrAuthInvalidSignature) {
			t.Fatalf("iter %d: got err=%v, want ErrAuthInvalidSignature", i, err)
		}
	}

	if got := auth.NonceCount(); got != 0 {
		t.Fatalf("CRITICAL: nonce cache polluted by invalid signatures: got %d entries, want 0", got)
	}
}

func TestAuthKeyFilePermissionsAndNoSecretLeak(t *testing.T) {
	dir := t.TempDir()
	secret := "TOP_SECRET_DO_NOT_LEAK_987654321"
	keyPath := filepath.Join(dir, "insecure.key")

	if err := os.WriteFile(keyPath, []byte("current: "+secret+"\n"), 0o644); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	// Ensure actual file mode is 0644 (not masked by umask).
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	_, err := LoadKeyRing(keyPath, nil)
	if !errors.Is(err, ErrKeyFilePermissions) {
		t.Fatalf("expected ErrKeyFilePermissions for 0644, got %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked secret: %v", err)
	}

	// SkipPermCheck allows loading in test environments.
	kr, err := LoadKeyRing(keyPath, &KeyFileOptions{SkipPermCheck: true})
	if err != nil {
		t.Fatalf("LoadKeyRing with SkipPermCheck: %v", err)
	}
	if string(kr.Current()) != secret {
		t.Fatalf("unexpected secret loaded")
	}

	// Malformed key file containing a secret must not leak the secret in error text.
	badPath := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(badPath, []byte("unknown_field="+secret+"\n"), 0o600); err != nil {
		t.Fatalf("write bad key file: %v", err)
	}
	_, err = LoadKeyRing(badPath, nil)
	if !errors.Is(err, ErrInvalidKeyFile) {
		t.Fatalf("expected ErrInvalidKeyFile, got %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("parse error leaked secret: %v", err)
	}

	// Failed ReloadFile must preserve existing keys.
	if err := kr.ReloadFile(badPath, nil); err == nil {
		t.Fatalf("expected ReloadFile to fail on bad file")
	}
	if string(kr.Current()) != secret {
		t.Fatalf("existing key was clobbered after failed reload")
	}
}

func TestAuthConcurrentVerifyAndReload(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "race.key")
	sec1 := "race-secret-1"
	sec2 := "race-secret-2"
	if err := os.WriteFile(keyPath, []byte("current="+sec1+"\nnext="+sec2+"\n"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	kr, err := LoadKeyRing(keyPath, nil)
	if err != nil {
		t.Fatalf("LoadKeyRing: %v", err)
	}
	auth := NewAuthenticator(kr, nil)
	now := time.Unix(1700002000, 0)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				req := httptest.NewRequest(http.MethodPost, "/api/v1/_sync/carrier", nil)
				sec := []byte(sec1)
				if i%2 == 1 {
					sec = []byte(sec2)
				}
				_ = SignRequest(req, "lan-race", sec, now)
				if _, err := auth.Verify(req, now); err != nil {
					t.Errorf("verify failed: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_ = kr.ReloadFile(keyPath, nil)
		}
	}()
	wg.Wait()
}

func TestAuthDialSignVerifyAndRotation(t *testing.T) {
	sec1 := []byte("dial-secret-current-v1")
	sec2 := []byte("dial-secret-next-v2")
	sec3 := []byte("dial-secret-future-v3")

	kr, err := NewKeyRing(sec1, sec2)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	auth := NewAuthenticator(kr, nil)
	now := time.Unix(1700010000, 0)

	// Both current and next keys must verify and return (clientID, target).
	for i, sec := range [][]byte{sec1, sec2} {
		req := httptest.NewRequest(http.MethodPost, "https://edge.example.com/api/v1/_sync/dial", nil)
		if err := SignDialRequest(req, "macbook-pro", "home-ssh", sec, now); err != nil {
			t.Fatalf("SignDialRequest[%d]: %v", i, err)
		}
		clientID, target, err := auth.VerifyDial(req, now)
		if err != nil {
			t.Fatalf("VerifyDial[%d]: %v", i, err)
		}
		if clientID != "macbook-pro" || target != "home-ssh" {
			t.Fatalf("VerifyDial[%d] = (%q, %q), want (macbook-pro, home-ssh)", i, clientID, target)
		}
	}

	// Rotate keys: sec2 -> current, sec3 -> next; sec1 must fail.
	if err := kr.SetKeys(sec2, sec3); err != nil {
		t.Fatalf("SetKeys: %v", err)
	}
	reqOld := httptest.NewRequest(http.MethodPost, "https://edge.example.com/api/v1/_sync/dial", nil)
	if err := SignDialRequest(reqOld, "macbook-pro", "home-ssh", sec1, now); err != nil {
		t.Fatalf("SignDialRequest old: %v", err)
	}
	if _, _, err := auth.VerifyDial(reqOld, now); !errors.Is(err, ErrAuthInvalidSignature) {
		t.Fatalf("old key got err=%v, want ErrAuthInvalidSignature", err)
	}

	for i, sec := range [][]byte{sec2, sec3} {
		req := httptest.NewRequest(http.MethodPost, "https://edge.example.com/api/v1/_sync/dial", nil)
		if err := SignDialRequest(req, "macbook-pro", "home-ssh", sec, now); err != nil {
			t.Fatalf("SignDialRequest rotated[%d]: %v", i, err)
		}
		if _, _, err := auth.VerifyDial(req, now); err != nil {
			t.Fatalf("VerifyDial rotated[%d]: %v", i, err)
		}
	}
}

func TestAuthDialTamperCrossProtocolReplayAndNoNoncePollution(t *testing.T) {
	secret := []byte("shared-test-secret-for-domain-isolation")
	kr, err := NewKeyRing(secret, nil)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	auth := NewAuthenticator(kr, nil)
	now := time.Unix(1700020000, 0)

	// 1. Tampering X-Edge-Target must fail with ErrAuthInvalidSignature and not pollute nonce cache.
	reqTamper := httptest.NewRequest(http.MethodPost, "https://edge.example.com/api/v1/_sync/dial", nil)
	if err := SignDialRequest(reqTamper, "laptop-1", "home-ssh", secret, now); err != nil {
		t.Fatalf("SignDialRequest: %v", err)
	}
	reqTamper.Header.Set(HeaderTarget, "other-ssh")
	if _, _, err := auth.VerifyDial(reqTamper, now); !errors.Is(err, ErrAuthInvalidSignature) {
		t.Fatalf("tampered target got err=%v, want ErrAuthInvalidSignature", err)
	}
	if got := auth.NonceCount(); got != 0 {
		t.Fatalf("tampered request polluted nonce cache: got %d, want 0", got)
	}

	// 2. Cross-protocol replay: Carrier SignRequest MUST NOT verify under VerifyDial
	// (even if the attacker injects X-Edge-Target), and Dial SignDialRequest MUST NOT verify under Verify.
	reqCarrier := httptest.NewRequest(http.MethodPost, "https://edge.example.com/api/v1/_sync/dial", nil)
	if err := SignRequest(reqCarrier, "lan-node-1", secret, now); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	reqCarrier.Header.Set(HeaderTarget, "home-ssh")
	if _, _, err := auth.VerifyDial(reqCarrier, now); !errors.Is(err, ErrAuthInvalidSignature) {
		t.Fatalf("carrier->dial cross-replay got err=%v, want ErrAuthInvalidSignature", err)
	}

	reqDial := httptest.NewRequest(http.MethodPost, "https://edge.example.com/api/v1/_sync/carrier", nil)
	if err := SignDialRequest(reqDial, "laptop-1", "home-ssh", secret, now); err != nil {
		t.Fatalf("SignDialRequest: %v", err)
	}
	if _, err := auth.Verify(reqDial, now); !errors.Is(err, ErrAuthInvalidSignature) {
		t.Fatalf("dial->carrier cross-replay got err=%v, want ErrAuthInvalidSignature", err)
	}
	if got := auth.NonceCount(); got != 0 {
		t.Fatalf("cross-protocol replay polluted nonce cache: got %d, want 0", got)
	}

	// 3. Unauthenticated flood with random nonces must not pollute nonce cache.
	wrongSecret := []byte("wrong-attacker-secret")
	var rnd [16]byte
	for i := 0; i < 2000; i++ {
		_, _ = rand.Read(rnd[:])
		req := httptest.NewRequest(http.MethodPost, "https://edge.example.com/api/v1/_sync/dial", nil)
		req.Header.Set(HeaderNonce, hex.EncodeToString(rnd[:]))
		if err := SignDialRequest(req, "attacker", "home-ssh", wrongSecret, now); err != nil {
			t.Fatalf("SignDialRequest wrong: %v", err)
		}
		if _, _, err := auth.VerifyDial(req, now); !errors.Is(err, ErrAuthInvalidSignature) {
			t.Fatalf("iter %d: got err=%v, want ErrAuthInvalidSignature", i, err)
		}
	}
	if got := auth.NonceCount(); got != 0 {
		t.Fatalf("unauthenticated dial flood polluted nonce cache: got %d, want 0", got)
	}

	// 4. Valid dial request succeeds once, then replay fails with ErrAuthReplay.
	reqValid := httptest.NewRequest(http.MethodPost, "https://edge.example.com/api/v1/_sync/dial", nil)
	if err := SignDialRequest(reqValid, "laptop-1", "home-ssh", secret, now); err != nil {
		t.Fatalf("SignDialRequest valid: %v", err)
	}
	if _, _, err := auth.VerifyDial(reqValid, now); err != nil {
		t.Fatalf("VerifyDial first: %v", err)
	}
	if _, _, err := auth.VerifyDial(reqValid, now.Add(5*time.Second)); !errors.Is(err, ErrAuthReplay) {
		t.Fatalf("VerifyDial replay got err=%v, want ErrAuthReplay", err)
	}
	if got := auth.NonceCount(); got != 1 {
		t.Fatalf("nonce count = %d, want 1", got)
	}
}
