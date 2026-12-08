package edgeproto

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

const (
	shadowMagic               = "SHD1"
	shadowHeaderSize          = 12 // 4B magic + 4B metaLen + 4B bodyLen
	MaxShadowMetaBytes        = 64 * 1024
	DefaultMaxShadowBodyBytes = 64 * 1024 * 1024 // 64 MiB (§6.1 shadowBudget)
)

var (
	ErrInvalidShadowFrame = errors.New("edgeproto: invalid shadow envelope frame")
)

// StickySample performs deterministic consistent-hash sticky session sampling (§6.1).
// It hashes (normalized host, sessionKey) with SHA-256 and checks bucket % 100 < samplePct,
// guaranteeing that all turns of a session are either sampled or skipped together.
func StickySample(host, sessionKey string, samplePct int) bool {
	if samplePct <= 0 {
		return false
	}
	if samplePct >= 100 {
		return true
	}
	normHost := normalizeLookupHost(host)
	h := sha256.New()
	h.Write([]byte(normHost))
	h.Write([]byte{0})
	h.Write([]byte(sessionKey))
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	bucket := binary.BigEndian.Uint64(sum[:8]) % 100
	return int(bucket) < samplePct
}

// ComputePreEncodeSHA256 returns the 64-char lowercase hex SHA-256 of body.
func ComputePreEncodeSHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// ShadowEnvelope carries a read-only mirrored HTTP request over shadow.sock (§6.1).
type ShadowEnvelope struct {
	Host            string      `json:"host"`
	Method          string      `json:"method"`
	Path            string      `json:"path"`
	RawQuery        string      `json:"raw_query,omitempty"`
	Headers         http.Header `json:"headers,omitempty"`
	PreEncodeSHA256 string      `json:"pre_encode_sha256,omitempty"`
	Body            []byte      `json:"-"`
}

// WriteShadowEnvelope writes a length-prefixed ShadowEnvelope frame to w:
//
//	magic("SHD1", 4B) | metaLen(uint32 BE) | bodyLen(uint32 BE) | metaJSON | body
func WriteShadowEnvelope(w io.Writer, env *ShadowEnvelope) error {
	if env == nil {
		return fmt.Errorf("%w: nil envelope", ErrInvalidShadowFrame)
	}
	if env.PreEncodeSHA256 != "" {
		if err := validateSHA256Hex(env.PreEncodeSHA256); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidShadowFrame, err)
		}
	}
	metaBytes, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("edgeproto: marshal shadow meta: %w", err)
	}
	if len(metaBytes) > MaxShadowMetaBytes {
		return fmt.Errorf("%w: shadow meta %d > %d", ErrPayloadTooLarge, len(metaBytes), MaxShadowMetaBytes)
	}

	var hdr [shadowHeaderSize]byte
	copy(hdr[0:4], shadowMagic)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(metaBytes)))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(env.Body)))

	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	if err := writeAll(w, metaBytes); err != nil {
		return err
	}
	if len(env.Body) > 0 {
		if err := writeAll(w, env.Body); err != nil {
			return err
		}
	}
	return nil
}

// ReadShadowEnvelope reads a single length-prefixed ShadowEnvelope frame from r.
// If maxBodyBytes <= 0, DefaultMaxShadowBodyBytes (64 MiB) is enforced.
func ReadShadowEnvelope(r io.Reader, maxBodyBytes int) (*ShadowEnvelope, error) {
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxShadowBodyBytes
	}

	var hdr [shadowHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if string(hdr[0:4]) != shadowMagic {
		return nil, fmt.Errorf("%w: bad magic", ErrInvalidShadowFrame)
	}
	metaLen := binary.BigEndian.Uint32(hdr[4:8])
	bodyLen := binary.BigEndian.Uint32(hdr[8:12])
	if metaLen == 0 || metaLen > MaxShadowMetaBytes {
		return nil, fmt.Errorf("%w: invalid meta length %d", ErrInvalidShadowFrame, metaLen)
	}
	if int(bodyLen) > maxBodyBytes {
		return nil, fmt.Errorf("%w: body length %d > max %d", ErrPayloadTooLarge, bodyLen, maxBodyBytes)
	}

	metaBytes := make([]byte, metaLen)
	if _, err := io.ReadFull(r, metaBytes); err != nil {
		return nil, err
	}
	var env ShadowEnvelope
	if err := json.Unmarshal(metaBytes, &env); err != nil {
		return nil, fmt.Errorf("%w: decode meta: %v", ErrInvalidShadowFrame, err)
	}
	if env.PreEncodeSHA256 != "" {
		if err := validateSHA256Hex(env.PreEncodeSHA256); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidShadowFrame, err)
		}
	}

	if bodyLen > 0 {
		env.Body = make([]byte, bodyLen)
		if _, err := io.ReadFull(r, env.Body); err != nil {
			return nil, err
		}
	}
	return &env, nil
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}
