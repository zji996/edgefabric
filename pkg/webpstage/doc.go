// Package webpstage transcodes base64 PNG data URLs inside JSON request bodies
// to deterministic lossy WebP using internal/webpnative.
//
// Key properties:
//   - Zero HTTP or transport coupling: callers pass raw JSON bodies to Stage.Process.
//   - Pixel-rate budget scheduling and bounded decode memory to protect latency and RSS.
//   - First-turn format pinning: an image sent as PNG (due to deadline, shedding,
//     oversize, failure, or poor compression ratio) stays pinned as PNG for as long
//     as the cache remembers it, preventing upstream LLM Prompt Cache invalidation.
//   - L3a hot-handover snapshots: Stage.ExportSnapshot and Stage.ImportSnapshot
//     stream pinned mappings (both WebP and passthrough PNG entries) in LRU order
//     with magic, version, and CRC32 verification over an os.Pipe across SIGUSR2.
//   - Native cgo libwebp by default when CGO_ENABLED=1; graceful stub fallback
//     (skipping transcoding without error) when CGO_ENABLED=0.
package webpstage
