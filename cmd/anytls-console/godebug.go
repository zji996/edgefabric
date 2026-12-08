//go:build go1.27

// Keep Go 1.27's native TLS defaults (no SHA-1 signature algorithms, hybrid
// post-quantum key exchange enabled) instead of silently reverting to an older
// module go line.

//go:debug default=go1.27
package main
