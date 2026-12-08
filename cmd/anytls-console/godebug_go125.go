//go:build go1.25 && !go1.26

// Keep Go 1.25's native TLS defaults (no SHA-1 signature algorithms, hybrid
// post-quantum key exchange enabled) instead of silently reverting to an older
// module go line when building with a Go 1.25 toolchain.

//go:debug default=go1.25
package main
