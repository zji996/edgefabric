//go:build go1.26 && !go1.27

// Keep Go 1.26's native TLS defaults (no SHA-1 signature algorithms, hybrid
// post-quantum key exchange enabled) instead of silently reverting to this
// module's go 1.24 line when building with a Go 1.26 toolchain.

//go:debug default=go1.26
package main
