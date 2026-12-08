//go:build go1.27

// The back's TLS handshakes stand in for the clients' (Sub2API's go.mod says
// go 1.27), so it takes that release's defaults, e.g. for signature algorithms
// and key exchange groups, instead of those of this module's go line. Build
// release binaries with a toolchain at least that new; Go 1.25 and 1.26 builds
// use godebug_go125.go and godebug_go126.go so they never silently revert to
// go 1.24 defaults.

//go:debug default=go1.27
package main
