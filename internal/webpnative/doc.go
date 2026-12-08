// Package webpnative encodes images to WebP with libwebp v1.6.0 compiled from
// the C source vendored under libwebp/ through cgo.
//
// It exists so that edgefabric can produce WebP without a system libwebp:
// the C library is compiled in, so a static binary needs a C compiler at build
// time and nothing else. SIMD and threads are switched off in
// libwebp/src/webp/config.h so encoding output is deterministic across hosts
// and architectures.
//
// When CGO_ENABLED=1 (default), native libwebp encoding is active automatically.
// When CGO_ENABLED=0, Encode returns ErrUnsupported and Available returns false.
package webpnative
