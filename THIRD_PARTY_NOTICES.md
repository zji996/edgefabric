# Third-Party Notices

`edgefabric` is licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE), Copyright 2026 EdgeFabric Contributors).

This repository incorporates or depends on the following third-party open-source software components, all of which are compatible with Apache-2.0. Each component remains subject to its own license terms.

## Vendored / Embedded Source

### libwebp

- **Location**: [`internal/webpnative/libwebp/`](internal/webpnative/libwebp/)
- **License**: BSD-3-Clause
- **License Text**: [`internal/webpnative/libwebp/COPYING`](internal/webpnative/libwebp/COPYING)
- **Copyright**: Copyright (c) 2010, Google Inc. All rights reserved.
- **Usage**: Native WebP encoding (`internal/webpnative` / `pkg/webpstage`) for inline PNG-to-WebP image transcoding in the data plane.

## Direct Go Module Dependencies

Declared in [`go.mod`](go.mod):

| Module | Version | License | Upstream |
|---|---|---|---|
| `github.com/klauspost/compress` | `v1.18.5` | BSD-3-Clause / Apache-2.0 / MIT | https://github.com/klauspost/compress |
| `golang.org/x/sys` | `v0.29.0` | BSD-3-Clause | https://cs.opensource.google/go/x/sys |
| `gopkg.in/yaml.v3` | `v3.0.1` | MIT & Apache-2.0 | https://github.com/go-yaml/yaml |

## Updating This File

Whenever a direct dependency is added, removed, or vendored in `go.mod`, `pkg/`, or `internal/`, update this notice file alongside the change.
