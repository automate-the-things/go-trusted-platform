# Web Frontend Embedding

This package provides optional embedding of the Next.js web frontend into the `platformd` binary using Go's embed directive and build tags.

## Overview

The embed package uses build tags to conditionally include the web frontend:

- **Without** the `webui` tag: `WebFS` is nil, `IsEmbedded()` returns false
- **With** the `webui` tag: `WebFS` contains the embedded filesystem, `IsEmbedded()` returns true. The build stops when `dist/index.html` is missing

## Directory Structure

```
pkg/webserver/embed/
├── embed.go          # Stub (no web frontend)
├── embed_web.go      # Embed implementation (with web frontend)
├── embed_test.go     # Unit tests
├── embed_stub_test.go # Unit tests of the build without the tag
├── embed_web_test.go # Unit tests of the build with the tag
├── README.md         # This file
└── dist/             # Next.js static export (copied before the build)
    ├── index.html
    ├── _next/
    └── ...
```

## Build Process

### Standard Build (No Web Frontend)

```bash
make build
# or
go build ./cmd/platformd
```

### Build with Embedded Web Frontend

The web console is built in the trusted-platform-console repository. Copy its
static export into `pkg/webserver/embed/dist/`, then build with the tag:

```bash
make build WITH_WEBUI=1
# or
go build -tags "$(make -s print-build-tags) webui" ./cmd/platformd
```

`WITH_WEBUI` is `0` by default. It adds the tag to `platformd` and to no other
program. Nothing in `dist/` is tracked: without a console there, both commands
stop with an error. `make test-webui` tests this package with a stub console, on
a copy of the tree.

## Usage in Code

```go
package main

import (
	"net/http"

	"github.com/jeremyhahn/go-trusted-platform/pkg/webserver/embed"
)

func setupWebServer() http.Handler {
	mux := http.NewServeMux()

	// Check if web frontend is embedded
	if embed.IsEmbedded() {
		// Serve embedded files
		mux.Handle("/", http.FileServer(http.FS(embed.WebFS)))
	} else {
		// Serve from filesystem or return 404
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "Web frontend not available", http.StatusNotFound)
		})
	}

	return mux
}
```

## Next.js Configuration

Ensure `next.config.mjs` is configured for static export:

```javascript
/** @type {import('next').NextConfig} */
const nextConfig = {
	output: 'export',
	trailingSlash: true,
	images: {
		unoptimized: true,
	},
}

export default nextConfig
```

## Build Tags Explained

Go build tags control which files are included in compilation:

| File | Build Tag | Included When |
|------|-----------|---------------|
| `embed.go` | `!webui` | Default build (no web) |
| `embed_web.go` | `webui` | Build with `-tags webui` |

Only one of these files is compiled into the binary based on the build tags.

## Verification

Check if web frontend is embedded:

```bash
# Check binary size (embedded will be significantly larger)
ls -lh bin/platformd

# In code: embed.IsEmbedded()
```

## Troubleshooting

### "pattern *dist/index.html: no matching files found"

The `dist/` directory must hold a console when building with the `webui` tag:

```bash
# Ensure Next.js build output exists
ls -la pkg/webserver/embed/dist/

# If empty, copy the static export of trusted-platform-console into it
```

### Binary Size

Embedding the web frontend increases binary size. For minimal deployments, use the standard build without the `webui` tag and serve static files from the filesystem or a CDN.
