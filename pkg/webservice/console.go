// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build webui

package webservice

import (
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/webserver/embed"
)

// consoleIndex is the page the console starts from. The build does not
// compile without it, so no configuration names it.
const consoleIndex = "index.html"

// serveConsole answers a path of a full listener that no route claims with
// the console embedded in the binary. Nothing is read from disk.
func (server *WebServerV1) serveConsole(w http.ResponseWriter, r *http.Request, path string) {
	name := strings.Trim(path, "/")
	if name == "" {
		name = consoleIndex
	}

	if info, err := fs.Stat(embed.WebFS, name); err == nil {
		if info.IsDir() {
			name += "/" + consoleIndex
		}
		server.serveEmbeddedFile(w, r, name)
		return
	}

	// Never fall back to the console's start page for API routes or static
	// asset paths: a client would read the page as the answer it asked for.
	if isNonSPAPath("/" + name) {
		server.logger.Warn("Non-SPA resource not found (embedded)",
			slog.String("requestPath", name),
		)
		writeJSONNotFound(w, r)
		return
	}

	// Next.js static export of a dynamic route ([id], [zone], …) only
	// pre-renders a single `__placeholder__` segment. Serve that page for a
	// real ID, so the client component can read the ID from the URL.
	if placeholder := findPlaceholderFallbackIn(embed.WebFS, name, consoleIndex); placeholder != "" {
		server.logger.Debug("Serving Next dynamic-route placeholder (embedded)",
			slog.String("requestPath", name),
			slog.String("placeholder", placeholder),
		)
		server.serveEmbeddedFile(w, r, placeholder)
		return
	}

	server.logger.Debug("Fallback to SPA index file (embedded)",
		slog.String("requestedPath", name),
	)
	server.serveEmbeddedFile(w, r, consoleIndex)
}

// findPlaceholderFallbackIn resolves requestPath against fsys. For each
// segment, deepest first, it tries the segment replaced by
// __placeholder__ with the trailing segments kept (so
// devices/bmc/7/users finds devices/bmc/__placeholder__/users/index.html),
// then the truncated form (devices/bmc/__placeholder__/index.html). It
// returns an empty string when no candidate exists.
func findPlaceholderFallbackIn(fsys fs.FS, requestPath, index string) string {
	if requestPath == "" {
		return ""
	}
	parts := strings.Split(strings.Trim(requestPath, "/"), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		for _, candidateParts := range placeholderCandidates(parts, i) {
			candidate := strings.Join(append(candidateParts, index), "/")
			if info, err := fs.Stat(fsys, candidate); err == nil && !info.IsDir() {
				return candidate
			}
		}
	}
	return ""
}

// serveEmbeddedFile serves a single file from the embedded filesystem
func (server *WebServerV1) serveEmbeddedFile(w http.ResponseWriter, r *http.Request, path string) {
	f, err := embed.WebFS.Open(path)
	if err != nil {
		server.logger.Warn("Embedded file not found",
			slog.String("path", path),
			slog.Any("error", err),
		)
		http.NotFound(w, r)
		return
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		server.logger.Error(errors.New("failed to stat embedded file"),
			slog.String("path", path),
			slog.Any("error", err),
		)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	// Use http.ServeContent for proper content-type and range support
	seeker, ok := f.(interface {
		fs.File
		Seek(offset int64, whence int) (int64, error)
	})
	if !ok {
		// Fall back to ServeFileFS which handles this case
		http.ServeFileFS(w, r, embed.WebFS, path)
		return
	}

	server.logger.Debug("Serving embedded file",
		slog.String("filePath", path),
	)
	http.ServeContent(w, r, stat.Name(), stat.ModTime(), seeker)
}
