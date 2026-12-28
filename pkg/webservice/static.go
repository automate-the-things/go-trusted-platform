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

package webservice

import (
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

// rewritePath returns the path a request is answered for: the target of the
// first rule whose pattern matches the cleaned request path, or that path.
func (server *WebServerV1) rewritePath(r *http.Request, rules []*v1.RewriteRule) string {
	requestPath := filepath.Clean(r.URL.Path)
	server.logger.Debug("Incoming request",
		slog.String("remoteAddr", r.RemoteAddr),
		slog.String("method", r.Method),
		slog.String("requestPath", requestPath),
	)
	for _, rule := range rules {
		matched, err := regexp.MatchString(rule.Pattern, requestPath)
		if err != nil {
			server.logger.Error(errors.New("invalid rewrite pattern"),
				slog.String("pattern", rule.Pattern),
				slog.Any("error", err),
			)
			continue
		}
		if matched {
			server.logger.Debug("Rewrite applied",
				slog.String("originalPath", requestPath),
				slog.String("rewrittenPath", rule.Target),
				slog.String("pattern", rule.Pattern),
			)
			return "/" + strings.TrimPrefix(rule.Target, "/")
		}
	}
	return requestPath
}

// serveStaticFiles serves the files of a virtual host from rootDir. Every
// build serves them: they are the pages of the site, not the console.
func (server *WebServerV1) serveStaticFiles(rootDir, index string, rewriteRules []*v1.RewriteRule) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		requestPath := server.rewritePath(r, rewriteRules)

		// Resolve static file path
		staticPath := filepath.Join(rootDir, requestPath)
		server.logger.Debug("Resolved static path",
			slog.String("staticPath", staticPath),
		)

		info, err := os.Stat(staticPath)
		if err == nil {
			// Serve file directly if it exists
			if !info.IsDir() {
				server.logger.Debug("Serving static file",
					slog.String("filePath", staticPath),
				)
				http.ServeFile(w, r, staticPath)
				return
			}
			// Serve the index file if the request points to a directory
			staticPath = filepath.Join(staticPath, index)
			if _, err := os.Stat(staticPath); err == nil {
				server.logger.Debug("Serving directory index file",
					slog.String("filePath", staticPath),
				)
				http.ServeFile(w, r, staticPath)
				return
			}
		}

		// Never fall back to SPA index for API routes or static asset paths.
		// API paths get a JSON 404; static asset paths get a plain 404.
		if isNonSPAPath(requestPath) {
			server.logger.Warn("Non-SPA resource not found",
				slog.String("requestPath", requestPath),
			)
			writeJSONNotFound(w, r)
			return
		}

		// Next.js static export of a dynamic route ([id], [zone], …) only
		// pre-renders a single `__placeholder__` segment. Serve that page
		// for a real ID, so the client component can read the ID from the
		// URL.
		if placeholderPath := findPlaceholderFallbackFS(rootDir, requestPath, index); placeholderPath != "" {
			server.logger.Debug("Serving Next dynamic-route placeholder",
				slog.String("requestPath", requestPath),
				slog.String("placeholder", placeholderPath),
			)
			http.ServeFile(w, r, placeholderPath)
			return
		}

		// Fallback to SPA index
		fallbackPath := filepath.Join(rootDir, index)
		server.logger.Debug("Fallback to SPA index file",
			slog.String("fallbackPath", fallbackPath),
			slog.String("requestedPath", requestPath),
		)

		if _, err := os.Stat(fallbackPath); err == nil {
			server.logger.Debug("Serving SPA index file",
				slog.String("filePath", fallbackPath),
			)
			http.ServeFile(w, r, fallbackPath)
			return
		}

		// File not found
		server.logger.Warn("File not found",
			slog.String("staticPath", staticPath),
			slog.String("requestedPath", requestPath),
		)
		http.NotFound(w, r)
	}
}

// isProxied reports whether vhost is a reverse proxy, which serves no files.
func isProxied(vhost v1.VirtualHost) bool {
	return vhost.Proxy != nil && len(vhost.Proxy.Backends) > 0
}

// validateVirtualHostHomes returns *ErrVirtualHostHome for the first virtual
// host of config that serves files and names no directory of its own below
// the listener's home. The documentation directory belongs to the listener.
func validateVirtualHostHomes(config *v1.Config) error {
	if config.VirtualHosts == nil {
		return nil
	}
	for _, vhost := range *config.VirtualHosts {
		if len(vhost.Hosts) == 0 || isProxied(vhost) {
			continue
		}
		// A leading slash is the listener's home, as in the join that
		// resolves the directory.
		dir := filepath.Clean(strings.TrimLeft(vhost.Home, "/"))
		first, _, _ := strings.Cut(dir, "/")
		if dir == "." || first == documentationDir || !filepath.IsLocal(dir) {
			return &ErrVirtualHostHome{Listener: config.Name, Host: vhost.Hosts[0], Home: vhost.Home}
		}
	}
	return nil
}

// placeholderCandidates returns, for segment i of parts, the path with
// that segment replaced by __placeholder__ and the trailing segments
// kept, followed by the truncated form when the two differ.
func placeholderCandidates(parts []string, i int) [][]string {
	kept := append(append(append([]string{}, parts[:i]...), "__placeholder__"), parts[i+1:]...)
	if i == len(parts)-1 {
		return [][]string{kept}
	}
	truncated := append(append([]string{}, parts[:i]...), "__placeholder__")
	return [][]string{kept, truncated}
}

// findPlaceholderFallbackFS returns the path of the Next.js
// `__placeholder__` index below rootDir that should be served for
// requestPath, or an empty string when no candidate exists. It walks from
// the deepest segment up. Without this fallback a detail page of a virtual
// host's application (/devices/5168606593679365) would be answered with the
// application's start page.
func findPlaceholderFallbackFS(rootDir, requestPath, index string) string {
	if requestPath == "" {
		return ""
	}
	parts := strings.Split(strings.Trim(requestPath, "/"), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		for _, candidateParts := range placeholderCandidates(parts, i) {
			candidate := filepath.Join(append(append([]string{rootDir}, candidateParts...), index)...)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate
			}
		}
	}
	return ""
}
