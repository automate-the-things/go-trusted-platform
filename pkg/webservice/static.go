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
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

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

// leavesDirectory reports whether err, returned by an os.Root, says that the
// name or a link on its way leads out of the directory. Every other failure
// comes from the operating system and carries its error number.
func leavesDirectory(err error) bool {
	var errno syscall.Errno
	return err != nil && !errors.As(err, &errno)
}

// serveStaticFiles serves the files of a virtual host from rootDir. Every
// build serves them: they are the pages of the site, not the console. A path
// that leaves rootDir, by `..` or by a link, is answered as an unknown path.
func (server *WebServerV1) serveStaticFiles(rootDir, index string, rewriteRules []*v1.RewriteRule) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		requestPath := server.rewritePath(r, rewriteRules)

		// A request path is clean, the target of a rewrite rule may not be.
		name := path.Clean(strings.TrimLeft(requestPath, "/"))
		if !filepath.IsLocal(name) {
			server.logger.Warn("Path outside the site refused",
				slog.String("requestPath", requestPath),
			)
			writeJSONNotFound(w, r)
			return
		}

		// os.Root refuses every name and every link that leaves the directory.
		root, err := os.OpenRoot(rootDir)
		if err != nil {
			server.logger.Warn("Site directory not readable",
				slog.String("rootDir", rootDir),
				slog.Any("error", err),
			)
			writeJSONNotFound(w, r)
			return
		}
		defer root.Close()
		files := root.FS()

		// Serve the file, or the index file of a directory
		info, err := root.Stat(name)
		if err == nil && info.IsDir() {
			name = path.Join(name, index)
			_, err = root.Stat(name)
		}
		if err == nil {
			server.logger.Debug("Serving static file", slog.String("name", name))
			http.ServeFileFS(w, r, files, name)
			return
		}
		if leavesDirectory(err) {
			server.logger.Warn("Link out of the site refused",
				slog.String("requestPath", requestPath),
			)
			writeJSONNotFound(w, r)
			return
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
		if found := findPlaceholderFallbackFS(rootDir, requestPath, index); found != "" {
			placeholder := strings.TrimPrefix(strings.TrimPrefix(found, filepath.Clean(rootDir)), "/")
			server.logger.Debug("Serving Next dynamic-route placeholder",
				slog.String("requestPath", requestPath),
				slog.String("placeholder", placeholder),
			)
			http.ServeFileFS(w, r, files, placeholder)
			return
		}

		// Fallback to SPA index
		fallback := path.Join(".", index)
		if _, err := root.Stat(fallback); err == nil {
			server.logger.Debug("Serving SPA index file",
				slog.String("name", fallback),
				slog.String("requestedPath", requestPath),
			)
			http.ServeFileFS(w, r, files, fallback)
			return
		}

		// File not found
		server.logger.Warn("File not found",
			slog.String("rootDir", rootDir),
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
// application's start page. A candidate that leaves rootDir is none.
func findPlaceholderFallbackFS(rootDir, requestPath, index string) string {
	if requestPath == "" {
		return ""
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return ""
	}
	defer root.Close()
	parts := strings.Split(strings.Trim(requestPath, "/"), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		for _, candidateParts := range placeholderCandidates(parts, i) {
			candidate := filepath.Join(append(candidateParts, index)...)
			if info, err := root.Stat(candidate); err == nil && !info.IsDir() {
				return filepath.Join(rootDir, candidate)
			}
		}
	}
	return ""
}
