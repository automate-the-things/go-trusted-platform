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
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/webserver/embed"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

// useWebFS964 swaps the embedded frontend for an in-memory one.
func useWebFS964(t *testing.T) {
	t.Helper()
	previous := embed.WebFS
	t.Cleanup(func() { embed.WebFS = previous })
	embed.WebFS = fstest.MapFS{
		"index.html":                         {Data: []byte("root-index")},
		"app.js":                             {Data: []byte("app-js")},
		"new.html":                           {Data: []byte("rewritten")},
		"docs/index.html":                    {Data: []byte("docs-index")},
		"devices/__placeholder__/index.html": {Data: []byte("device-placeholder")},
	}
}

// TestConsole_ServedFromTheBinaryOnly: a full listener serves the console the
// binary holds, whatever lies in its home directory and whatever its index
// is set to.
func TestConsole_ServedFromTheBinaryOnly(t *testing.T) {
	useWebFS964(t)
	home := t.TempDir()
	writeFiles(t, home, map[string]string{
		"index.html":      "console on disk",
		"app.js":          "console on disk",
		"only-disk.html":  "console on disk",
		"_next/disk.js":   "console on disk",
		"other/index.htm": "console on disk",
	})

	for _, index := range []string{"index.html", "", "other.html"} {
		server := newFullListener(t, &v1.Config{Name: "internal", Port: 9080, TLSPort: 9443, Home: home, Index: index})
		for path, want := range map[string]string{
			"/":               "root-index",
			"/index.html":     "root-index",
			"/app.js":         "app-js",
			"/docs/":          "docs-index",
			"/devices/7":      "device-placeholder",
			"/only-disk.html": "root-index",
		} {
			answer := get(server.router, "cp.example.com", path)
			assert.Equal(t, http.StatusOK, answer.Code, "index %q, %s", index, path)
			assert.Equal(t, want, answer.Body.String(), "index %q, %s", index, path)
		}
		assert.Equal(t, http.StatusNotFound, get(server.router, "cp.example.com", "/_next/disk.js").Code)
	}
}

func TestCoverage964_ServeEmbeddedFiles(t *testing.T) {
	useWebFS964(t)
	server := newMinimalServer(t)
	server.config.RewriteRules = []*v1.RewriteRule{
		{Pattern: "(", Target: "/never.html"},
		{Pattern: "^/old$", Target: "/new.html"},
	}
	handler := server.serveUnclaimedPath

	tests := []struct {
		name   string
		path   string
		status int
		body   string
	}{
		{name: "root serves the index", path: "/", status: http.StatusOK, body: "root-index"},
		{name: "file", path: "/app.js", status: http.StatusOK, body: "app-js"},
		{name: "directory serves its index", path: "/docs", status: http.StatusOK, body: "docs-index"},
		{name: "rewrite rule", path: "/old", status: http.StatusOK, body: "rewritten"},
		{name: "dynamic route placeholder", path: "/devices/abc123", status: http.StatusOK, body: "device-placeholder"},
		{name: "SPA fallback", path: "/settings/profile", status: http.StatusOK, body: "root-index"},
		{name: "missing API path is a 404", path: "/api/v1/missing", status: http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))

			assert.Equal(t, tt.status, rec.Code)
			if tt.body != "" {
				assert.Equal(t, tt.body, rec.Body.String())
			}
			assert.NotContains(t, rec.Body.String(), "never")
		})
	}
}

func TestCoverage964_ServeEmbeddedFileMissingIs404(t *testing.T) {
	useWebFS964(t)
	server := newMinimalServer(t)
	rec := httptest.NewRecorder()

	server.serveEmbeddedFile(rec, httptest.NewRequest(http.MethodGet, "/gone", nil), "gone.html")

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestCoverage964_FindPlaceholderFallback(t *testing.T) {
	useWebFS964(t)

	assert.Equal(t, "devices/__placeholder__/index.html", findPlaceholderFallbackIn(embed.WebFS, "devices/abc", "index.html"))
	assert.Equal(t, "devices/__placeholder__/index.html", findPlaceholderFallbackIn(embed.WebFS, "devices/abc/", "index.html"))
	assert.Empty(t, findPlaceholderFallbackIn(embed.WebFS, "", "index.html"))
	assert.Empty(t, findPlaceholderFallbackIn(embed.WebFS, "zones/abc", "index.html"))
}

func TestCoverage964_ServeEmbeddedFileDirectoryServesItsIndex(t *testing.T) {
	useWebFS964(t)
	server := newMinimalServer(t)
	rec := httptest.NewRecorder()

	server.serveEmbeddedFile(rec, httptest.NewRequest(http.MethodGet, "/docs/", nil), "docs")

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "docs-index", rec.Body.String())
}

// TestFindPlaceholderFallbackIn_KeepsTrailingSegments covers a nested
// dynamic route: devices/bmc/<id>/users must resolve to the exported
// devices/bmc/__placeholder__/users/index.html, not to the profile page.
func TestFindPlaceholderFallbackIn_KeepsTrailingSegments(t *testing.T) {
	fsys := fstest.MapFS{
		"devices/bmc/__placeholder__/users/index.html": {Data: []byte("users")},
		"devices/bmc/__placeholder__/index.html":       {Data: []byte("profile")},
		"devices/__placeholder__/index.html":           {Data: []byte("device")},
	}

	assert.Equal(t, "devices/bmc/__placeholder__/users/index.html",
		findPlaceholderFallbackIn(fsys, "devices/bmc/abc/users", "index.html"))
	assert.Equal(t, "devices/bmc/__placeholder__/index.html",
		findPlaceholderFallbackIn(fsys, "/devices/bmc/abc/", "index.html"))
	assert.Equal(t, "devices/__placeholder__/index.html",
		findPlaceholderFallbackIn(fsys, "devices/123/sub", "index.html"))
	assert.Equal(t, "", findPlaceholderFallbackIn(fsys, "settings/x", "index.html"))
}
