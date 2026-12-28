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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

// assertUnknownPath asserts that answer is the one every build gives a path
// nobody defined.
func assertUnknownPath(t *testing.T, answer *httptest.ResponseRecorder, msg string) {
	t.Helper()
	unknown := httptest.NewRecorder()
	writeJSONNotFound(unknown, httptest.NewRequest(http.MethodGet, "/nobody-defined-this", nil))
	assert.Equal(t, unknown.Code, answer.Code, msg)
	assert.Equal(t, unknown.Body.String(), answer.Body.String(), msg)
	assert.Equal(t, unknown.Header().Get("Content-Type"), answer.Header().Get("Content-Type"), msg)
}

func request(handler http.Handler, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(method, "https://cp.example.com"+path, nil))
	return rec
}

// TestDocumentation_SameInBothBuilds runs in both builds and expects the same
// answers: the files of <home>/swagger for GET and HEAD, and the unknown-path
// answer, never a page, for everything else below /swagger/.
func TestDocumentation_SameInBothBuilds(t *testing.T) {
	home := t.TempDir()
	writeFiles(t, home, map[string]string{
		"index.html":              "not served",
		"swagger/index.html":      "documentation",
		"swagger/swagger.json":    `{"swagger":"2.0"}`,
		"swagger/assets/ui.css":   "body{}",
		"swagger/more/index.html": "more documentation",
	})
	server := newFullListener(t, &v1.Config{
		Name: "internal", Port: 9080, TLSPort: 9443, Home: home, Index: "other.html",
		RewriteRules: []*v1.RewriteRule{
			{Pattern: "^/docs$", Target: "/swagger/index.html"},
			{Pattern: "^/swagger/old.json$", Target: "swagger/swagger.json"},
		},
	})

	for path, want := range map[string]string{
		"/swagger":               "documentation",
		"/swagger/":              "documentation",
		"/swagger/index.html":    "documentation",
		"/swagger/swagger.json":  `{"swagger":"2.0"}`,
		"/swagger/assets/ui.css": "body{}",
		"/swagger/more/":         "more documentation",
		"/docs":                  "documentation",
		"/swagger/old.json":      `{"swagger":"2.0"}`,
	} {
		answer := request(server.router, http.MethodGet, path)
		assert.Equal(t, http.StatusOK, answer.Code, path)
		assert.Equal(t, want, answer.Body.String(), path)

		head := request(server.router, http.MethodHead, path)
		assert.Equal(t, http.StatusOK, head.Code, path)
		assert.Empty(t, head.Body.String(), path)
		assert.Equal(t, answer.Header(), head.Header(), path)
	}

	for _, path := range []string{"/swagger/missing.json", "/swagger/missing/", "/swagger/assets/"} {
		assertUnknownPath(t, request(server.router, http.MethodGet, path), path)
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		assertUnknownPath(t, request(server.router, method, "/swagger/index.html"), method)
	}

	bare := newFullListener(t, &v1.Config{Name: "internal", Port: 9080, TLSPort: 9443, Home: t.TempDir()})
	assertUnknownPath(t, request(bare.router, http.MethodGet, "/swagger/"), "no documentation installed")
}

// TestDocumentation_StaysInItsDirectory: neither a name with `..` nor a link
// reaches a file outside <home>/swagger.
func TestDocumentation_StaysInItsDirectory(t *testing.T) {
	const outside = "outside the documentation"
	home := t.TempDir()
	writeFiles(t, home, map[string]string{
		"outside.txt":         outside,
		"site/page.txt":       outside,
		"swagger/index.html":  "documentation",
		"swagger/a/other.txt": "documentation",
	})
	docs := filepath.Join(home, "swagger")
	require.NoError(t, os.Symlink(filepath.Join("..", "outside.txt"), filepath.Join(docs, "relative.txt")))
	require.NoError(t, os.Symlink(filepath.Join(home, "outside.txt"), filepath.Join(docs, "absolute.txt")))
	require.NoError(t, os.Symlink(filepath.Join("..", "site"), filepath.Join(docs, "site")))
	require.NoError(t, os.Symlink("index.html", filepath.Join(docs, "inside.html")))
	server := newFullListener(t, &v1.Config{
		Name: "internal", Port: 9080, TLSPort: 9443, Home: home,
		RewriteRules: []*v1.RewriteRule{{Pattern: "^/escape$", Target: "/swagger/../outside.txt"}},
	})

	for _, path := range []string{"/swagger/relative.txt", "/swagger/absolute.txt", "/swagger/site/page.txt", "/escape"} {
		assertUnknownPath(t, request(server.router, http.MethodGet, path), path)
	}
	for _, name := range []string{"../outside.txt", "a/../../outside.txt", "a/../index.html", ".."} {
		answer := httptest.NewRecorder()
		server.serveDocumentation(answer, httptest.NewRequest(http.MethodGet, "/swagger/", nil), name)
		assertUnknownPath(t, answer, name)
	}
	for _, path := range []string{"/swagger/../outside.txt", "/swagger/%2e%2e/outside.txt", "/swagger/..%2foutside.txt"} {
		assert.NotContains(t, request(server.router, http.MethodGet, path).Body.String(), outside, path)
	}

	inside := request(server.router, http.MethodGet, "/swagger/inside.html")
	assert.Equal(t, "documentation", inside.Body.String(), "a link that stays in the directory is served")
}
