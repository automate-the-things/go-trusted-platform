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

//go:build !webui

package webservice

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

// TestHeadless_ConsolePathsAnswerAsAnUnknownPath: a build without the console
// answers a console path as it answers a path nobody defined, and a console
// that lies in the home directory of the listener does not change that.
func TestHeadless_ConsolePathsAnswerAsAnUnknownPath(t *testing.T) {
	withConsole := t.TempDir()
	writeFiles(t, withConsole, map[string]string{
		"index.html":      "console on disk",
		"auth/index.html": "console on disk",
		"_next/x.js":      "console on disk",
	})

	for name, home := range map[string]string{
		"empty home":          t.TempDir(),
		"console in the home": withConsole,
	} {
		t.Run(name, func(t *testing.T) {
			server := newFullListener(t, &v1.Config{Name: "internal", Port: 9080, TLSPort: 9443, Home: home, Index: "index.html"})
			unknown := get(server.router, "cp.example.com", "/nobody-defined-this")
			require.Equal(t, http.StatusNotFound, unknown.Code)

			for _, path := range []string{"/", "/index.html", "/auth/", "/_next/x.js"} {
				answer := get(server.router, "cp.example.com", path)
				assert.Equal(t, unknown.Code, answer.Code, path)
				assert.Equal(t, unknown.Header(), answer.Header(), path)
				assert.Equal(t, unknown.Body.String(), answer.Body.String(), path)
			}
		})
	}
}
