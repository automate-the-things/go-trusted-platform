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

import "net/http"

// serveConsole answers a path of a full listener that no route claims. This
// build holds no console, so the path is unknown.
func (server *WebServerV1) serveConsole(w http.ResponseWriter, r *http.Request, _ string) {
	writeJSONNotFound(w, r)
}
