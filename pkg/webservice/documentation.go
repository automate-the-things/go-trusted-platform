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
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	// documentationDir is the directory below a listener's home that holds
	// the API documentation, and the first segment of its URL.
	documentationDir = "swagger"

	// documentationIndex is the page `make swagger-ui` writes.
	documentationIndex = "index.html"
)

// documentationName returns the name below the documentation directory that
// path asks for, and whether path belongs to the documentation at all.
func documentationName(path string) (string, bool) {
	name, ok := strings.CutPrefix(path, "/"+documentationDir)
	if !ok || (name != "" && name[0] != '/') {
		return "", false
	}
	return strings.Trim(name, "/"), true
}

// serveDocumentation serves name from <home>/swagger, the only files a
// listener serves from its own home. A name that is not there, one with
// `..`, a link that leaves the directory and a method that does not read are
// each answered as an unknown path.
func (server *WebServerV1) serveDocumentation(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead ||
		slices.Contains(strings.Split(name, "/"), "..") {
		writeJSONNotFound(w, r)
		return
	}

	// os.Root refuses every name and every link that leaves the directory.
	root, err := os.OpenRoot(filepath.Join(server.config.Home, documentationDir))
	if err != nil {
		writeJSONNotFound(w, r)
		return
	}
	defer root.Close()

	if name == "" {
		name = "."
	}
	info, err := root.Stat(name)
	if err == nil && info.IsDir() {
		name = path.Join(name, documentationIndex)
		info, err = root.Stat(name)
	}
	if err != nil || !info.Mode().IsRegular() {
		server.logger.Debug("Documentation file not served", slog.String("name", name))
		writeJSONNotFound(w, r)
		return
	}
	file, err := root.Open(name)
	if err != nil {
		writeJSONNotFound(w, r)
		return
	}
	defer file.Close()
	http.ServeContent(w, r, info.Name(), info.ModTime(), file)
}
