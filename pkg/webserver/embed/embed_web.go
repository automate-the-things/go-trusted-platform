// Copyright (c) 2025 Jeremy Hahn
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

// Package embed provides optional embedding of the web frontend.
// When built with the webui tag, web assets are embedded into the binary.
package embed

import (
	"embed"
	"io/fs"
)

// The first pattern makes the compiler stop, and name dist/index.html, when no
// console is staged in dist. Go resolves the patterns of a package in sorted
// order and reports the first that matches nothing: the leading * sorts this
// one before all:dist, whose message would name the directory only.
//
//go:embed *dist/index.html all:dist
var webDist embed.FS

// WebFS provides access to the embedded web frontend filesystem.
var WebFS fs.FS

// indexPage is the page every web console has at its root.
const indexPage = "index.html"

// IsEmbedded returns true when the binary carries a web console. A build with
// the webui tag always does: without dist/index.html it does not compile.
func IsEmbedded() bool {
	return hasConsole(WebFS)
}

// hasConsole reports whether fsys has a console's index page at its root. An
// unreadable or nil filesystem has no console.
func hasConsole(fsys fs.FS) bool {
	if fsys == nil {
		return false
	}
	info, err := fs.Stat(fsys, indexPage)
	return err == nil && info.Mode().IsRegular()
}

func init() {
	var err error
	WebFS, err = fs.Sub(webDist, "dist")
	if err != nil {
		panic("failed to create sub filesystem for embedded web: " + err.Error())
	}
}
