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

// Package embed holds the web console of a platformd built with the tag webui.
package embed

import (
	"embed"
	"io/fs"
)

// Both patterns are needed: all:dist takes the names that begin with "_" or
// ".", and dist/index.html stops a build whose dist holds no console.
//
//go:embed all:dist dist/index.html
var webDist embed.FS

// WebFS is the console's bundle, rooted at its index.html.
var WebFS fs.FS

func init() {
	var err error
	WebFS, err = fs.Sub(webDist, "dist")
	if err != nil {
		panic("failed to create sub filesystem for embedded web: " + err.Error())
	}
}
