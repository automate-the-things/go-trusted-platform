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

package embed

import (
	"io/fs"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// bundleFiles is every file of fsys with its content.
func bundleFiles(t *testing.T, fsys fs.FS) map[string]string {
	t.Helper()
	files := map[string]string{}
	require.NoError(t, fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(fsys, path)
		files[path] = string(data)
		return err
	}))
	return files
}

// The binary holds the staged bundle whole, the names that begin with "_" or
// "." included, which go:embed leaves out of a directory without "all:".
func TestWebUI_HoldsTheWholeBundle(t *testing.T) {
	staged := bundleFiles(t, os.DirFS("dist"))
	require.Contains(t, staged, "index.html")
	require.Equal(t, staged, bundleFiles(t, WebFS))
}
