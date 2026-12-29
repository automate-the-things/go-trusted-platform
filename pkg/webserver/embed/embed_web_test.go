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
	"testing/fstest"

	"github.com/stretchr/testify/assert"
)

func TestHasConsole(t *testing.T) {
	t.Run("console present", func(t *testing.T) {
		fsys := fstest.MapFS{
			".gitkeep":   {},
			"index.html": {Data: []byte("<html></html>")},
		}
		assert.True(t, hasConsole(fsys))
	})

	t.Run("placeholder only", func(t *testing.T) {
		fsys := fstest.MapFS{".gitkeep": {}}
		assert.False(t, hasConsole(fsys))
	})

	t.Run("empty", func(t *testing.T) {
		assert.False(t, hasConsole(fstest.MapFS{}))
	})

	t.Run("nil filesystem", func(t *testing.T) {
		assert.False(t, hasConsole(nil))
	})

	t.Run("unreadable root", func(t *testing.T) {
		assert.False(t, hasConsole(failingFS{}))
	})
}

// A build with the webui tag has a console, whatever dist held: without
// dist/index.html it does not compile (scripts/build-webui_test.sh).
func TestIsEmbedded_AlwaysWithTheTag(t *testing.T) {
	assert.True(t, IsEmbedded())

	page, err := fs.ReadFile(WebFS, indexPage)
	assert.NoError(t, err)
	assert.NotEmpty(t, page)
}

// The files a console's build puts under a name with a leading underscore are
// embedded too: a pattern without all: leaves them out.
func TestWebFS_HoldsUnderscoreFiles(t *testing.T) {
	want, err := fs.Glob(os.DirFS("dist"), "_next/*")
	assert.NoError(t, err)
	got, err := fs.Glob(WebFS, "_next/*")
	assert.NoError(t, err)
	assert.Equal(t, want, got)
}

// failingFS fails every open, standing in for an unreadable embedded root.
type failingFS struct{}

func (failingFS) Open(string) (fs.File, error) { return nil, fs.ErrPermission }
