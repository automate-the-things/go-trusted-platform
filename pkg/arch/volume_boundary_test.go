// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package arch_test

import (
	"strings"
	"testing"
)

// volumeStorageRemedy is the sanctioned path to block, object and pool
// storage: the go-quicbaas SDK (SPEC volume row, docs/volume/).
const volumeStorageRemedy = "github.com/jeremyhahn/go-quicbaas/sdk/go/... through pkg/storage/quicbaas (docs/volume/architecture.md)"

// volumeStorageModules are the storage libraries platform code reaches only
// through the go-quicbaas SDK: block volumes, object storage and go-qrdb's
// volume pools.
var volumeStorageModules = []string{
	"github.com/jeremyhahn/go-blockstore",
	"github.com/jeremyhahn/go-objstore",
	"github.com/jeremyhahn/go-qrdb",
}

// volumeStorageModule returns the storage module importPath belongs to: the
// module path itself or a package beneath it. A path that only shares the
// prefix, such as go-blockstore-x, belongs to none.
func volumeStorageModule(importPath string) (string, bool) {
	for _, module := range volumeStorageModules {
		if importPath == module || strings.HasPrefix(importPath, module+"/") {
			return module, true
		}
	}
	return "", false
}

// TestVolume_NoDirectStorageImports fails with file:line:import for every Go
// file in the module that imports a storage library directly.
func TestVolume_NoDirectStorageImports(t *testing.T) {
	t.Parallel()

	for _, imp := range collectImports(t, moduleRoot(t)) {
		module, ok := volumeStorageModule(imp.Import)
		if !ok {
			continue
		}
		imp.Rule = "volume boundary (" + module + ")"
		imp.Remedy = volumeStorageRemedy
		t.Error(imp.Error())
	}
}

// TestVolume_DetectsSyntheticViolation proves the matcher catches each
// storage module and its subpackages, and passes the SDK and look-alikes.
func TestVolume_DetectsSyntheticViolation(t *testing.T) {
	t.Parallel()

	// Spelled out, never derived from volumeStorageModules: dropping a module
	// from the guard must fail here.
	for _, tc := range []struct{ importPath, module string }{
		{"github.com/jeremyhahn/go-blockstore", "github.com/jeremyhahn/go-blockstore"},
		{"github.com/jeremyhahn/go-blockstore/pkg/sub", "github.com/jeremyhahn/go-blockstore"},
		{"github.com/jeremyhahn/go-objstore", "github.com/jeremyhahn/go-objstore"},
		{"github.com/jeremyhahn/go-objstore/pkg/sub", "github.com/jeremyhahn/go-objstore"},
		{"github.com/jeremyhahn/go-qrdb", "github.com/jeremyhahn/go-qrdb"},
		{"github.com/jeremyhahn/go-qrdb/pkg/sub", "github.com/jeremyhahn/go-qrdb"},
	} {
		got, ok := volumeStorageModule(tc.importPath)
		if !ok {
			t.Errorf("import %q not caught", tc.importPath)
			continue
		}
		if got != tc.module {
			t.Errorf("import %q matched %q, want %q", tc.importPath, got, tc.module)
		}
	}

	for _, importPath := range []string{
		"github.com/jeremyhahn/go-quicbaas/sdk/go/client",
		"github.com/jeremyhahn/go-quicbaas/sdk/go/storage/object",
		"github.com/jeremyhahn/go-blockstore-x",
		"github.com/jeremyhahn/go-objstorex/pkg",
		"github.com/jeremyhahn/go-qrdbtools",
		"github.com/jeremyhahn/go-trusted-platform/pkg/storage/volume",
	} {
		if module, ok := volumeStorageModule(importPath); ok {
			t.Errorf("import %q wrongly matched %q", importPath, module)
		}
	}
}
