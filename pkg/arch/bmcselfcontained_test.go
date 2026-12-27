package arch_test

import (
	"path/filepath"
	"strings"
	"testing"
)

// platformModule is this module's import path prefix.
const platformModule = "github.com/jeremyhahn/go-trusted-platform/"

// bmcSelfContainedTrees are the trees that move to
// trusted-platform-plugins/bmc (#2994, ruling 1931). Each may import itself
// and the others, and no other package of this module, so the move is a
// plain copy of the trees plus a go.mod.
var bmcSelfContainedTrees = []string{"pkg/bmc", "pkg/quirks"}

// bmcImportAllowed reports whether a file under one of the
// bmcSelfContainedTrees may import importPath.
func bmcImportAllowed(importPath string) bool {
	if !strings.HasPrefix(importPath, platformModule) {
		return true
	}
	rel := strings.TrimPrefix(importPath, platformModule)
	for _, tree := range bmcSelfContainedTrees {
		if rel == tree || strings.HasPrefix(rel, tree+"/") {
			return true
		}
	}
	return false
}

// TestBMCSelfContained_NoCoreImports asserts that no Go file under pkg/bmc
// or pkg/quirks, production or test, imports a go-trusted-platform package
// outside those two trees.
func TestBMCSelfContained_NoCoreImports(t *testing.T) {
	root := moduleRoot(t)
	for _, tree := range bmcSelfContainedTrees {
		t.Run(tree, func(t *testing.T) {
			imports := collectImports(t, filepath.Join(root, filepath.FromSlash(tree)))
			if len(imports) == 0 {
				t.Fatalf("no imports collected under %s; the guard is not scanning it", tree)
			}
			for _, imp := range imports {
				if bmcImportAllowed(imp.Import) {
					continue
				}
				t.Errorf("%s/%s:%d imports %q; %s may import only %v of this module",
					tree, filepath.ToSlash(imp.File), imp.Line, imp.Import, tree, bmcSelfContainedTrees)
			}
		})
	}
}

// TestBMCSelfContained_Matcher exercises bmcImportAllowed so a regression
// in the prefix logic cannot silently disable the sweep.
func TestBMCSelfContained_Matcher(t *testing.T) {
	testCases := []struct {
		importPath string
		allowed    bool
	}{
		{platformModule + "pkg/bmc", true},
		{platformModule + "pkg/bmc/smc", true},
		{platformModule + "pkg/bmc/rmcpsim", true},
		{platformModule + "pkg/quirks", true},
		{platformModule + "pkg/memguard", false},
		{platformModule + "pkg/common", false},
		{platformModule + "pkg/bmcx", false},
		{platformModule + "test/integration/bmc/rmcpsim", false},
		{"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/secure", true},
		{"crypto/x509", true},
	}
	for _, tc := range testCases {
		if got := bmcImportAllowed(tc.importPath); got != tc.allowed {
			t.Errorf("bmcImportAllowed(%q) = %v, want %v", tc.importPath, got, tc.allowed)
		}
	}
}
