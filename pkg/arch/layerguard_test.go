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

// Package arch — layer-boundary guard tests.
//
// go-trusted-platform is Layer 5 of the trusted-computing stack and is a
// pure consumer of the go-quicbaas SDK (Layer 4). Every crypto, key, auth,
// ceremony, and trust-bootstrap capability is reached through
// github.com/jeremyhahn/go-quicbaas/sdk/go/... — including the
// sdk/go/xkms/* type-alias re-exports of the go-xkms surface.
//
// The same rule governs protected memory: locked, zeroized regions are
// allocated by the stack through sdk/go/xkms/secure, so no file in this
// module imports awnumar/memguard directly — pkg/memguard.MemoryEnclave is
// the platform-side API and it holds an SDK secure.Buffer.
//
// It governs TD quotes too: go-xkms appraises them and the platform asks for
// the appraisal through the SDK, so no file in this module imports the
// verify or validate package of google/go-tdx-guest.
//
// The layer boundary cannot be expressed in the type system, so this guard
// walks every .go file in the module (production AND _test.go) and fails
// with a file:line listing when a forbidden upstream module is imported
// directly. Parsing is import-only, so the sweep costs milliseconds and
// never builds a package.
//
// When the SDK is missing a symbol, add the alias to the appropriate
// go-quicbaas/sdk/go/xkms package upstream — never bypass this guard.
package arch_test

import (
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// ForbiddenImportError reports a single layer-boundary violation: a Go file
// in this module importing a module the platform is not allowed to reach
// directly.
type ForbiddenImportError struct {
	// File is the module-relative path of the offending file.
	File string

	// Line is the 1-based line of the import spec.
	Line int

	// Import is the offending import path.
	Import string

	// Rule is the name of the guard rule that matched.
	Rule string

	// Remedy states the sanctioned SDK path to use instead.
	Remedy string
}

// Error implements the error interface.
func (e ForbiddenImportError) Error() string {
	return e.File + ":" + strconv.Itoa(e.Line) + ": " + e.Rule +
		" imports " + strconv.Quote(e.Import) + "; use " + e.Remedy
}

// layerRule declares one forbidden module prefix and the SDK path that
// replaces it.
type layerRule struct {
	// name identifies the rule in failure output.
	name string

	// prefix is the module path prefix that may not be imported.
	prefix string

	// remedy is the sanctioned replacement, quoted in failure output.
	remedy string

	// exempt lists the directories, slash-separated and relative to the
	// repository root, whose files may still import the prefix.
	// TestLayerBoundary_ExemptionsAreInUse fails once one is not needed.
	exempt []string
}

// matches reports whether importPath lies under the rule's prefix and
// outside the sanctioned SDK path.
func (r layerRule) matches(importPath string) bool {
	return !strings.HasPrefix(importPath, allowedPrefix) &&
		strings.HasPrefix(importPath, r.prefix)
}

// forbids reports whether the rule refuses importPath in file, a path
// relative to the repository root.
func (r layerRule) forbids(file, importPath string) bool {
	if !r.matches(importPath) {
		return false
	}
	for _, dir := range r.exempt {
		if inDir(file, dir) {
			return false
		}
	}
	return true
}

// inDir reports whether file lies in dir or beneath it. Both are relative to
// the repository root; dir is slash-separated.
func inDir(file, dir string) bool {
	return strings.HasPrefix(filepath.ToSlash(file), dir+"/")
}

// layerRules is the authoritative list of upstream modules the platform may
// not import directly. See CLAUDE.md §"SDK Consumption Invariant" and
// docs/02-dependency-graph.md in the architecture repo.
var layerRules = []layerRule{
	{
		name:   "go-xkms",
		prefix: "github.com/jeremyhahn/go-xkms",
		remedy: "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/...",
	},
	{
		// A TD quote is appraised by go-xkms, reached through the SDK. The
		// platform never verifies one itself.
		name:   "go-tdx-guest/verify",
		prefix: "github.com/google/go-tdx-guest/verify",
		remedy: "github.com/jeremyhahn/go-quicbaas/sdk/go/... (evidence appraisal)",
	},
	{
		name:   "go-tdx-guest/validate",
		prefix: "github.com/google/go-tdx-guest/validate",
		remedy: "github.com/jeremyhahn/go-quicbaas/sdk/go/... (evidence appraisal)",
	},
	{
		name:   "go-qrdb",
		prefix: "github.com/jeremyhahn/go-qrdb",
		remedy: "github.com/jeremyhahn/go-quicbaas/sdk/go/... (e.g. sdk/go/secret)",
	},
	{
		name:   "go-quicraft",
		prefix: "github.com/jeremyhahn/go-quicraft",
		remedy: "github.com/jeremyhahn/go-quicbaas/sdk/go/...",
	},
	{
		name:   "go-truststrap",
		prefix: "github.com/jeremyhahn/go-truststrap",
		remedy: "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/trust/...",
	},
	{
		// Locked memory is allocated by the stack, not by the platform.
		// pkg/memguard is the platform's MemoryEnclave API and it holds a
		// secure.Buffer from the SDK re-export; nothing in this module
		// reaches the underlying library directly.
		name:   "awnumar/memguard",
		prefix: "github.com/awnumar/memguard",
		remedy: "github.com/jeremyhahn/go-trusted-platform/pkg/memguard (MemoryEnclave), backed by github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/secure",
	},
	{
		// Devices are reached through the go-quicbaas SDK, which also
		// composes the xkms device adapter; this module never blank-imports
		// it. The AVR attestation provider is exempt until the SDK
		// re-exports the device handle it drives.
		name:   "trusted-firmware",
		prefix: "github.com/jeremyhahn/trusted-firmware",
		remedy: "github.com/jeremyhahn/go-quicbaas/sdk/go/...",
		exempt: []string{"pkg/firmware/avr/attestation"},
	},
}

// allowedPrefix is the single sanctioned upstream path. Any import beneath
// it is legal even when the alias chain resolves into a forbidden module.
const allowedPrefix = "github.com/jeremyhahn/go-quicbaas/"

// skipDirs are directories excluded from the sweep: VCS metadata, vendored
// third-party code, and JavaScript dependency trees.
var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
}

// moduleRoot resolves the module root from this file's location
// (pkg/arch/layerguard_test.go) and verifies go.mod is present.
func moduleRoot(t *testing.T) string {
	t.Helper()

	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root %s has no go.mod: %v", root, err)
	}
	return root
}

// collectImports parses every .go file under root (imports only) and returns
// the module-relative file path, line, and import path of each import spec.
func collectImports(t *testing.T, root string) []ForbiddenImportError {
	t.Helper()

	fset := token.NewFileSet()
	var imports []ForbiddenImportError

	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// A directory this user cannot open holds nothing this module
			// compiles, so it cannot hide an import. The devcontainer TPM
			// suite's platformd leaves a root-owned tpm2-keys/ under the
			// checkout (gitignored; go-xkms's node barrier derives it from
			// an empty storage path); without this the guard failed on
			// every checkout that had run that suite.
			if d != nil && d.IsDir() && errors.Is(err, fs.ErrPermission) {
				t.Logf("skipping unreadable directory %s: %v", path, err)
				return filepath.SkipDir
			}
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}

		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			// A file that does not parse cannot import anything; report it
			// so a syntax error never silently hides a violation.
			t.Errorf("parse %s: %v", path, err)
			return nil
		}

		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		for _, spec := range file.Imports {
			value, unquoteErr := strconv.Unquote(spec.Path.Value)
			if unquoteErr != nil {
				continue
			}
			imports = append(imports, ForbiddenImportError{
				File:   rel,
				Line:   fset.Position(spec.Path.Pos()).Line,
				Import: value,
			})
		}
		return nil
	})
	if walkErr != nil {
		t.Fatalf("walk %s: %v", root, walkErr)
	}
	return imports
}

// TestLayerBoundary_NoForbiddenUpstreamImports asserts that no Go file in the
// module — production or test — imports go-xkms, go-qrdb, go-quicraft,
// go-truststrap, awnumar/memguard, trusted-firmware, or the go-tdx-guest
// quote verification packages (verify and validate) directly, outside the
// directories a rule exempts. The go-quicbaas SDK (including its
// sdk/go/xkms/* re-exports) is the only sanctioned upstream path, and locked
// memory is reached through pkg/memguard.MemoryEnclave, which is itself
// backed by that SDK.
func TestLayerBoundary_NoForbiddenUpstreamImports(t *testing.T) {
	root := moduleRoot(t)
	imports := collectImports(t, root)
	if len(imports) == 0 {
		t.Fatal("no imports collected; the guard is not scanning the module")
	}

	for _, rule := range layerRules {
		t.Run(rule.name, func(t *testing.T) {
			var violations []ForbiddenImportError
			for _, imp := range imports {
				if !rule.forbids(imp.File, imp.Import) {
					continue
				}
				imp.Rule = rule.name
				imp.Remedy = rule.remedy
				violations = append(violations, imp)
			}
			if len(violations) == 0 {
				return
			}
			t.Errorf("%d forbidden %s import(s) found:", len(violations), rule.name)
			for _, v := range violations {
				t.Errorf("  %v", v)
			}
		})
	}
}

// TestLayerBoundary_ExemptionsAreInUse asserts that every exempt directory
// exists and still holds an import under its rule's prefix, so an exemption
// cannot outlive its need.
func TestLayerBoundary_ExemptionsAreInUse(t *testing.T) {
	root := moduleRoot(t)
	imports := collectImports(t, root)

	for _, rule := range layerRules {
		for _, dir := range rule.exempt {
			t.Run(rule.name+"/"+dir, func(t *testing.T) {
				info, err := os.Stat(filepath.Join(root, filepath.FromSlash(dir)))
				if err != nil {
					t.Fatalf("exempt directory of rule %q: %v", rule.name, err)
				}
				if !info.IsDir() {
					t.Fatalf("exemption %q of rule %q is not a directory", dir, rule.name)
				}
				for _, imp := range imports {
					if inDir(imp.File, dir) && rule.matches(imp.Import) {
						return
					}
				}
				t.Errorf("no file in %s imports %s; remove the exemption from rule %q",
					dir, rule.prefix, rule.name)
			})
		}
	}
}

// TestLayerBoundary_RulesAreWellFormed guards the guard: every rule must
// carry a name, a module prefix, and a remedy, and no rule may forbid the
// sanctioned go-quicbaas path.
func TestLayerBoundary_RulesAreWellFormed(t *testing.T) {
	seen := make(map[string]bool, len(layerRules))
	for _, rule := range layerRules {
		t.Run(rule.name, func(t *testing.T) {
			if rule.name == "" || rule.prefix == "" || rule.remedy == "" {
				t.Fatalf("incomplete rule: %+v", rule)
			}
			if strings.HasPrefix(allowedPrefix, rule.prefix) {
				t.Fatalf("rule %q forbids the sanctioned SDK path %q", rule.name, allowedPrefix)
			}
			if seen[rule.prefix] {
				t.Fatalf("duplicate rule prefix %q", rule.prefix)
			}
			seen[rule.prefix] = true
		})
	}
}

// TestLayerBoundary_DetectsSyntheticViolations exercises the matcher itself
// with inputs that must and must not trip each rule, so a regression in the
// prefix/allow-list logic cannot silently disable the sweep.
func TestLayerBoundary_DetectsSyntheticViolations(t *testing.T) {
	testCases := []struct {
		name       string
		file       string
		importPath string
		forbidden  bool
	}{
		{"xkms internal package", "pkg/app/app.go", "github.com/jeremyhahn/go-xkms/pkg/ca", true},
		{"xkms sdk", "pkg/app/app.go", "github.com/jeremyhahn/go-xkms/sdk/go", true},
		{"qrdb sdk", "pkg/app/app.go", "github.com/jeremyhahn/go-qrdb/sdk/go/secret", true},
		{"quicraft", "pkg/app/app.go", "github.com/jeremyhahn/go-quicraft/pkg/raft", true},
		{"truststrap", "pkg/app/app.go", "github.com/jeremyhahn/go-truststrap/pkg/dane", true},
		{"raw memguard", "pkg/app/app.go", "github.com/awnumar/memguard", true},
		{"trusted-firmware sdk", "pkg/app/app.go", "github.com/jeremyhahn/trusted-firmware/sdk/go", true},
		{"trusted-firmware xkms adapter", "pkg/app/app.go", "github.com/jeremyhahn/trusted-firmware/xkms", true},
		{"trusted-firmware beside the exempt directory", "pkg/firmware/avr/provider.go", "github.com/jeremyhahn/trusted-firmware/sdk/go", true},
		{"trusted-firmware in a directory sharing the exempt name", "pkg/firmware/avr/attestationx/provider.go", "github.com/jeremyhahn/trusted-firmware/sdk/go", true},
		{"trusted-firmware in the exempt directory", "pkg/firmware/avr/attestation/provider.go", "github.com/jeremyhahn/trusted-firmware/sdk/go", false},
		{"xkms in the directory exempt from another rule", "pkg/firmware/avr/attestation/provider.go", "github.com/jeremyhahn/go-xkms/sdk/go", true},
		{"quicbaas trusted-firmware re-export", "pkg/app/app.go", "github.com/jeremyhahn/go-quicbaas/sdk/go/trusted-firmware", false},
		{"platform enclave", "pkg/app/app.go", "github.com/jeremyhahn/go-trusted-platform/pkg/memguard", false},
		{"quicbaas xkms re-export", "pkg/app/app.go", "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca", false},
		{"quicbaas sdk root", "pkg/app/app.go", "github.com/jeremyhahn/go-quicbaas/sdk/go", false},
		{"platform package", "pkg/app/app.go", "github.com/jeremyhahn/go-trusted-platform/pkg/app", false},
		{"stdlib", "pkg/app/app.go", "crypto/x509", false},
		{"td quote verification", "pkg/app/app.go", "github.com/google/go-tdx-guest/verify", true},
		{"td quote validation", "pkg/app/app.go", "github.com/google/go-tdx-guest/validate", true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var matched bool
			for _, rule := range layerRules {
				if rule.forbids(tc.file, tc.importPath) {
					matched = true
				}
			}
			if matched != tc.forbidden {
				t.Fatalf("import %q: forbidden=%v, want %v", tc.importPath, matched, tc.forbidden)
			}
		})
	}
}
