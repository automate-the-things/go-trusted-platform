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
	"fmt"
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

	// exempt lists the single imports under the prefix that a directory may
	// still hold. TestLayerBoundary_ExemptionsAreInUse fails once one is not
	// needed.
	exempt []exemption
}

// exemption allows one import path in one directory tree. Every other import
// under the rule's prefix stays forbidden there.
type exemption struct {
	// dir is slash-separated and relative to the repository root.
	dir string

	// importPath is the exact import path allowed in dir; packages beneath
	// it are not allowed.
	importPath string
}

// covers reports whether the exemption allows importPath in file, a path
// relative to the repository root.
func (e exemption) covers(file, importPath string) bool {
	return importPath == e.importPath && inDir(file, e.dir)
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
	for _, e := range r.exempt {
		if e.covers(file, importPath) {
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

// errExemptionNotDir and errExemptionUnused are the reasons checkInUse gives
// for a stale exemption whose path exists.
var (
	errExemptionNotDir = errors.New("exempt path is not a directory")
	errExemptionUnused = errors.New("exempt import is not used")
)

// checkInUse returns an error when the exemption is stale: its directory is
// missing under root, or none of imports, as collectImports returns them for
// root, is one the exemption covers.
func (e exemption) checkInUse(root string, imports []ForbiddenImportError) error {
	info, err := os.Stat(filepath.Join(root, filepath.FromSlash(e.dir)))
	if err != nil {
		return fmt.Errorf("exempt directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %s", errExemptionNotDir, e.dir)
	}
	for _, imp := range imports {
		if e.covers(imp.File, imp.Import) {
			return nil
		}
	}
	return fmt.Errorf("%w: no file in %s imports %s", errExemptionUnused, e.dir, e.importPath)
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
		// it. The AVR attestation provider may import the trusted-firmware
		// SDK, and only that, until the go-quicbaas SDK re-exports the
		// device handle it drives.
		name:   "trusted-firmware",
		prefix: "github.com/jeremyhahn/trusted-firmware",
		remedy: "github.com/jeremyhahn/go-quicbaas/sdk/go/...",
		exempt: []exemption{{
			dir:        "pkg/firmware/avr/attestation",
			importPath: "github.com/jeremyhahn/trusted-firmware/sdk/go",
		}},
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

// moduleRoot resolves the module root as ../.. of the working directory,
// which go test sets to the package directory (pkg/arch), and verifies
// go.mod is present.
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

// ruleViolations returns the imports the rule forbids, each with the name and
// the remedy of the rule set. imports is what collectImports returns.
func ruleViolations(rule layerRule, imports []ForbiddenImportError) []ForbiddenImportError {
	var violations []ForbiddenImportError
	for _, imp := range imports {
		if !rule.forbids(imp.File, imp.Import) {
			continue
		}
		imp.Rule = rule.name
		imp.Remedy = rule.remedy
		violations = append(violations, imp)
	}
	return violations
}

// writeImportFile writes a Go file that holds one import at name, a
// slash-separated path under root, and creates its directory.
func writeImportFile(t *testing.T, root, name, importPath string) {
	t.Helper()

	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	src := "package p\n\nimport _ " + strconv.Quote(importPath) + "\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestLayerBoundary_NoForbiddenUpstreamImports asserts that no Go file in the
// module — production or test — imports go-xkms, go-qrdb, go-quicraft,
// go-truststrap, awnumar/memguard, trusted-firmware, or the go-tdx-guest
// quote verification packages (verify and validate) directly, other than the
// imports a rule exempts. The go-quicbaas SDK (including its sdk/go/xkms/*
// re-exports) is the only sanctioned upstream path, and locked memory is
// reached through pkg/memguard.MemoryEnclave, which is itself backed by that
// SDK.
func TestLayerBoundary_NoForbiddenUpstreamImports(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	imports := collectImports(t, root)
	if len(imports) == 0 {
		t.Fatal("no imports collected; the guard is not scanning the module")
	}

	for _, rule := range layerRules {
		t.Run(rule.name, func(t *testing.T) {
			violations := ruleViolations(rule, imports)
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
// exists and still holds the import it is exempt for, so an exemption cannot
// outlive its need.
func TestLayerBoundary_ExemptionsAreInUse(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	imports := collectImports(t, root)

	for _, rule := range layerRules {
		for _, e := range rule.exempt {
			t.Run(rule.name+"/"+e.dir, func(t *testing.T) {
				if err := e.checkInUse(root, imports); err != nil {
					t.Errorf("%v; remove the exemption from rule %q", err, rule.name)
				}
			})
		}
	}
}

// TestLayerBoundary_DetectsStaleExemptions runs the check of
// TestLayerBoundary_ExemptionsAreInUse on small trees, so a check that accepts
// every exemption cannot pass.
func TestLayerBoundary_DetectsStaleExemptions(t *testing.T) {
	const sdk = "github.com/jeremyhahn/trusted-firmware/sdk/go"
	e := exemption{dir: "pkg/device", importPath: sdk}

	testCases := []struct {
		name string
		// files maps a slash-separated path to the one import it holds.
		files map[string]string
		want  error
	}{
		{"in use", map[string]string{"pkg/device/a.go": sdk}, nil},
		{"in use beneath the directory", map[string]string{"pkg/device/sub/a.go": sdk}, nil},
		{"missing directory", map[string]string{"pkg/other/a.go": sdk}, fs.ErrNotExist},
		{"file in place of the directory", map[string]string{"pkg/device": sdk}, errExemptionNotDir},
		{"only unrelated imports", map[string]string{"pkg/device/a.go": "crypto/x509"}, errExemptionUnused},
		{"only another import under the prefix", map[string]string{"pkg/device/a.go": "github.com/jeremyhahn/trusted-firmware/xkms"}, errExemptionUnused},
		{"used only outside the directory", map[string]string{"pkg/device/a.go": "crypto/x509", "pkg/other/a.go": sdk}, errExemptionUnused},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, importPath := range tc.files {
				writeImportFile(t, root, name, importPath)
			}
			if err := e.checkInUse(root, collectImports(t, root)); !errors.Is(err, tc.want) {
				t.Fatalf("checkInUse = %v, want %v", err, tc.want)
			}
		})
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

// TestLayerBoundary_DetectsSyntheticViolations runs the scan and the collector
// of TestLayerBoundary_NoForbiddenUpstreamImports on small trees whose import
// must or must not trip a rule, so a sweep that stops reading files, matching
// imports or reporting violations cannot pass.
func TestLayerBoundary_DetectsSyntheticViolations(t *testing.T) {
	testCases := []struct {
		name       string
		file       string
		importPath string
		// rule names the one rule that forbids the import; empty when the
		// import is allowed.
		rule string
	}{
		{"xkms internal package", "pkg/app/app.go", "github.com/jeremyhahn/go-xkms/pkg/ca", "go-xkms"},
		{"xkms sdk", "pkg/app/app.go", "github.com/jeremyhahn/go-xkms/sdk/go", "go-xkms"},
		{"xkms sdk in a test file", "pkg/app/app_test.go", "github.com/jeremyhahn/go-xkms/sdk/go", "go-xkms"},
		{"qrdb sdk", "pkg/app/app.go", "github.com/jeremyhahn/go-qrdb/sdk/go/secret", "go-qrdb"},
		{"quicraft", "pkg/app/app.go", "github.com/jeremyhahn/go-quicraft/pkg/raft", "go-quicraft"},
		{"truststrap", "pkg/app/app.go", "github.com/jeremyhahn/go-truststrap/pkg/dane", "go-truststrap"},
		{"raw memguard", "pkg/app/app.go", "github.com/awnumar/memguard", "awnumar/memguard"},
		{"trusted-firmware sdk", "pkg/app/app.go", "github.com/jeremyhahn/trusted-firmware/sdk/go", "trusted-firmware"},
		{"trusted-firmware xkms adapter", "pkg/app/app.go", "github.com/jeremyhahn/trusted-firmware/xkms", "trusted-firmware"},
		{"trusted-firmware beside the exempt directory", "pkg/firmware/avr/provider.go", "github.com/jeremyhahn/trusted-firmware/sdk/go", "trusted-firmware"},
		{"trusted-firmware in a directory sharing the exempt name", "pkg/firmware/avr/attestationx/provider.go", "github.com/jeremyhahn/trusted-firmware/sdk/go", "trusted-firmware"},
		{"trusted-firmware in the exempt directory", "pkg/firmware/avr/attestation/provider.go", "github.com/jeremyhahn/trusted-firmware/sdk/go", ""},
		{"trusted-firmware xkms adapter in the exempt directory", "pkg/firmware/avr/attestation/provider.go", "github.com/jeremyhahn/trusted-firmware/xkms", "trusted-firmware"},
		{"package beneath the exempt import", "pkg/firmware/avr/attestation/provider.go", "github.com/jeremyhahn/trusted-firmware/sdk/go/transport", "trusted-firmware"},
		{"xkms in the directory exempt from another rule", "pkg/firmware/avr/attestation/provider.go", "github.com/jeremyhahn/go-xkms/sdk/go", "go-xkms"},
		{"quicbaas trusted-firmware re-export", "pkg/app/app.go", "github.com/jeremyhahn/go-quicbaas/sdk/go/trusted-firmware", ""},
		{"platform enclave", "pkg/app/app.go", "github.com/jeremyhahn/go-trusted-platform/pkg/memguard", ""},
		{"quicbaas xkms re-export", "pkg/app/app.go", "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca", ""},
		{"quicbaas sdk root", "pkg/app/app.go", "github.com/jeremyhahn/go-quicbaas/sdk/go", ""},
		{"platform package", "pkg/app/app.go", "github.com/jeremyhahn/go-trusted-platform/pkg/app", ""},
		{"stdlib", "pkg/app/app.go", "crypto/x509", ""},
		{"td quote verification", "pkg/app/app.go", "github.com/google/go-tdx-guest/verify", "go-tdx-guest/verify"},
		{"td quote validation", "pkg/app/app.go", "github.com/google/go-tdx-guest/validate", "go-tdx-guest/validate"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeImportFile(t, root, tc.file, tc.importPath)
			file := filepath.FromSlash(tc.file)

			// An allowed import must have been read, or an empty scan would
			// pass for it.
			imports := collectImports(t, root)
			if len(imports) != 1 || imports[0].File != file || imports[0].Import != tc.importPath {
				t.Fatalf("collectImports = %+v, want the import of %q in %s", imports, tc.importPath, file)
			}

			var violations []ForbiddenImportError
			for _, rule := range layerRules {
				violations = append(violations, ruleViolations(rule, imports)...)
			}
			if tc.rule == "" {
				if len(violations) != 0 {
					t.Fatalf("import %q in %s: violations %v, want none", tc.importPath, file, violations)
				}
				return
			}
			if len(violations) != 1 {
				t.Fatalf("import %q in %s: violations %v, want one of rule %q", tc.importPath, file, violations, tc.rule)
			}
			if v := violations[0]; v.File != file || v.Import != tc.importPath || v.Rule != tc.rule {
				t.Fatalf("violation = %+v, want file %s, import %q, rule %q", v, file, tc.importPath, tc.rule)
			}
		})
	}
}
