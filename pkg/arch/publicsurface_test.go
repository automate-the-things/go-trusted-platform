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

// publicsurface_test.go: the public-surface list (SPEC row
// public-surface-stability, docs/plans/2993.md slice 1).
//
// docs/public-surface/surfaces.yaml lists every public surface with its
// version, its level (preview or stable), the package that owns it and the
// guard that fails the build on an incompatible change. These tests keep
// that list true:
//
//   - every entry has a version, a level and a listed guard, and a version
//     read from code (a constant, a module path, a proto package) equals the
//     version the list states;
//   - every guard test in the repository (a test whose doc comment carries
//     the line "Public surface guard: <id>") is listed, and every guard the
//     list says is built is such a test;
//   - every format version constant in pkg/ and sdk/go/ is either the version
//     of a listed surface or listed as internal with a reason, so a new
//     public format cannot be added unseen.
package arch_test

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// publicSurfaceListPath is the module-relative path of the list.
const publicSurfaceListPath = "docs/public-surface/surfaces.yaml"

// publicSurfaceGuardMarker opens the doc-comment line that names a guard
// test's guard id.
const publicSurfaceGuardMarker = "Public surface guard:"

// versionRelease is the version of a surface versioned with the platform
// release itself (platformctl's commands and output).
const versionRelease = "release"

// publicSurfaceLevels are the two levels a surface may have.
var publicSurfaceLevels = map[string]bool{"preview": true, "stable": true}

// guardMarkerLine matches one doc-comment line naming a guard id.
var guardMarkerLine = regexp.MustCompile(`^Public surface guard: ([a-z0-9][a-z0-9-]*)\.?$`)

// formatVersionName matches the name of a constant that versions a stored
// or exchanged format: a format word, then anything, then "Version".
var formatVersionName = regexp.MustCompile(`(?i)(manifest|envelope|store|schema|format|config|record|seed|image|layer|file|snapshot|bundle|journal|wire|state|backup|export|archive|header).*version$`)

// formatScanRoots are the module-relative trees whose constants are scanned.
var formatScanRoots = []string{"pkg", "sdk/go"}

type surfaceList struct {
	Frozen   *bool           `yaml:"frozen"`
	Surfaces []surfaceEntry  `yaml:"surfaces"`
	Guards   []guardEntry    `yaml:"guards"`
	Internal []internalEntry `yaml:"internal"`
}

type surfaceEntry struct {
	Name          string `yaml:"name"`
	Description   string `yaml:"description"`
	Version       string `yaml:"version"`
	VersionSource string `yaml:"version_source"`
	Level         string `yaml:"level"`
	Owner         string `yaml:"owner"`
	Guard         string `yaml:"guard"`
}

type guardEntry struct {
	ID     string `yaml:"id"`
	Status string `yaml:"status"`
	Test   string `yaml:"test"`
	Plan   string `yaml:"plan"`
}

type internalEntry struct {
	Symbol string `yaml:"symbol"`
	Reason string `yaml:"reason"`
}

// loadSurfaceList parses the list, refusing an unknown key.
func loadSurfaceList(data []byte) (surfaceList, error) {
	var list surfaceList
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&list); err != nil {
		return surfaceList{}, fmt.Errorf("parse %s: %w", publicSurfaceListPath, err)
	}
	return list, nil
}

func readSurfaceList(t *testing.T, root string) surfaceList {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, publicSurfaceListPath))
	if err != nil {
		t.Fatalf("read the public-surface list: %v", err)
	}
	list, err := loadSurfaceList(data)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// splitSymbol splits "dir.Name" at its last dot.
func splitSymbol(symbol string) (dir, name string, ok bool) {
	i := strings.LastIndex(symbol, ".")
	if i <= 0 || i == len(symbol)-1 {
		return "", "", false
	}
	return symbol[:i], symbol[i+1:], true
}

// isProductionGoFile reports whether name is a hand-written, non-test Go file.
func isProductionGoFile(name string) bool {
	return strings.HasSuffix(name, ".go") &&
		!strings.HasSuffix(name, "_test.go") &&
		!strings.HasSuffix(name, ".pb.go") &&
		!strings.HasPrefix(name, "zz_generated")
}

// constLiterals returns every package-level constant of the production Go
// files directly in dir whose value is a literal, keyed by name, with the
// literal's value (a string unquoted).
// literalOf returns the literal of a constant's value: a literal, or a
// conversion of one (uint8(1)); nil for anything else.
func literalOf(expr ast.Expr) *ast.BasicLit {
	switch v := expr.(type) {
	case *ast.BasicLit:
		return v
	case *ast.CallExpr:
		if len(v.Args) == 1 {
			if lit, ok := v.Args[0].(*ast.BasicLit); ok {
				return lit
			}
		}
	}
	return nil
}

func constLiterals(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read package %s: %w", dir, err)
	}
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !isProductionGoFile(e.Name()) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		src, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		if !bytes.Contains(src, []byte("const")) || !bytes.Contains(src, []byte("ersion")) {
			continue
		}
		file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, ident := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					lit := literalOf(vs.Values[i])
					if lit == nil {
						continue
					}
					value := lit.Value
					if lit.Kind == token.STRING {
						if unq, err := strconv.Unquote(lit.Value); err == nil {
							value = unq
						}
					}
					out[ident.Name] = value
				}
			}
		}
	}
	return out, nil
}

// moduleMajor returns the major version a go.mod's module path allows:
// "vN" for a /vN suffix (N >= 2), "v0" or "v1" otherwise.
func moduleMajor(gomod []byte) ([]string, error) {
	for _, line := range strings.Split(string(gomod), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "module" {
			path := fields[1]
			if m := regexp.MustCompile(`/(v[0-9]+)$`).FindStringSubmatch(path); len(m) > 1 && m[1] != "v0" && m[1] != "v1" {
				return []string{m[1]}, nil
			}
			return []string{"v0", "v1"}, nil
		}
	}
	return nil, fmt.Errorf("no module line")
}

// protoPackageVersion returns the version suffix every .proto in dir shares
// in its package name (package a.b.v1 -> v1).
func protoPackageVersion(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("read proto dir %s: %w", dir, err)
	}
	pkgLine := regexp.MustCompile(`(?m)^package\s+([A-Za-z0-9_.]+)\s*;`)
	version := ""
	seen := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".proto") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return "", fmt.Errorf("read %s: %w", e.Name(), err)
		}
		m := pkgLine.FindSubmatch(src)
		if m == nil {
			return "", fmt.Errorf("%s has no package line", e.Name())
		}
		parts := strings.Split(string(m[1]), ".")
		v := parts[len(parts)-1]
		if !regexp.MustCompile(`^v[0-9]+$`).MatchString(v) {
			return "", fmt.Errorf("%s: package %s has no version suffix", e.Name(), m[1])
		}
		if version != "" && v != version {
			return "", fmt.Errorf("%s: package version %s differs from %s", e.Name(), v, version)
		}
		version = v
		seen++
	}
	if seen == 0 {
		return "", fmt.Errorf("no .proto file in %s", dir)
	}
	return version, nil
}

// checkVersionSource reports a problem when the version read from source
// differs from the stated version, or the source cannot be read.
func checkVersionSource(root string, s surfaceEntry) string {
	kind, arg, ok := strings.Cut(s.VersionSource, ":")
	if !ok || arg == "" {
		return fmt.Sprintf("surface %q: version_source %q is not kind:argument (const:, module: or proto-package:)", s.Name, s.VersionSource)
	}
	switch kind {
	case "const":
		dir, name, ok := splitSymbol(arg)
		if !ok {
			return fmt.Sprintf("surface %q: version_source %q is not const:<dir>.<Name>", s.Name, s.VersionSource)
		}
		consts, err := constLiterals(filepath.Join(root, dir))
		if err != nil {
			return fmt.Sprintf("surface %q: %v", s.Name, err)
		}
		got, found := consts[name]
		if !found {
			return fmt.Sprintf("surface %q: constant %s.%s not found as a literal constant", s.Name, dir, name)
		}
		if got != s.Version {
			return fmt.Sprintf("surface %q: the list says version %q, %s.%s is %q", s.Name, s.Version, dir, name, got)
		}
	case "module":
		gomod, err := os.ReadFile(filepath.Join(root, arg, "go.mod"))
		if err != nil {
			return fmt.Sprintf("surface %q: read %s/go.mod: %v", s.Name, arg, err)
		}
		majors, err := moduleMajor(gomod)
		if err != nil {
			return fmt.Sprintf("surface %q: %s/go.mod: %v", s.Name, arg, err)
		}
		for _, m := range majors {
			if m == s.Version {
				return ""
			}
		}
		return fmt.Sprintf("surface %q: the list says version %q, the module path of %s allows %v", s.Name, s.Version, arg, majors)
	case "proto-package":
		got, err := protoPackageVersion(filepath.Join(root, arg))
		if err != nil {
			return fmt.Sprintf("surface %q: %v", s.Name, err)
		}
		if got != s.Version {
			return fmt.Sprintf("surface %q: the list says version %q, the proto packages of %s are %q", s.Name, s.Version, arg, got)
		}
	default:
		return fmt.Sprintf("surface %q: unknown version_source kind %q (const, module or proto-package)", s.Name, kind)
	}
	return ""
}

// validateSurfaceList returns every way the list breaks its own rules.
func validateSurfaceList(root string, list surfaceList) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if list.Frozen == nil {
		add("the list has no frozen: key (false until the version 1 release-candidate freeze)")
	}
	if len(list.Surfaces) == 0 {
		add("the list has no surfaces")
	}

	guards := map[string]guardEntry{}
	for _, g := range list.Guards {
		switch {
		case g.ID == "":
			add("a guard has no id")
			continue
		case guards[g.ID].ID != "":
			add("guard %q is listed twice", g.ID)
		}
		guards[g.ID] = g
		switch g.Status {
		case "built":
			if _, _, ok := splitSymbol(g.Test); !ok {
				add("guard %q is built but names no test as <dir>.<TestName>", g.ID)
			}
		case "planned":
			if strings.TrimSpace(g.Plan) == "" {
				add("guard %q is planned but names no plan that builds it", g.ID)
			}
		default:
			add("guard %q has status %q (built or planned)", g.ID, g.Status)
		}
	}

	used := map[string]bool{}
	names := map[string]bool{}
	for _, s := range list.Surfaces {
		if s.Name == "" {
			add("a surface has no name")
			continue
		}
		if names[s.Name] {
			add("surface %q is listed twice", s.Name)
		}
		names[s.Name] = true
		if strings.TrimSpace(s.Description) == "" {
			add("surface %q has no description", s.Name)
		}
		if !publicSurfaceLevels[s.Level] {
			add("surface %q has level %q (preview or stable)", s.Name, s.Level)
		}
		if s.Owner == "" {
			add("surface %q names no owner package", s.Name)
		} else if info, err := os.Stat(filepath.Join(root, s.Owner)); err != nil || !info.IsDir() {
			add("surface %q: owner %s is not a directory", s.Name, s.Owner)
		}
		switch {
		case s.Guard == "":
			add("surface %q names no guard", s.Name)
		case guards[s.Guard].ID == "":
			add("surface %q names guard %q, which is not in the guards list", s.Name, s.Guard)
		default:
			used[s.Guard] = true
		}
		switch {
		case s.Version == "":
			add("surface %q has no version", s.Name)
		case s.Version == versionRelease:
			if s.VersionSource != "" {
				add("surface %q is versioned with the release and also names version_source %q", s.Name, s.VersionSource)
			}
		case s.VersionSource == "":
			add("surface %q has version %q but no version_source to read it from", s.Name, s.Version)
		default:
			if p := checkVersionSource(root, s); p != "" {
				problems = append(problems, p)
			}
		}
	}
	for _, g := range list.Guards {
		if g.ID != "" && !used[g.ID] {
			add("guard %q guards no listed surface", g.ID)
		}
	}

	for _, in := range list.Internal {
		dir, name, ok := splitSymbol(in.Symbol)
		if !ok {
			add("internal entry %q is not <dir>.<Name>", in.Symbol)
			continue
		}
		if strings.TrimSpace(in.Reason) == "" {
			add("internal entry %s gives no reason", in.Symbol)
		}
		consts, err := constLiterals(filepath.Join(root, dir))
		if err != nil {
			add("internal entry %s: %v", in.Symbol, err)
			continue
		}
		if _, found := consts[name]; !found {
			add("internal entry %s names no literal constant: remove it", in.Symbol)
		}
	}
	return problems
}

// skipDir reports the directories a repository walk never enters.
func skipDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", "testdata", ".cache":
		return true
	}
	return false
}

// findGuardMarkers returns, per guard id, the tests ("dir.TestName") whose
// doc comment names it, and a problem for each marker line that is not in a
// test function's doc comment.
func findGuardMarkers(root string) (map[string][]string, []string, error) {
	markers := map[string][]string{}
	var problems []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		if !bytes.Contains(src, []byte(publicSurfaceGuardMarker)) {
			return nil
		}
		file, err := parser.ParseFile(fset, path, src, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return fmt.Errorf("relative path of %s: %w", path, err)
		}
		rel = filepath.ToSlash(rel)
		attached := map[*ast.CommentGroup]bool{}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Doc == nil || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			for _, line := range strings.Split(fn.Doc.Text(), "\n") {
				if m := guardMarkerLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
					markers[m[1]] = append(markers[m[1]], rel+"."+fn.Name.Name)
					attached[fn.Doc] = true
				}
			}
		}
		for _, cg := range file.Comments {
			if attached[cg] {
				continue
			}
			for _, line := range strings.Split(cg.Text(), "\n") {
				if guardMarkerLine.MatchString(strings.TrimSpace(line)) {
					problems = append(problems, fmt.Sprintf("%s: %q is not in a test function's doc comment", fset.Position(cg.Pos()), strings.TrimSpace(line)))
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("walk %s for guard markers: %w", root, err)
	}
	return markers, problems, nil
}

// checkGuardsListed compares the guard markers found in the tests with the
// list's guards, both ways.
func checkGuardsListed(list surfaceList, markers map[string][]string) []string {
	var problems []string
	listed := map[string]guardEntry{}
	for _, g := range list.Guards {
		listed[g.ID] = g
	}
	ids := make([]string, 0, len(markers))
	for id := range markers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		tests := markers[id]
		g, ok := listed[id]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("guard %q (%s) is not in %s", id, strings.Join(tests, ", "), publicSurfaceListPath))
		case len(tests) > 1:
			problems = append(problems, fmt.Sprintf("guard %q is named by more than one test: %s", id, strings.Join(tests, ", ")))
		case g.Status != "built":
			problems = append(problems, fmt.Sprintf("guard %q is built (%s) but the list says %q", id, tests[0], g.Status))
		case g.Test != tests[0]:
			problems = append(problems, fmt.Sprintf("guard %q: the list names test %s, the marker is on %s", id, g.Test, tests[0]))
		}
	}
	for _, g := range list.Guards {
		if g.Status == "built" && len(markers[g.ID]) == 0 {
			problems = append(problems, fmt.Sprintf("guard %q is listed as built, but no test's doc comment carries the line %q", g.ID, publicSurfaceGuardMarker+" "+g.ID))
		}
	}
	return problems
}

// findFormatVersionConsts returns "dir.Name" for each format version
// constant in the production Go files under the scan roots.
func findFormatVersionConsts(root string, scanRoots []string) ([]string, error) {
	var found []string
	for _, scan := range scanRoots {
		base := filepath.Join(root, scan)
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() {
				return nil
			}
			if path != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			consts, err := constLiterals(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return fmt.Errorf("relative path of %s: %w", path, err)
			}
			for name := range consts {
				if formatVersionName.MatchString(name) {
					found = append(found, filepath.ToSlash(rel)+"."+name)
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("scan %s for format versions: %w", scan, err)
		}
	}
	sort.Strings(found)
	return found, nil
}

// checkFormatsListed reports each format version constant that is neither
// the version_source of a listed surface nor an internal entry.
func checkFormatsListed(list surfaceList, found []string) []string {
	known := map[string]bool{}
	for _, s := range list.Surfaces {
		if sym, ok := strings.CutPrefix(s.VersionSource, "const:"); ok {
			known[sym] = true
		}
	}
	for _, in := range list.Internal {
		known[in.Symbol] = true
	}
	var problems []string
	for _, sym := range found {
		if !known[sym] {
			problems = append(problems, fmt.Sprintf("format version %s is not in %s: list its surface (version_source: const:%s) or add it under internal: with the reason it never leaves one release", sym, publicSurfaceListPath, sym))
		}
	}
	return problems
}

func reportProblems(t *testing.T, problems []string) {
	t.Helper()
	for _, p := range problems {
		t.Error(p)
	}
	if len(problems) > 0 {
		t.Logf("see docs/public-surface/README.md for how a surface or guard is listed")
	}
}

func TestPublicSurface_EveryEntryHasVersionLevelGuard(t *testing.T) {
	root := moduleRoot(t)
	list := readSurfaceList(t, root)
	reportProblems(t, validateSurfaceList(root, list))
}

func TestPublicSurface_EveryGuardIsListed(t *testing.T) {
	root := moduleRoot(t)
	list := readSurfaceList(t, root)
	markers, problems, err := findGuardMarkers(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(markers) == 0 {
		t.Fatal("no guard marker found in the repository: the walk is broken")
	}
	reportProblems(t, append(problems, checkGuardsListed(list, markers)...))
}

func TestPublicSurface_VersionedFormatsAreListed(t *testing.T) {
	root := moduleRoot(t)
	list := readSurfaceList(t, root)
	found, err := findFormatVersionConsts(root, formatScanRoots)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) == 0 {
		t.Fatal("no format version constant found under pkg/ and sdk/go/: the scan is broken")
	}
	reportProblems(t, checkFormatsListed(list, found))
}

// writeFixture writes files (module-relative path -> content) under a new
// temporary root and returns it.
func writeFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// fixtureTree is a small repository with one surface of each version kind
// and one built guard.
func fixtureTree(t *testing.T) string {
	t.Helper()
	return writeFixture(t, map[string]string{
		"pkg/store/store.go":      "package store\n\nconst blobStoreVersion = 3\n",
		"pkg/store/store_test.go": "package store\n\nimport \"testing\"\n\n// TestBlob_Golden guards the store.\n//\n// Public surface guard: blob-golden.\nfunc TestBlob_Golden(t *testing.T) {}\n",
		"pkg/cache/cache.go":      "package cache\n\nconst cacheFileVersion = \"1.0\"\n",
		"sdk/go/go.mod":           "module example.com/x/sdk/go\n\ngo 1.22\n",
		"proto/a.proto":           "syntax = \"proto3\";\npackage x.v1;\n",
		"proto/b.proto":           "syntax = \"proto3\";\npackage x.v1;\n",
	})
}

func fixtureList() surfaceList {
	frozen := false
	return surfaceList{
		Frozen: &frozen,
		Surfaces: []surfaceEntry{
			{Name: "blob-store", Description: "d", Version: "3", VersionSource: "const:pkg/store.blobStoreVersion", Level: "stable", Owner: "pkg/store", Guard: "blob-golden"},
			{Name: "sdk", Description: "d", Version: "v0", VersionSource: "module:sdk/go", Level: "stable", Owner: "sdk/go", Guard: "later"},
			{Name: "api", Description: "d", Version: "v1", VersionSource: "proto-package:proto", Level: "preview", Owner: "proto", Guard: "later"},
			{Name: "cli", Description: "d", Version: versionRelease, Level: "stable", Owner: "pkg/store", Guard: "later"},
		},
		Guards: []guardEntry{
			{ID: "blob-golden", Status: "built", Test: "pkg/store.TestBlob_Golden"},
			{ID: "later", Status: "planned", Plan: "slice 9"},
		},
		Internal: []internalEntry{{Symbol: "pkg/cache.cacheFileVersion", Reason: "rebuilt on start"}},
	}
}

func requireProblem(t *testing.T, problems []string, want string) {
	t.Helper()
	for _, p := range problems {
		if strings.Contains(p, want) {
			return
		}
	}
	t.Fatalf("want a problem containing %q, got %q", want, problems)
}

func TestPublicSurface_FixtureListIsClean(t *testing.T) {
	root := fixtureTree(t)
	list := fixtureList()
	if p := validateSurfaceList(root, list); len(p) != 0 {
		t.Fatalf("clean fixture: %q", p)
	}
	markers, p, err := findGuardMarkers(root)
	if err != nil {
		t.Fatal(err)
	}
	if p = append(p, checkGuardsListed(list, markers)...); len(p) != 0 {
		t.Fatalf("clean fixture guards: %q", p)
	}
	found, err := findFormatVersionConsts(root, []string{"pkg", "sdk/go"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"pkg/cache.cacheFileVersion", "pkg/store.blobStoreVersion"}; strings.Join(found, ",") != strings.Join(want, ",") {
		t.Fatalf("found %v, want %v", found, want)
	}
	if p := checkFormatsListed(list, found); len(p) != 0 {
		t.Fatalf("clean fixture formats: %q", p)
	}
}

func TestPublicSurface_EntryRefusals(t *testing.T) {
	root := fixtureTree(t)
	cases := []struct {
		name   string
		mutate func(l *surfaceList)
		want   string
	}{
		{"no frozen key", func(l *surfaceList) { l.Frozen = nil }, "no frozen: key"},
		{"no surfaces", func(l *surfaceList) { l.Surfaces = nil }, "has no surfaces"},
		{"no guard", func(l *surfaceList) { l.Surfaces[0].Guard = "" }, "names no guard"},
		{"unlisted guard", func(l *surfaceList) { l.Surfaces[0].Guard = "nope" }, "not in the guards list"},
		{"no version", func(l *surfaceList) { l.Surfaces[0].Version = "" }, "has no version"},
		{"bad level", func(l *surfaceList) { l.Surfaces[0].Level = "beta" }, "level \"beta\""},
		{"no level", func(l *surfaceList) { l.Surfaces[0].Level = "" }, "level \"\""},
		{"no description", func(l *surfaceList) { l.Surfaces[0].Description = "" }, "no description"},
		{"missing owner", func(l *surfaceList) { l.Surfaces[0].Owner = "pkg/gone" }, "not a directory"},
		{"duplicate name", func(l *surfaceList) { l.Surfaces[1].Name = "blob-store" }, "listed twice"},
		{"const version differs", func(l *surfaceList) { l.Surfaces[0].Version = "2" }, "is \"3\""},
		{"const missing", func(l *surfaceList) { l.Surfaces[0].VersionSource = "const:pkg/store.goneVersion" }, "not found"},
		{"no source", func(l *surfaceList) { l.Surfaces[0].VersionSource = "" }, "no version_source"},
		{"unknown source kind", func(l *surfaceList) { l.Surfaces[0].VersionSource = "env:X" }, "unknown version_source kind"},
		{"module major differs", func(l *surfaceList) { l.Surfaces[1].Version = "v2" }, "allows [v0 v1]"},
		{"proto version differs", func(l *surfaceList) { l.Surfaces[2].Version = "v2" }, "are \"v1\""},
		{"release with source", func(l *surfaceList) { l.Surfaces[3].VersionSource = "module:sdk/go" }, "versioned with the release"},
		{"planned guard without plan", func(l *surfaceList) { l.Guards[1].Plan = "" }, "names no plan"},
		{"built guard without test", func(l *surfaceList) { l.Guards[0].Test = "" }, "names no test"},
		{"unknown guard status", func(l *surfaceList) { l.Guards[1].Status = "maybe" }, "status \"maybe\""},
		{"unused guard", func(l *surfaceList) {
			l.Guards = append(l.Guards, guardEntry{ID: "spare", Status: "planned", Plan: "p"})
		}, "guards no listed surface"},
		{"internal without reason", func(l *surfaceList) { l.Internal[0].Reason = "" }, "gives no reason"},
		{"stale internal", func(l *surfaceList) { l.Internal[0].Symbol = "pkg/cache.goneVersion" }, "names no literal constant"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			list := fixtureList()
			tc.mutate(&list)
			requireProblem(t, validateSurfaceList(root, list), tc.want)
		})
	}
}

func TestPublicSurface_GuardRefusals(t *testing.T) {
	t.Run("marker not listed", func(t *testing.T) {
		list := fixtureList()
		list.Guards[0].ID = "renamed"
		root := fixtureTree(t)
		markers, _, err := findGuardMarkers(root)
		if err != nil {
			t.Fatal(err)
		}
		p := checkGuardsListed(list, markers)
		requireProblem(t, p, "guard \"blob-golden\" (pkg/store.TestBlob_Golden) is not in")
		requireProblem(t, p, "guard \"renamed\" is listed as built, but no test")
	})
	t.Run("listed as planned but built", func(t *testing.T) {
		list := fixtureList()
		list.Guards[0] = guardEntry{ID: "blob-golden", Status: "planned", Plan: "p"}
		markers, _, err := findGuardMarkers(fixtureTree(t))
		if err != nil {
			t.Fatal(err)
		}
		requireProblem(t, checkGuardsListed(list, markers), "but the list says \"planned\"")
	})
	t.Run("wrong test named", func(t *testing.T) {
		list := fixtureList()
		list.Guards[0].Test = "pkg/store.TestOther"
		markers, _, err := findGuardMarkers(fixtureTree(t))
		if err != nil {
			t.Fatal(err)
		}
		requireProblem(t, checkGuardsListed(list, markers), "the marker is on pkg/store.TestBlob_Golden")
	})
	t.Run("two tests name one guard", func(t *testing.T) {
		root := writeFixture(t, map[string]string{
			"a/a_test.go": "package a\n\nimport \"testing\"\n\n// Public surface guard: g.\nfunc TestA(t *testing.T) {}\n",
			"b/b_test.go": "package b\n\nimport \"testing\"\n\n// Public surface guard: g.\nfunc TestB(t *testing.T) {}\n",
		})
		markers, _, err := findGuardMarkers(root)
		if err != nil {
			t.Fatal(err)
		}
		list := surfaceList{Guards: []guardEntry{{ID: "g", Status: "built", Test: "a.TestA"}}}
		requireProblem(t, checkGuardsListed(list, markers), "more than one test")
	})
	t.Run("marker outside a test doc comment", func(t *testing.T) {
		root := writeFixture(t, map[string]string{
			"a/a_test.go": "package a\n\nimport \"testing\"\n\n// Public surface guard: g.\nvar x = 1\n\nfunc TestA(t *testing.T) {}\n",
		})
		markers, problems, err := findGuardMarkers(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(markers) != 0 {
			t.Fatalf("a marker on a var was taken as a guard: %v", markers)
		}
		requireProblem(t, problems, "is not in a test function's doc comment")
	})
}

func TestPublicSurface_FormatRefusals(t *testing.T) {
	root := fixtureTree(t)
	found, err := findFormatVersionConsts(root, []string{"pkg"})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("unlisted format", func(t *testing.T) {
		list := fixtureList()
		list.Internal = nil
		requireProblem(t, checkFormatsListed(list, found), "format version pkg/cache.cacheFileVersion is not in")
	})
	t.Run("planted format in a new package", func(t *testing.T) {
		planted := writeFixture(t, map[string]string{
			"pkg/seed/seed.go":      "package seed\n\nconst (\n\tSeedFormatVersion uint8 = 1\n\tunrelatedVersion = 4\n)\n\nconst imageLayerVersion = uint16(2)\n",
			"pkg/seed/seed_test.go": "package seed\n\nconst testRecordVersion = 9\n",
			"pkg/seed/x.pb.go":      "package seed\n\nconst wireVersion = 2\n",
		})
		got, err := findFormatVersionConsts(planted, []string{"pkg"})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(got, ",") != "pkg/seed.SeedFormatVersion,pkg/seed.imageLayerVersion" {
			t.Fatalf("found %v, want pkg/seed.SeedFormatVersion and pkg/seed.imageLayerVersion", got)
		}
		requireProblem(t, checkFormatsListed(fixtureList(), got), "pkg/seed.SeedFormatVersion is not in")
	})
	t.Run("unknown list key", func(t *testing.T) {
		if _, err := loadSurfaceList([]byte("frozen: false\nsurfaces: []\nguardz: []\n")); err == nil {
			t.Fatal("an unknown key in the list was accepted")
		}
	})
}
