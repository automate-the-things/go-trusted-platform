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

package apisurface

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/printer"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

var update = flag.Bool("update", false, "rewrite testdata/exported_api.golden from the sdk/go source (make update-public-surface)")

const (
	// moduleRoot is the sdk/go module root, seen from this package.
	moduleRoot = "../.."
	// moduleKeyRoot is the module root's path in the repository, which the
	// golden file names each package by.
	moduleKeyRoot = "sdk/go"
	// goldenPath is the reviewed API of the tree.
	goldenPath = "testdata/exported_api.golden"
	// releasedPath is the API of the last release, which the freeze compares
	// with. It exists from the version 1 release candidate on.
	releasedPath = "testdata/exported_api.released.golden"
	// surfaceListPath is the list of public surfaces, seen from this package.
	surfaceListPath = "../../../../docs/public-surface/surfaces.yaml"
	// surfaceName is this module's entry in the list.
	surfaceName = "sdk-go"
	// generatedDir holds the code generated from the protos, whose surface
	// is the grpc-api entry and its proto-breaking guard.
	generatedDir = "gen"
)

const goldenHeader = `# The exported API of the sdk/go module (docs/public-surface/surfaces.yaml,
# surface sdk-go, guard sdk-api-diff): one line per exported name,
# "<package path in the repository>.<name> <kind> <signature>". Written by
# make update-public-surface; never edit it by hand. A change of this file is
# a change of the SDK's public API: review it.
`

// entry is one exported name: Key names it, Sig gives its kind and signature.
type entry struct {
	Key string
	Sig string
}

func (e entry) String() string { return e.Key + " " + e.Sig }

// surfaceState is what the list of public surfaces says about this module.
type surfaceState struct {
	Frozen bool
	Level  string
}

// shippedBuild is the build a file without a //go:build line is selected
// for: linux/amd64, the platform the SDK ships for, whatever the host. A
// file with a //go:build line is always read, and its names carry the
// constraint, so the golden file does not depend on the tags go test runs
// under.
func shippedBuild() build.Context {
	bctx := build.Default
	bctx.GOOS = "linux"
	bctx.GOARCH = "amd64"
	bctx.BuildTags = nil
	return bctx
}

// skipDir reports whether the walk leaves a directory out: what Go ignores,
// what cannot be imported from outside the module, and the generated code.
func skipDir(rel, name string) bool {
	if strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") {
		return true
	}
	switch name {
	case "testdata", "vendor", "internal":
		return true
	}
	return rel == generatedDir
}

// readModulePath returns the module path of a go.mod file.
func readModulePath(gomod string) (string, error) {
	src, err := os.ReadFile(gomod)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", gomod, err)
	}
	for _, line := range strings.Split(string(src), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`), nil
		}
	}
	return "", fmt.Errorf("%s has no module line", gomod)
}

// exportedAPI lists the exported names of every importable package of the
// module at root, sorted by key. A key names its package by keyRoot, the
// module root's path in the repository, and the package's path below it:
// shorter than the import path, and as unique.
func exportedAPI(root, keyRoot string) ([]entry, error) {
	if _, err := readModulePath(filepath.Join(root, "go.mod")); err != nil {
		return nil, err
	}
	bctx := shippedBuild()
	var entries []entry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return fmt.Errorf("relative path of %s: %w", p, err)
		}
		rel = filepath.ToSlash(rel)
		pkgPath := keyRoot
		if rel != "." {
			if skipDir(rel, d.Name()) {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
				// A nested module has its own API.
				return filepath.SkipDir
			}
			pkgPath += "/" + rel
		}
		pkg, err := packageAPI(bctx, p, pkgPath)
		if err != nil {
			return err
		}
		entries = append(entries, pkg...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", root, err)
	}
	sortEntries(entries)
	for i := 1; i < len(entries); i++ {
		if entries[i].Key == entries[i-1].Key {
			return nil, fmt.Errorf("two exported names have the key %s: %q and %q", entries[i].Key, entries[i-1].Sig, entries[i].Sig)
		}
	}
	return entries, nil
}

// packageAPI lists the exported names of the package in dir. A command
// (package main) has none.
func packageAPI(bctx build.Context, dir, importPath string) ([]entry, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	fset := token.NewFileSet()
	var out []entry
	for _, f := range files {
		name := f.Name()
		if f.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") ||
			strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") {
			continue
		}
		path := filepath.Join(dir, name)
		src, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		file, err := parser.ParseFile(fset, path, src, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		if file.Name.Name == "main" {
			return nil, nil
		}
		tag, err := buildConstraint(file)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if tag == "" {
			ok, err := bctx.MatchFile(dir, name)
			if err != nil {
				return nil, fmt.Errorf("match %s: %w", path, err)
			}
			if !ok {
				continue
			}
		}
		out = append(out, fileAPI(fset, file, importPath, tag)...)
	}
	return out, nil
}

// buildConstraint returns a file's //go:build expression without spaces, or
// "" when it has none.
func buildConstraint(file *ast.File) (string, error) {
	for _, cg := range file.Comments {
		if cg.Pos() >= file.Package {
			break
		}
		for _, c := range cg.List {
			if !constraint.IsGoBuild(c.Text) {
				continue
			}
			expr, err := constraint.Parse(c.Text)
			if err != nil {
				return "", fmt.Errorf("parse %q: %w", c.Text, err)
			}
			return strings.ReplaceAll(expr.String(), " ", ""), nil
		}
	}
	return "", nil
}

// fileAPI lists the exported names one file declares.
func fileAPI(fset *token.FileSet, file *ast.File, importPath, tag string) []entry {
	var out []entry
	add := func(name, sig string) {
		key := importPath + "." + name
		if tag != "" {
			key += "[" + tag + "]"
		}
		out = append(out, entry{Key: key, Sig: sig})
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if !d.Name.IsExported() {
				continue
			}
			if d.Recv == nil {
				add(d.Name.Name, "func"+typeParams(fset, d.Type.TypeParams)+signature(fset, d.Type))
				continue
			}
			recv, ptr := receiver(d.Recv)
			if !ast.IsExported(recv) {
				continue
			}
			if ptr {
				recv = "*" + recv
			}
			add(strings.TrimPrefix(recv, "*")+"."+d.Name.Name, "method ("+recv+") func"+signature(fset, d.Type))
		case *ast.GenDecl:
			genDeclAPI(fset, d, add)
		}
	}
	return out
}

// genDeclAPI lists the exported names of a type, const or var declaration.
func genDeclAPI(fset *token.FileSet, d *ast.GenDecl, add func(name, sig string)) {
	// A const spec with neither type nor values repeats the last ones.
	var lastType ast.Expr
	var lastValues []ast.Expr
	for _, spec := range d.Specs {
		switch s := spec.(type) {
		case *ast.TypeSpec:
			if s.Name.IsExported() {
				typeAPI(fset, s, add)
			}
		case *ast.ValueSpec:
			if d.Tok == token.CONST && (s.Type != nil || len(s.Values) > 0) {
				lastType, lastValues = s.Type, s.Values
			}
			for i, n := range s.Names {
				if !n.IsExported() {
					continue
				}
				if d.Tok == token.CONST {
					add(n.Name, constSig(fset, lastType, lastValues, i))
				} else {
					add(n.Name, varSig(fset, s, i))
				}
			}
		}
	}
}

// constSig is "const <type>" plus " = <literal>" when the value is a
// literal; an untyped constant gives its value expression.
func constSig(fset *token.FileSet, typ ast.Expr, values []ast.Expr, i int) string {
	var value ast.Expr
	if i < len(values) {
		value = values[i]
	}
	switch {
	case typ == nil && value == nil:
		return "const"
	case typ == nil:
		return "const = " + exprString(fset, value)
	}
	sig := "const " + exprString(fset, typ)
	if lit, ok := value.(*ast.BasicLit); ok {
		sig += " = " + lit.Value
	}
	return sig
}

// varSig is "var <type>", or "var = <value>" when the type is inferred.
func varSig(fset *token.FileSet, s *ast.ValueSpec, i int) string {
	switch {
	case s.Type != nil:
		return "var " + exprString(fset, s.Type)
	case i < len(s.Values):
		return "var = " + valueString(fset, s.Values[i])
	case len(s.Values) == 1:
		return fmt.Sprintf("var = %s[%d]", valueString(fset, s.Values[0]), i)
	}
	return "var"
}

// valueString prints the value a var's type is inferred from. A composite
// or function literal is its type alone: its contents are data, not API.
func valueString(fset *token.FileSet, e ast.Expr) string {
	switch x := e.(type) {
	case *ast.CompositeLit:
		if x.Type != nil {
			return exprString(fset, x.Type) + "{...}"
		}
	case *ast.FuncLit:
		return "func" + signature(fset, x.Type) + " {...}"
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return "&" + valueString(fset, x.X)
		}
	}
	return exprString(fset, e)
}

// typeAPI lists an exported type, and its exported fields or methods.
func typeAPI(fset *token.FileSet, s *ast.TypeSpec, add func(name, sig string)) {
	name := s.Name.Name
	head := "type" + typeParams(fset, s.TypeParams)
	if s.Assign.IsValid() {
		add(name, head+" = "+exprString(fset, s.Type))
		return
	}
	switch t := s.Type.(type) {
	case *ast.StructType:
		add(name, head+" struct")
		for _, f := range t.Fields.List {
			if len(f.Names) == 0 {
				if en := embeddedName(f.Type); ast.IsExported(en) {
					add(name+"."+en, "embedded "+exprString(fset, f.Type))
				}
				continue
			}
			for _, n := range f.Names {
				if n.IsExported() {
					add(name+"."+n.Name, "field "+exprString(fset, f.Type))
				}
			}
		}
	case *ast.InterfaceType:
		sealed := false
		for _, m := range t.Methods.List {
			if len(m.Names) == 0 {
				add(name+"."+strings.ReplaceAll(exprString(fset, m.Type), " ", ""), "embedded "+exprString(fset, m.Type))
				continue
			}
			ft, _ := m.Type.(*ast.FuncType)
			for _, n := range m.Names {
				if !n.IsExported() {
					sealed = true
					continue
				}
				add(name+"."+n.Name, "method func"+signature(fset, ft))
			}
		}
		if sealed {
			head += " interface (has unexported methods)"
		} else {
			head += " interface"
		}
		add(name, head)
	default:
		add(name, head+" "+exprString(fset, s.Type))
	}
}

// receiver returns the type name of a method's receiver and whether it is
// a pointer.
func receiver(recv *ast.FieldList) (string, bool) {
	if recv == nil || len(recv.List) == 0 {
		return "", false
	}
	t := recv.List[0].Type
	ptr := false
	if star, ok := t.(*ast.StarExpr); ok {
		t, ptr = star.X, true
	}
	return embeddedName(t), ptr
}

// embeddedName is the type name of an embedded field or receiver.
func embeddedName(t ast.Expr) string {
	switch x := t.(type) {
	case *ast.StarExpr:
		return embeddedName(x.X)
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.IndexExpr:
		return embeddedName(x.X)
	case *ast.IndexListExpr:
		return embeddedName(x.X)
	}
	return ""
}

// typeParams is "[T any, ...]", or "" for a non-generic declaration.
func typeParams(fset *token.FileSet, fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	parts := make([]string, 0, len(fl.List))
	for _, f := range fl.List {
		names := make([]string, 0, len(f.Names))
		for _, n := range f.Names {
			names = append(names, n.Name)
		}
		parts = append(parts, strings.Join(names, ", ")+" "+exprString(fset, f.Type))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// signature is a function's parameter and result types, without their
// names: renaming a parameter does not change the API.
func signature(fset *token.FileSet, ft *ast.FuncType) string {
	if ft == nil {
		return "()"
	}
	sig := "(" + strings.Join(fieldTypes(fset, ft.Params), ", ") + ")"
	results := fieldTypes(fset, ft.Results)
	switch len(results) {
	case 0:
	case 1:
		sig += " " + results[0]
	default:
		sig += " (" + strings.Join(results, ", ") + ")"
	}
	return sig
}

// fieldTypes lists the type of each parameter or result, once per name.
func fieldTypes(fset *token.FileSet, fl *ast.FieldList) []string {
	if fl == nil {
		return nil
	}
	var out []string
	for _, f := range fl.List {
		t := exprString(fset, f.Type)
		for range max(1, len(f.Names)) {
			out = append(out, t)
		}
	}
	return out
}

// exprString prints an expression on one line.
func exprString(fset *token.FileSet, e ast.Expr) string {
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, e); err != nil {
		return fmt.Sprintf("<unprintable %T>", e)
	}
	return strings.Join(strings.Fields(buf.String()), " ")
}

func sortEntries(entries []entry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Key != entries[j].Key {
			return entries[i].Key < entries[j].Key
		}
		return entries[i].Sig < entries[j].Sig
	})
}

// formatGolden writes entries as the golden file.
func formatGolden(entries []entry) []byte {
	var buf bytes.Buffer
	buf.WriteString(goldenHeader)
	for _, e := range entries {
		buf.WriteString(e.String())
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// parseGolden reads a golden file back into entries.
func parseGolden(src []byte) ([]entry, error) {
	var entries []entry
	for i, line := range strings.Split(string(src), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, sig, ok := strings.Cut(line, " ")
		if !ok {
			return nil, fmt.Errorf("line %d: %q has no signature", i+1, line)
		}
		entries = append(entries, entry{Key: key, Sig: sig})
	}
	return entries, nil
}

// apiDiff is what changed between two lists of exported names.
type apiDiff struct {
	Removed []string
	Changed []string
	Added   []string
}

func compareAPI(old, cur []entry) apiDiff {
	was := make(map[string]string, len(old))
	for _, e := range old {
		was[e.Key] = e.Sig
	}
	is := make(map[string]string, len(cur))
	for _, e := range cur {
		is[e.Key] = e.Sig
	}
	var d apiDiff
	for _, e := range old {
		sig, ok := is[e.Key]
		switch {
		case !ok:
			d.Removed = append(d.Removed, e.String())
		case sig != e.Sig:
			d.Changed = append(d.Changed, fmt.Sprintf("%s: %s -> %s", e.Key, e.Sig, sig))
		}
	}
	for _, e := range cur {
		if _, ok := was[e.Key]; !ok {
			d.Added = append(d.Added, e.String())
		}
	}
	sort.Strings(d.Removed)
	sort.Strings(d.Changed)
	sort.Strings(d.Added)
	return d
}

// goldenProblems fails every difference from the reviewed golden file:
// before and after the freeze, a change is accepted only by rewriting it.
func goldenProblems(golden, cur []entry) []string {
	d := compareAPI(golden, cur)
	var problems []string
	for _, r := range d.Removed {
		problems = append(problems, "removed: "+r)
	}
	for _, c := range d.Changed {
		problems = append(problems, "changed: "+c)
	}
	for _, a := range d.Added {
		problems = append(problems, "added: "+a)
	}
	return problems
}

// releaseProblems fails, after the freeze, a stable surface's removed or
// changed name against the last release. An added name passes. A preview
// surface never fails: its changes go in the release notes.
func releaseProblems(released, cur []entry, state surfaceState) []string {
	if !state.Frozen || state.Level != "stable" {
		return nil
	}
	d := compareAPI(released, cur)
	var problems []string
	for _, r := range d.Removed {
		problems = append(problems, "removed after the freeze: "+r)
	}
	for _, c := range d.Changed {
		problems = append(problems, "changed after the freeze: "+c)
	}
	return problems
}

var (
	frozenLine = regexp.MustCompile(`^frozen:\s*(true|false)\s*(#.*)?$`)
	entryStart = regexp.MustCompile(`^\s*-\s+name:\s*(\S+)\s*$`)
	levelLine  = regexp.MustCompile(`^\s+level:\s*(\S+)\s*$`)
)

// readSurfaceState reads the freeze switch and this module's level from the
// list of public surfaces. The list is YAML, but these two keys are one
// line each, so a line scan reads them without a YAML module in the SDK.
func readSurfaceState(src []byte, name string) (surfaceState, error) {
	var state surfaceState
	frozenSeen, inEntry, levelSeen := 0, false, false
	for _, line := range strings.Split(string(src), "\n") {
		if m := frozenLine.FindStringSubmatch(line); m != nil {
			frozenSeen++
			state.Frozen = m[1] == "true"
			continue
		}
		if m := entryStart.FindStringSubmatch(line); m != nil {
			inEntry = m[1] == name
			continue
		}
		if line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "#") {
			inEntry = false
		}
		if m := levelLine.FindStringSubmatch(line); m != nil && inEntry {
			if levelSeen {
				return state, fmt.Errorf("surface %s gives its level twice", name)
			}
			state.Level, levelSeen = m[1], true
		}
	}
	switch {
	case frozenSeen != 1:
		return state, fmt.Errorf("want one top-level frozen: true|false line, found %d", frozenSeen)
	case !levelSeen:
		return state, fmt.Errorf("no surface named %s with a level", name)
	}
	return state, nil
}

func readGolden(t *testing.T, path string) []entry {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	entries, err := parseGolden(src)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return entries
}

// TestExportedAPI_MatchesGolden fails on any exported name of sdk/go that is
// removed, changed or added without the golden file, and after the freeze on
// a removed or changed name against the last release.
//
// Public surface guard: sdk-api-diff.
func TestExportedAPI_MatchesGolden(t *testing.T) {
	cur, err := exportedAPI(moduleRoot, moduleKeyRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(cur) == 0 {
		t.Fatal("no exported name found in sdk/go: the walk is broken")
	}
	list, err := os.ReadFile(surfaceListPath)
	if err != nil {
		t.Fatalf("read %s: %v", surfaceListPath, err)
	}
	state, err := readSurfaceState(list, surfaceName)
	if err != nil {
		t.Fatalf("%s: %v", surfaceListPath, err)
	}

	if *update {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, formatGolden(cur), 0o600); err != nil {
			t.Fatalf("write %s: %v", goldenPath, err)
		}
	}
	if problems := goldenProblems(readGolden(t, goldenPath), cur); len(problems) > 0 {
		t.Errorf("the exported API of sdk/go differs from %s:\n  %s\nRun make update-public-surface and commit the diff of the golden file for review.",
			goldenPath, strings.Join(problems, "\n  "))
	}

	if !state.Frozen {
		return
	}
	if _, err := os.Stat(releasedPath); errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s says frozen: true, but %s, the API of the last release, is missing: copy the release candidate's %s there", surfaceListPath, releasedPath, goldenPath)
	}
	released := readGolden(t, releasedPath)
	if problems := releaseProblems(released, cur, state); len(problems) > 0 {
		t.Errorf("the %s surface %s is frozen, and its API breaks the last release (%s); rewriting the golden file does not accept this:\n  %s",
			state.Level, surfaceName, releasedPath, strings.Join(problems, "\n  "))
	}
	if d := compareAPI(released, cur); state.Level == "preview" && len(d.Removed)+len(d.Changed) > 0 {
		t.Logf("preview surface %s: add to the release notes:\n  %s", surfaceName, strings.Join(append(d.Removed, d.Changed...), "\n  "))
	}
}

var (
	releasedAPI = []entry{
		{Key: "m.Client", Sig: "type struct"},
		{Key: "m.Client.Close", Sig: "method (*Client) func() error"},
		{Key: "m.New", Sig: "func(string) (*Client, error)"},
	}
	frozenStable = surfaceState{Frozen: true, Level: "stable"}
)

func withEntry(base []entry, e entry) []entry {
	out := append([]entry(nil), base...)
	for i := range out {
		if out[i].Key == e.Key {
			out[i] = e
			return out
		}
	}
	return append(out, e)
}

func withoutKey(base []entry, key string) []entry {
	var out []entry
	for _, e := range base {
		if e.Key != key {
			out = append(out, e)
		}
	}
	return out
}

func requireNamed(t *testing.T, problems []string, want string) {
	t.Helper()
	for _, p := range problems {
		if strings.Contains(p, want) {
			return
		}
	}
	t.Fatalf("want a problem naming %q, got %q", want, problems)
}

// TestCompare_RemovedFailsWhenFrozen: after the freeze a removed or changed
// name of a stable surface fails against the last release even when the
// golden file was rewritten; before it, or on a preview surface, it does not.
func TestCompare_RemovedFailsWhenFrozen(t *testing.T) {
	removed := withoutKey(releasedAPI, "m.Client.Close")
	changed := withEntry(releasedAPI, entry{Key: "m.New", Sig: "func(string, int) (*Client, error)"})

	// The golden file rewritten in the same change accepts both ...
	if p := goldenProblems(removed, removed); len(p) != 0 {
		t.Fatalf("a rewritten golden file: want no problem, got %q", p)
	}
	// ... but the release comparison does not.
	requireNamed(t, releaseProblems(releasedAPI, removed, frozenStable), "removed after the freeze: m.Client.Close")
	requireNamed(t, releaseProblems(releasedAPI, changed, frozenStable), "changed after the freeze: m.New: func(string) (*Client, error) -> func(string, int) (*Client, error)")

	if p := releaseProblems(releasedAPI, removed, surfaceState{Frozen: false, Level: "stable"}); len(p) != 0 {
		t.Errorf("before the freeze: want no release problem, got %q", p)
	}
	if p := releaseProblems(releasedAPI, removed, surfaceState{Frozen: true, Level: "preview"}); len(p) != 0 {
		t.Errorf("a preview surface: want no release problem, got %q", p)
	}
	// Before the freeze the golden file still names the removal.
	requireNamed(t, goldenProblems(releasedAPI, removed), "removed: m.Client.Close method (*Client) func() error")
	requireNamed(t, goldenProblems(releasedAPI, changed), "changed: m.New")
}

// TestCompare_AddedPassesWhenFrozen: after the freeze an added name passes
// the release comparison, and is still a reviewed diff of the golden file.
func TestCompare_AddedPassesWhenFrozen(t *testing.T) {
	added := withEntry(releasedAPI, entry{Key: "m.Client.Ping", Sig: "method (*Client) func() error"})
	if p := releaseProblems(releasedAPI, added, frozenStable); len(p) != 0 {
		t.Fatalf("an added name after the freeze: want no release problem, got %q", p)
	}
	requireNamed(t, goldenProblems(releasedAPI, added), "added: m.Client.Ping method (*Client) func() error")
}

func writeFile(t *testing.T, root, rel, src string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestExportedAPI_ListsEachKind runs the walk on a fixture module: each kind
// of exported name is listed with its signature, and what an importer cannot
// reach is not.
func TestExportedAPI_ListsEachKind(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "go.mod", "module example.com/m\n\ngo 1.22\n")
	writeFile(t, root, "m.go", `package m

import "context"

type Client struct {
	Name    string
	hidden  int
	*Embedded
	inner
}

type Embedded struct{}

type inner struct{}

func (c *Client) Do(ctx context.Context, n, m int, opts ...string) (out []byte, err error) { return nil, nil }

func (c Client) String() string { return "" }

func (i inner) Exported() {}

func New[T any, K comparable](v T) *Client { return nil }

func helper() {}

type Reader interface {
	Read(p []byte) (int, error)
	context.Context
}

type Sealed interface {
	Open()
	seal()
}

type Alias = Client

type Level int

const (
	LevelLow Level = iota
	LevelHigh
	levelHidden
)

const Name = "m"

const Typed string = "t"

var ErrX = context.Canceled

var Count int

var Table = map[string]Level{"low": LevelLow}

var Default = &Client{Name: "d"}

var Hook = func(ctx context.Context) error { return nil }
`)
	writeFile(t, root, "tagged.go", "//go:build linux && !fips\n\npackage m\n\nfunc OnLinux() {}\n")
	writeFile(t, root, "m_windows.go", "package m\n\nfunc OnWindows() {}\n")
	writeFile(t, root, "m_test.go", "package m\n\nfunc InTest() {}\n")
	writeFile(t, root, "sub/sub.go", "package sub\n\nfunc Sub() error { return nil }\n")
	writeFile(t, root, "internal/x/x.go", "package x\n\nfunc Internal() {}\n")
	writeFile(t, root, "gen/g.go", "package gen\n\nfunc Generated() {}\n")
	writeFile(t, root, "sub/testdata/t.go", "package t\n\nfunc Fixture() {}\n")
	writeFile(t, root, "cmd/tool/main.go", "package main\n\nfunc Main() {}\n")
	writeFile(t, root, "nested/go.mod", "module example.com/nested\n")
	writeFile(t, root, "nested/n.go", "package nested\n\nfunc Nested() {}\n")

	got, err := exportedAPI(root, "m")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"m.Alias type = Client",
		"m.Client type struct",
		"m.Client.Do method (*Client) func(context.Context, int, int, ...string) ([]byte, error)",
		"m.Client.Embedded embedded *Embedded",
		"m.Client.Name field string",
		"m.Client.String method (Client) func() string",
		"m.Count var int",
		"m.Default var = &Client{...}",
		"m.Embedded type struct",
		"m.ErrX var = context.Canceled",
		"m.Hook var = func(context.Context) error {...}",
		"m.Level type int",
		"m.LevelHigh const Level",
		"m.LevelLow const Level",
		"m.Name const = \"m\"",
		"m.New func[T any, K comparable](T) *Client",
		"m.OnLinux[linux&&!fips] func()",
		"m.Reader type interface",
		"m.Reader.Read method func([]byte) (int, error)",
		"m.Reader.context.Context embedded context.Context",
		"m.Sealed type interface (has unexported methods)",
		"m.Sealed.Open method func()",
		"m.Table var = map[string]Level{...}",
		"m.Typed const string = \"t\"",
		"m/sub.Sub func() error",
	}
	lines := make([]string, len(got))
	for i, e := range got {
		lines[i] = e.String()
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("exported API:\n got:\n  %s\nwant:\n  %s", strings.Join(lines, "\n  "), strings.Join(want, "\n  "))
	}

	// The golden file reads back as it was written.
	back, err := parseGolden(formatGolden(got))
	if err != nil {
		t.Fatal(err)
	}
	if d := compareAPI(got, back); len(d.Removed)+len(d.Changed)+len(d.Added) != 0 {
		t.Fatalf("golden round trip: %+v", d)
	}
}

// TestReadSurfaceState reads the freeze switch and the module's level, and
// refuses a list it cannot read them from.
func TestReadSurfaceState(t *testing.T) {
	list := `# comment
frozen: true # the switch
surfaces:
  - name: other
    level: preview
  - name: sdk-go
    version: v0
    level: stable
guards: []
`
	state, err := readSurfaceState([]byte(list), "sdk-go")
	if err != nil {
		t.Fatal(err)
	}
	if !state.Frozen || state.Level != "stable" {
		t.Fatalf("got %+v, want frozen stable", state)
	}
	for name, bad := range map[string]string{
		"no frozen line": "surfaces:\n  - name: sdk-go\n    level: stable\n",
		"two frozen":     "frozen: false\nfrozen: true\nsurfaces:\n  - name: sdk-go\n    level: stable\n",
		"no entry":       "frozen: false\nsurfaces:\n  - name: other\n    level: stable\n",
		"no level":       "frozen: false\nsurfaces:\n  - name: sdk-go\n    version: v0\n",
	} {
		if _, err := readSurfaceState([]byte(bad), "sdk-go"); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

const repository = "github.com/jeremyhahn/go-trusted-platform"

func TestServiceExportsStayInSDK(t *testing.T) {
	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadTypes, Dir: moduleRoot}, "./services/...")
	if err != nil || len(pkgs) == 0 {
		t.Fatalf("load SDK services (%d packages): %v", len(pkgs), err)
	}
	for _, pkg := range pkgs {
		for _, problem := range pkg.Errors {
			t.Errorf("load %s: %v", pkg.PkgPath, problem)
		}
		if pkg.Types == nil {
			t.Fatalf("missing types for %s", pkg.PkgPath)
		}
		scope := pkg.Types.Scope()
		for _, name := range scope.Names() {
			obj := scope.Lookup(name)
			if obj.Exported() {
				if leak := outsideSDK(obj.Type()); leak != "" {
					t.Errorf("%s.%s exposes %s", pkg.PkgPath, name, leak)
				}
			}
		}
	}
}

// Follow public types across package boundaries, including promoted methods.
// Private implementation fields and unexported methods are outside the API.
func outsideSDK(root types.Type) string {
	seen := make(map[types.Type]bool)
	var leak string
	var visit func(types.Type)
	visit = func(typ types.Type) {
		if typ == nil || seen[typ] || leak != "" {
			return
		}
		seen[typ] = true
		switch t := typ.(type) {
		case *types.Named, *types.Alias:
			named := t.(interface {
				Obj() *types.TypeName
				TypeArgs() *types.TypeList
				TypeParams() *types.TypeParamList
			})
			obj := named.Obj()
			if pkg := obj.Pkg(); pkg != nil {
				path := pkg.Path()
				sdk := repository + "/" + moduleKeyRoot
				if (path == repository || strings.HasPrefix(path, repository+"/")) &&
					path != sdk && !strings.HasPrefix(path, sdk+"/") {
					leak = path + "." + obj.Name()
					return
				}
			}
			for arg := range named.TypeArgs().Types() {
				visit(arg)
			}
			for param := range named.TypeParams().TypeParams() {
				visit(param)
			}
			if alias, ok := t.(*types.Alias); ok {
				visit(alias.Rhs())
				return
			}
			visit(t.Underlying())
			if _, ok := t.(*types.Named); ok {
				for method := range types.NewMethodSet(types.NewPointer(t)).Methods() {
					if method.Obj().Exported() {
						visit(method.Type())
					}
				}
			}
		case *types.Signature:
			for param := range t.TypeParams().TypeParams() {
				visit(param)
			}
			visit(t.Params())
			visit(t.Results())
		case *types.Tuple:
			for item := range t.Variables() {
				visit(item.Type())
			}
		case *types.Struct:
			for field := range t.Fields() {
				if field.Exported() || field.Embedded() {
					visit(field.Type())
				}
			}
		case *types.Interface:
			for method := range t.ExplicitMethods() {
				if method.Exported() {
					visit(method.Type())
				}
			}
			for embedded := range t.EmbeddedTypes() {
				visit(embedded)
			}
		case *types.TypeParam:
			visit(t.Constraint())
		case *types.Union:
			for term := range t.Terms() {
				visit(term.Type())
			}
		case *types.Map:
			visit(t.Key())
			visit(t.Elem())
		case *types.Pointer, *types.Slice, *types.Array, *types.Chan:
			visit(t.(interface{ Elem() types.Type }).Elem())
		}
	}
	visit(root)
	return leak
}

func TestOutsideSDK(t *testing.T) {
	sdk := types.NewPackage(repository+"/sdk/go/services/example", "example")
	server := types.NewPackage(repository+"/pkg/server", "server")
	record := types.NewNamed(types.NewTypeName(token.NoPos, server, "Record", nil), types.NewStruct(nil, nil), nil)
	client := types.NewNamed(types.NewTypeName(token.NoPos, sdk, "Client", nil), types.NewStruct([]*types.Var{
		types.NewField(token.NoPos, sdk, "private", record, false),
	}, nil), nil)
	if got := outsideSDK(client); got != "" {
		t.Fatalf("private field reported as public: %s", got)
	}
	alias := types.NewAlias(types.NewTypeName(token.NoPos, sdk, "Result", nil), record)
	result := types.NewVar(token.NoPos, sdk, "", types.NewSlice(alias))
	recv := types.NewVar(token.NoPos, sdk, "", types.NewPointer(client))
	sig := types.NewSignatureType(recv, nil, nil, nil, types.NewTuple(result), false)
	client.AddMethod(types.NewFunc(token.NoPos, sdk, "List", sig))
	if got := outsideSDK(client); got != server.Path()+".Record" {
		t.Fatalf("pointer method returning aliased records: got %q", got)
	}
}
