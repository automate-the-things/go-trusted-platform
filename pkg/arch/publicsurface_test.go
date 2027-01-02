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
// version, the package that owns it and the guard that fails the build on an
// incompatible change. These tests keep that list true:
//
//   - every entry has a version and a listed guard and states no level, and a
//     version read from code (a constant, a module path, a proto package)
//     equals the version the list states;
//   - every guard test in the repository (a test whose doc comment carries
//     the line "Public surface guard: <id>") is listed, and every guard the
//     list says is built is such a test;
//   - every built guard compares with the last release once the list says
//     frozen: true, so rewriting a golden file accepts no break;
//   - every format version constant in pkg/ and sdk/go/ is either the version
//     of a listed surface or listed as internal with a reason, so a new
//     public format cannot be added unseen.
package arch_test

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/constant"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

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
	if err := refuseSurfaceLevels(data); err != nil {
		return surfaceList{}, err
	}
	var list surfaceList
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&list); err != nil {
		return surfaceList{}, fmt.Errorf("parse %s: %w", publicSurfaceListPath, err)
	}
	return list, nil
}

// refuseSurfaceLevels names each surface whose entry carries the key level.
// Every public surface is stable, so an entry has no level to state.
func refuseSurfaceLevels(data []byte) error {
	var list struct {
		Surfaces []struct {
			Name string         `yaml:"name"`
			Keys map[string]any `yaml:",inline"`
		} `yaml:"surfaces"`
	}
	if err := yaml.Unmarshal(data, &list); err != nil {
		return fmt.Errorf("parse %s: %w", publicSurfaceListPath, err)
	}
	var problems []error
	for _, s := range list.Surfaces {
		if _, ok := s.Keys["level"]; ok {
			problems = append(problems, fmt.Errorf("%s: surface %q has the key level: every public surface is stable, so an entry states none", publicSurfaceListPath, s.Name))
		}
	}
	return errors.Join(problems...)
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

// packageConsts are the package-level constants of the production Go files
// directly in one directory: the value of each one the scan resolves (a
// string unquoted), and for each one it cannot, why.
// basicKinds maps each predeclared type a constant can be converted to onto
// the literal kind whose value the conversion keeps unchanged. No float type
// is one: a float constant's text is not its value (1.0, 1.00 and 1e0 are
// one value), so a conversion to float is read as no value.
var basicKinds = map[string]token.Token{
	"string": token.STRING,
	"int":    token.INT, "int8": token.INT, "int16": token.INT, "int32": token.INT, "int64": token.INT,
	"uint": token.INT, "uint8": token.INT, "uint16": token.INT, "uint32": token.INT, "uint64": token.INT,
	"uintptr": token.INT, "byte": token.INT, "rune": token.INT,
}

// conversionKind returns the literal kind a conversion of call keeps
// unchanged: call must be T(x) with T a predeclared basic type or a type of
// the package (types maps each to its underlying type's name) whose
// underlying type is one. ok is false for any other call -- a builtin such
// as len, a function, or a type whose kind the scan cannot read -- whose
// result can differ from its argument.
func conversionKind(call *ast.CallExpr, types map[string]string) (token.Token, bool) {
	if len(call.Args) != 1 || call.Ellipsis.IsValid() {
		return token.ILLEGAL, false
	}
	fn, ok := call.Fun.(*ast.Ident)
	if !ok {
		return token.ILLEGAL, false
	}
	name := fn.Name
	for seen := 0; seen < 16; seen++ {
		underlying, declared := types[name]
		if !declared {
			break
		}
		name = underlying
	}
	kind, ok := basicKinds[name]
	return kind, ok
}

type packageConsts struct {
	values     map[string]string
	unresolved map[string]string
}

// has reports whether the package declares the constant, resolved or not.
func (c packageConsts) has(name string) bool {
	if _, ok := c.values[name]; ok {
		return true
	}
	_, ok := c.unresolved[name]
	return ok
}

// constExprs returns every package-level constant of the production Go
// files directly in dir with the expression it is declared with; nil for a
// constant with no expression of its own (an implicit repetition in a const
// group, as with iota), and every type the files declare with the name of
// its underlying type ("" when that is not a bare name). The last map holds
// each constant or type name declared in more than one file, with those
// files: build constraints pick one of the declarations, and the scan does
// not evaluate them, so it cannot tell which.
func constExprs(dir string) (map[string]ast.Expr, map[string]string, map[string][]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read package %s: %w", dir, err)
	}
	out := map[string]ast.Expr{}
	types := map[string]string{}
	declaredIn := map[string][]string{}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !isProductionGoFile(e.Name()) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		src, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("read %s: %w", path, err)
		}
		if !bytes.Contains(src, []byte("const")) && !bytes.Contains(src, []byte("type")) {
			continue
		}
		file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parse %s: %w", path, err)
		}
		declare := func(name string) {
			if files := declaredIn[name]; len(files) == 0 || files[len(files)-1] != e.Name() {
				declaredIn[name] = append(declaredIn[name], e.Name())
			}
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			switch gen.Tok {
			case token.TYPE:
				for _, spec := range gen.Specs {
					ts := spec.(*ast.TypeSpec)
					underlying := ""
					if id, ok := ts.Type.(*ast.Ident); ok && ts.TypeParams == nil {
						underlying = id.Name
					}
					types[ts.Name.Name] = underlying
					declare(ts.Name.Name)
				}
			case token.CONST:
				for _, spec := range gen.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, ident := range vs.Names {
						if ident.Name == "_" {
							continue
						}
						var expr ast.Expr
						if i < len(vs.Values) {
							expr = vs.Values[i]
						}
						out[ident.Name] = expr
						declare(ident.Name)
					}
				}
			}
		}
	}
	multi := map[string][]string{}
	for name, files := range declaredIn {
		if len(files) > 1 {
			multi[name] = files
		}
	}
	return out, types, multi, nil
}

// constLiterals resolves every package-level constant of the production Go
// files directly in dir: a literal, the name of another constant of the
// package that resolves, or a conversion of either to a type whose kind is
// the value's (uint8(1), Version("1.0")), each of which Go evaluates to the
// value unchanged. Any other expression (iota, an implicit repetition,
// arithmetic, a call such as len(x), a conversion that changes the kind, a
// constant of another package) is reported unresolved with the reason: the
// scan never reads a value Go would evaluate differently.
func constLiterals(dir string) (packageConsts, error) {
	exprs, types, multi, err := constExprs(dir)
	if err != nil {
		return packageConsts{}, err
	}
	out := packageConsts{values: map[string]string{}, unresolved: map[string]string{}}
	// declaredTwice says why the scan cannot read a name declared in more
	// than one file, or "" for a name declared once.
	declaredTwice := func(name string) string {
		if files, ok := multi[name]; ok {
			return fmt.Sprintf("the name %s, which is declared in more than one file (%s)", name, strings.Join(files, ", "))
		}
		return ""
	}
	// resolve returns the value of name with the literal kind it carries,
	// or why the scan cannot read it.
	var resolve func(name string, seen map[string]bool) (string, token.Token, string)
	var eval func(expr ast.Expr, seen map[string]bool) (string, token.Token, string)
	resolve = func(name string, seen map[string]bool) (string, token.Token, string) {
		if seen[name] {
			return "", token.ILLEGAL, "a cycle of constant names"
		}
		seen[name] = true
		if why := declaredTwice(name); why != "" {
			return "", token.ILLEGAL, why
		}
		expr := exprs[name]
		if expr == nil {
			return "", token.ILLEGAL, "an implicit repetition of the previous expression in its const group"
		}
		return eval(expr, seen)
	}
	eval = func(expr ast.Expr, seen map[string]bool) (string, token.Token, string) {
		switch v := expr.(type) {
		case *ast.BasicLit:
			value := v.Value
			switch v.Kind {
			case token.STRING:
				if unq, err := strconv.Unquote(v.Value); err == nil {
					value = unq
				}
			case token.INT:
				// 0x2, 0b10 and 2 are one value: list it in decimal.
				if c := constant.MakeFromLiteral(v.Value, v.Kind, 0); c.Kind() == constant.Int {
					value = c.ExactString()
				}
			}
			return value, v.Kind, ""
		case *ast.ParenExpr:
			return eval(v.X, seen)
		case *ast.CallExpr:
			// Only a conversion keeps its argument's value; any other call
			// (len, a function) computes a value of its own the scan does
			// not evaluate, so it is never read as its argument.
			if fn, ok := v.Fun.(*ast.Ident); ok {
				// Each type the conversion names on its way to a basic
				// type must be declared once.
				for name, hops := fn.Name, 0; hops < 16; hops++ {
					if why := declaredTwice(name); why != "" {
						return "", token.ILLEGAL, why
					}
					underlying, declared := types[name]
					if !declared {
						break
					}
					name = underlying
				}
			}
			want, ok := conversionKind(v, types)
			if !ok {
				return "", token.ILLEGAL, fmt.Sprintf("a call the scan does not evaluate (%s)", exprString(v.Fun))
			}
			value, kind, why := eval(v.Args[0], seen)
			if why != "" {
				return "", token.ILLEGAL, why
			}
			if kind != want {
				return "", token.ILLEGAL, fmt.Sprintf("a conversion to %s that changes the value's kind", exprString(v.Fun))
			}
			return value, kind, ""
		case *ast.Ident:
			if v.Name == "iota" {
				return "", token.ILLEGAL, "iota"
			}
			if _, declared := exprs[v.Name]; declared || declaredTwice(v.Name) != "" {
				return resolve(v.Name, seen)
			}
			return "", token.ILLEGAL, fmt.Sprintf("the name %s, which is no constant of the package", v.Name)
		}
		return "", token.ILLEGAL, fmt.Sprintf("an expression the scan does not evaluate (%T)", expr)
	}
	for name := range exprs {
		if value, _, why := resolve(name, map[string]bool{}); why == "" {
			out.values[name] = value
		} else {
			out.unresolved[name] = why
		}
	}
	return out, nil
}

// exprString renders a short expression (a call's function) for a message.
func exprString(expr ast.Expr) string {
	switch v := expr.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return exprString(v.X) + "." + v.Sel.Name
	}
	return fmt.Sprintf("%T", expr)
}

// moduleMajor returns a go.mod's module path and the major versions that
// path allows: "vN" for a /vN suffix (N >= 2), "v0" or "v1" otherwise. The
// path alone does not tell v0 from v1: the release version does
// (requiredVersion).
func moduleMajor(gomod []byte) (string, []string, error) {
	for _, line := range strings.Split(string(gomod), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "module" {
			path := fields[1]
			if m := regexp.MustCompile(`/(v[0-9]+)$`).FindStringSubmatch(path); len(m) > 1 && m[1] != "v0" && m[1] != "v1" {
				return path, []string{m[1]}, nil
			}
			return path, []string{"v0", "v1"}, nil
		}
	}
	return "", nil, fmt.Errorf("no module line")
}

// requiredVersion returns the version a go.mod requires modulePath at: the
// release of that module the repository builds against.
func requiredVersion(gomod []byte, modulePath string) (string, error) {
	inBlock := false
	for _, line := range strings.Split(string(gomod), "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
			continue
		case len(fields) == 2 && fields[0] == "require" && fields[1] == "(":
			inBlock = true
		case inBlock && fields[0] == ")":
			inBlock = false
		case inBlock && len(fields) >= 2 && fields[0] == modulePath:
			return fields[1], nil
		case len(fields) >= 3 && fields[0] == "require" && fields[1] == modulePath:
			return fields[2], nil
		}
	}
	return "", fmt.Errorf("go.mod requires no %s", modulePath)
}

// lockstepRelease returns the release the repository and its lockstep
// modules (sdk/go) are published at: the VERSION file at root, as a
// v-prefixed semantic version.
func lockstepRelease(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "VERSION"))
	if err != nil {
		return "", fmt.Errorf("read VERSION: %w", err)
	}
	version := strings.TrimSpace(string(data))
	if version == "" {
		return "", fmt.Errorf("VERSION is empty")
	}
	return "v" + strings.TrimPrefix(version, "v"), nil
}

// semverMajor returns the major of a module version: "v0" for v0.1.0-alpha.
func semverMajor(version string) string {
	major, _, _ := strings.Cut(version, ".")
	return major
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
		if why, ok := consts.unresolved[name]; ok {
			return fmt.Sprintf("surface %q: constant %s.%s is %s, whose value the scan cannot read: declare it as a literal", s.Name, dir, name, why)
		}
		got, found := consts.values[name]
		if !found {
			return fmt.Sprintf("surface %q: constant %s.%s not found", s.Name, dir, name)
		}
		if got != s.Version {
			return fmt.Sprintf("surface %q: the list says version %q, %s.%s is %q", s.Name, s.Version, dir, name, got)
		}
	case "module":
		gomod, err := os.ReadFile(filepath.Join(root, arg, "go.mod"))
		if err != nil {
			return fmt.Sprintf("surface %q: read %s/go.mod: %v", s.Name, arg, err)
		}
		path, majors, err := moduleMajor(gomod)
		if err != nil {
			return fmt.Sprintf("surface %q: %s/go.mod: %v", s.Name, arg, err)
		}
		// The module is released in lockstep with the repository: its release
		// is the VERSION file, the one the release tags and publishes. The
		// root go.mod replaces the module with its directory, so its require
		// line builds nothing; it must name the same release, or it drifts.
		release, err := lockstepRelease(root)
		if err != nil {
			return fmt.Sprintf("surface %q: the release version of %s: %v", s.Name, path, err)
		}
		if got := semverMajor(release); got != s.Version {
			return fmt.Sprintf("surface %q: the list says version %q, the release of %s is %s (major %s)", s.Name, s.Version, path, release, got)
		}
		rootMod, err := os.ReadFile(filepath.Join(root, "go.mod"))
		if err != nil {
			return fmt.Sprintf("surface %q: read go.mod: %v", s.Name, err)
		}
		pin, err := requiredVersion(rootMod, path)
		if err != nil {
			return fmt.Sprintf("surface %q: the pin of %s: %v", s.Name, path, err)
		}
		if pin != release {
			return fmt.Sprintf("surface %q: go.mod pins %s %s, the lockstep release (VERSION) is %s", s.Name, path, pin, release)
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
		if !consts.has(name) {
			add("internal entry %s names no constant: remove it", in.Symbol)
		}
	}
	return problems
}

// skipDir reports the directories a repository walk never enters.
func skipDir(name string) bool {
	// Go ignores a directory whose name begins with _ or ., as it does a file.
	if strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") {
		return true
	}
	switch name {
	case ".git", "node_modules", "vendor", "testdata", ".cache":
		return true
	}
	return false
}

// findGuardMarkers returns, per guard id, the tests ("dir.TestName") whose
// doc comment names it, and a problem for each marker line that is not in a
// test function's doc comment.
// testingImportName returns the name a file imports package testing under,
// "" when it does not import it.
func testingImportName(file *ast.File) string {
	for _, imp := range file.Imports {
		if imp.Path.Value != `"testing"` {
			continue
		}
		if imp.Name != nil {
			return imp.Name.Name
		}
		return "testing"
	}
	return ""
}

// isGoTest reports whether go test runs fn as a test: a function (no
// receiver, no type parameters) named Test or Test followed by a character
// that is not a lower-case letter, taking one *testing.T and returning
// nothing.
func isGoTest(fn *ast.FuncDecl, testingName string) bool {
	if fn.Recv != nil || fn.Type.TypeParams != nil || testingName == "" || testingName == "_" {
		return false
	}
	rest, ok := strings.CutPrefix(fn.Name.Name, "Test")
	if !ok {
		return false
	}
	if r, _ := utf8.DecodeRuneInString(rest); rest != "" && unicode.IsLower(r) {
		return false
	}
	if fn.Type.Results != nil && len(fn.Type.Results.List) > 0 {
		return false
	}
	params := fn.Type.Params.List
	if len(params) != 1 || len(params[0].Names) > 1 {
		return false
	}
	star, ok := params[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "T" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == testingName
}

// ciBuildContext is the build configuration go test runs this check under:
// the GOOS, GOARCH, cgo setting and -tags this test binary was built with.
// `make test` builds every package with the same tags it builds this one
// with, so a guard file this configuration excludes is one CI never compiles.
func ciBuildContext() (build.Context, error) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		bctx := build.Default
		bctx.GOOS = runtime.GOOS
		bctx.GOARCH = runtime.GOARCH
		bctx.BuildTags = nil
		return bctx, errors.New("the test binary carries no build info, so the tags go test runs under are unknown")
	}
	return buildContextFrom(info), nil
}

// sanitizerTags are the build settings that turn on a build tag of the same
// name: go test -race builds the files constrained to race, and so on.
var sanitizerTags = []string{"race", "msan", "asan"}

// buildContextFrom is the build context the binary info was built under:
// its -tags, the tag each sanitizer it ran with sets, and its cgo setting.
func buildContextFrom(info *debug.BuildInfo) build.Context {
	bctx := build.Default
	bctx.GOOS = runtime.GOOS
	bctx.GOARCH = runtime.GOARCH
	bctx.BuildTags = nil
	var sanitizers []string
	for _, setting := range info.Settings {
		switch setting.Key {
		case "-tags":
			bctx.BuildTags = strings.Split(setting.Value, ",")
		case "CGO_ENABLED":
			bctx.CgoEnabled = setting.Value == "1"
		default:
			if tag, ok := strings.CutPrefix(setting.Key, "-"); ok && slices.Contains(sanitizerTags, tag) && setting.Value == "true" {
				sanitizers = append(sanitizers, tag)
			}
		}
	}
	bctx.BuildTags = append(bctx.BuildTags, sanitizers...)
	return bctx
}

// guardFileBuilt reports whether go test compiles the file name in dir under
// bctx, and if not, why: Go ignores a name that begins with _ or ., and a
// build constraint or a GOOS/GOARCH file-name suffix can exclude it.
func guardFileBuilt(bctx build.Context, dir, name string) (bool, string, error) {
	if strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") {
		return false, "Go ignores a file whose name begins with _ or .", nil
	}
	ok, err := bctx.MatchFile(dir, name)
	if err != nil {
		return false, "", fmt.Errorf("match %s against the CI build: %w", filepath.Join(dir, name), err)
	}
	if !ok {
		return false, fmt.Sprintf("its build constraint or file-name suffix excludes it on %s/%s with tags %q", bctx.GOOS, bctx.GOARCH, strings.Join(bctx.BuildTags, " ")), nil
	}
	return true, "", nil
}

// dirPackage returns the package the non-test Go files of dir that bctx
// builds declare; "" when there are none.
func dirPackage(bctx build.Context, dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", dir, err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if built, _, err := guardFileBuilt(bctx, dir, name); err != nil || !built {
			if err != nil {
				return "", err
			}
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.PackageClauseOnly)
		if err != nil {
			return "", fmt.Errorf("parse %s: %w", filepath.Join(dir, name), err)
		}
		return file.Name.Name, nil
	}
	return "", nil
}

func findGuardMarkers(root string, ci ciTestFilter) (map[string][]string, []string, error) {
	markers := map[string][]string{}
	var problems []string
	fset := token.NewFileSet()
	bctx, err := ciBuildContext()
	if err != nil {
		return nil, nil, err
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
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
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return fmt.Errorf("relative path of %s: %w", path, err)
		}
		rel = filepath.ToSlash(rel)
		// A file go test does not compile runs no guard, whatever its
		// markers say: count none of them, and say why.
		built, why, err := guardFileBuilt(bctx, filepath.Dir(path), d.Name())
		if err != nil {
			return err
		}
		if !built {
			problems = append(problems, fmt.Sprintf("%s/%s carries %q lines, but go test does not build it in CI (%s), so its guards never run", rel, d.Name(), publicSurfaceGuardMarker, why))
			return nil
		}
		file, err := parser.ParseFile(fset, path, src, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		want, err := dirPackage(bctx, filepath.Dir(path))
		if err != nil {
			return err
		}
		if want != "" && file.Name.Name != want && file.Name.Name != want+"_test" {
			problems = append(problems, fmt.Sprintf("%s/%s carries %q lines, but its package %s is neither %s nor %s_test, so go test does not build it", rel, d.Name(), publicSurfaceGuardMarker, file.Name.Name, want, want))
			return nil
		}
		testingName := testingImportName(file)
		attached := map[*ast.CommentGroup]bool{}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Doc == nil || !isGoTest(fn, testingName) {
				continue
			}
			for _, line := range strings.Split(fn.Doc.Text(), "\n") {
				if m := guardMarkerLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
					attached[fn.Doc] = true
					// A test CI skips runs no guard either: count none of
					// its markers, and say why.
					if why := ci.skipped(rel, fn.Name.Name); why != "" {
						problems = append(problems, fmt.Sprintf("%s.%s carries %q lines, but CI never runs it (%s), so its guards never run", rel, fn.Name.Name, publicSurfaceGuardMarker, why))
						continue
					}
					markers[m[1]] = append(markers[m[1]], rel+"."+fn.Name.Name)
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

// ciTestFilter is what `make test` leaves out of the CI unit run, read from
// the root Makefile the way citiers_test.go reads ci.yml: go test -skip
// "$(TEST_SKIP)" over `go list ./pkg/... ./cmd/... ./internal/...` with the
// TEST_EXCLUDE packages dropped, plus the TEST_UNIT_PKGS packages. `make
// test-race` runs the same set and drops the RACE_EXCLUDE packages from the go
// list part too. The zero filter leaves nothing out.
type ciTestFilter struct {
	// module is the module path the excluded import paths start with.
	module string
	// root is the module root, where nested modules are looked for; empty
	// for a filter read from a Makefile's text alone, which finds none.
	root string
	// skip holds the top-level part of each alternative of TEST_SKIP, none
	// when it is empty (go test -skip "" skips none).
	skip []*regexp.Regexp
	// exclude is TEST_EXCLUDE, which grep -v -E matches against each
	// import path.
	exclude *regexp.Regexp
	// raceExclude is RACE_EXCLUDE, matched like exclude.
	raceExclude *regexp.Regexp
	// unitPkgs holds the TEST_UNIT_PKGS directories, slash-separated and
	// relative to the module root.
	unitPkgs map[string]bool
}

// ErrMakefileTestFilter is a Makefile whose CI test filter the guard check
// cannot read; the check refuses it rather than assume nothing is skipped.
type ErrMakefileTestFilter struct {
	Variable string
	Reason   string
}

func (e *ErrMakefileTestFilter) Error() string {
	return fmt.Sprintf("Makefile %s: %s", e.Variable, e.Reason)
}

// makefileAssign is one simple assignment line of a Makefile.
var makefileAssign = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*(\+=|:=|::=|\?=|=)\s*(.*)$`)

// loadCITestFilter reads TEST_SKIP, TEST_EXCLUDE, RACE_EXCLUDE and
// TEST_UNIT_PKGS from root's Makefile and the module path from its go.mod.
func loadCITestFilter(root string) (ciTestFilter, error) {
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return ciTestFilter{}, fmt.Errorf("read go.mod: %w", err)
	}
	module, _, err := moduleMajor(gomod)
	if err != nil {
		return ciTestFilter{}, fmt.Errorf("go.mod: %w", err)
	}
	makefile, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		return ciTestFilter{}, fmt.Errorf("read Makefile: %w", err)
	}
	filter, err := parseCITestFilter(module, makefile)
	if err != nil {
		return ciTestFilter{}, err
	}
	filter.root = root
	return filter, nil
}

// parseCITestFilter reads the filter from a Makefile's text. Each variable
// must be assigned once, on one line, without a reference to another make
// variable: the check does not expand make.
func parseCITestFilter(module string, makefile []byte) (ciTestFilter, error) {
	values := map[string]string{"TEST_SKIP": "", "TEST_EXCLUDE": "", "RACE_EXCLUDE": "", "TEST_UNIT_PKGS": ""}
	assigned := map[string]bool{}
	for _, line := range strings.Split(string(makefile), "\n") {
		m := makefileAssign.FindStringSubmatch(strings.TrimRight(line, " \t\r"))
		if m == nil {
			continue
		}
		name, op, value := m[1], m[2], m[3]
		if _, wanted := values[name]; !wanted {
			continue
		}
		switch {
		case assigned[name]:
			return ciTestFilter{}, &ErrMakefileTestFilter{Variable: name, Reason: "assigned more than once"}
		case op == "+=":
			return ciTestFilter{}, &ErrMakefileTestFilter{Variable: name, Reason: "appended to with +="}
		case strings.HasSuffix(value, "\\"):
			return ciTestFilter{}, &ErrMakefileTestFilter{Variable: name, Reason: "continued on the next line"}
		}
		value = strings.ReplaceAll(value, "$$", "\x00")
		if strings.Contains(value, "$") {
			return ciTestFilter{}, &ErrMakefileTestFilter{Variable: name, Reason: "refers to a make variable or function the check does not expand"}
		}
		values[name] = strings.ReplaceAll(value, "\x00", "$")
		assigned[name] = true
	}
	for name := range values {
		if !assigned[name] {
			return ciTestFilter{}, &ErrMakefileTestFilter{Variable: name, Reason: "not assigned"}
		}
	}
	filter := ciTestFilter{module: module, unitPkgs: map[string]bool{}}
	if skip := values["TEST_SKIP"]; skip != "" {
		for _, top := range skipTopLevel(skip) {
			re, err := regexp.Compile(top)
			if err != nil {
				return ciTestFilter{}, &ErrMakefileTestFilter{Variable: "TEST_SKIP", Reason: err.Error()}
			}
			filter.skip = append(filter.skip, re)
		}
	}
	re, err := regexp.Compile(values["TEST_EXCLUDE"])
	if err != nil {
		return ciTestFilter{}, &ErrMakefileTestFilter{Variable: "TEST_EXCLUDE", Reason: err.Error()}
	}
	filter.exclude = re
	re, err = regexp.Compile(values["RACE_EXCLUDE"])
	if err != nil {
		return ciTestFilter{}, &ErrMakefileTestFilter{Variable: "RACE_EXCLUDE", Reason: err.Error()}
	}
	filter.raceExclude = re
	for _, pkg := range strings.Fields(values["TEST_UNIT_PKGS"]) {
		filter.unitPkgs[strings.Trim(strings.TrimPrefix(path.Clean(pkg), "./"), "/")] = true
	}
	return filter, nil
}

// skipTopLevel returns the part of each alternative of a go test -skip
// pattern that go test matches against the top-level test name: the text
// before the alternative's first slash. Like go test it splits at a bar or a
// slash only outside brackets and parentheses. go test runs a test when an
// alternative skips only its subtests; the check counts that test as skipped
// too, because part of its guard does not run.
func skipTopLevel(pattern string) []string {
	var tops []string
	start, brackets, parens, inTop := 0, 0, 0, true
	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; {
		case c == '\\':
			i++
		case c == '[':
			brackets++
		case c == ']':
			// An unmatched ] is legal.
			brackets = max(brackets-1, 0)
		case brackets > 0:
		case c == '(':
			parens++
		case c == ')':
			parens--
		case parens != 0:
		case c == '/' && inTop:
			tops = append(tops, pattern[start:i])
			inTop = false
		case c == '|':
			if inTop {
				tops = append(tops, pattern[start:i])
			}
			start, inTop = i+1, true
		}
	}
	if inTop {
		tops = append(tops, pattern[start:])
	}
	return tops
}

// skipped says why `make test` or `make test-race` never runs test in the
// package at rel (a slash-separated directory under the module root), or ""
// when both run it. A package of the sdk/go module is in neither set: `make
// test-sdk-go` runs that whole module, without the package filters.
func (f ciTestFilter) skipped(rel, test string) string {
	for _, re := range f.skip {
		if re.MatchString(test) {
			return fmt.Sprintf("make test runs go test -skip \"$(TEST_SKIP)\", which matches %s", test)
		}
	}
	if f.exclude == nil || f.unitPkgs[rel] {
		return ""
	}
	if f.discovered(rel, "sdk/go") {
		return ""
	}
	importPath := f.module + "/" + rel
	switch {
	case !f.discovered(rel, "pkg") && !f.discovered(rel, "cmd") && !f.discovered(rel, "internal"):
		return fmt.Sprintf("make test does not run %s: it is outside go list ./pkg/... ./cmd/... ./internal/... and TEST_UNIT_PKGS does not list it", importPath)
	case f.exclude.MatchString(importPath):
		return fmt.Sprintf("make test drops %s: TEST_EXCLUDE matches it and TEST_UNIT_PKGS does not list it", importPath)
	case f.raceExclude.MatchString(importPath):
		return fmt.Sprintf("make test-race drops %s: RACE_EXCLUDE matches it and TEST_UNIT_PKGS does not list it", importPath)
	}
	return ""
}

// TestCITestFilterCoversInternal: a package under internal/ that TEST_EXCLUDE
// drops is reported, as one under pkg/ or cmd/ is, and so is a package outside
// the three trees.
func TestCITestFilterCoversInternal(t *testing.T) {
	filter := ciTestFilter{module: "example.com/x", exclude: regexp.MustCompile(`/d$`), raceExclude: regexp.MustCompile(`^$`)}
	for rel, dropped := range map[string]bool{"pkg/d": true, "cmd/d": true, "internal/d": true, "internal/e": false, "scripts/d": true} {
		if why := filter.skipped(rel, "TestA"); (why != "") != dropped {
			t.Errorf("skipped(%q) = %q, want a reason: %v", rel, why, dropped)
		}
	}
}

// discovered reports whether the go package pattern ./<tree>/... finds a
// package at rel: under tree, with no path element that ... leaves out, not
// vendored, and in the same module as tree. The sdk/go tree is a module of
// its own.
func (f ciTestFilter) discovered(rel, tree string) bool {
	if rel != tree && !strings.HasPrefix(rel, tree+"/") {
		return false
	}
	elems := strings.Split(rel, "/")
	for i, e := range elems {
		if e == "testdata" || strings.HasPrefix(e, "_") || strings.HasPrefix(e, ".") {
			return false
		}
		// A directory named vendor may hold a package itself; the ones
		// below it are vendored.
		if e == "vendor" && i < len(elems)-1 {
			return false
		}
	}
	return !f.inNestedModule(rel, tree)
}

// inNestedModule reports whether a go.mod between tree and rel puts the
// package at rel in another module than the one ./<tree>/... is listed in.
func (f ciTestFilter) inNestedModule(rel, tree string) bool {
	if f.root == "" {
		return false
	}
	for dir := rel; ; dir = path.Dir(dir) {
		if dir == tree && tree == "sdk/go" {
			return false
		}
		info, err := os.Stat(filepath.Join(f.root, filepath.FromSlash(dir), "go.mod"))
		if err == nil && !info.IsDir() {
			return true
		}
		if dir == tree {
			return false
		}
	}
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
// constant in the production Go files under the scan roots, found by its
// name whatever its value, and a problem for each whose value the scan cannot
// resolve.
func findFormatVersionConsts(root string, scanRoots []string) ([]string, []string, error) {
	var found, problems []string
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
			rel = filepath.ToSlash(rel)
			for name := range consts.values {
				if formatVersionName.MatchString(name) {
					found = append(found, rel+"."+name)
				}
			}
			for name, why := range consts.unresolved {
				if formatVersionName.MatchString(name) {
					found = append(found, rel+"."+name)
					problems = append(problems, fmt.Sprintf("format version %s.%s is %s, whose value the scan cannot read: declare it as a literal", rel, name, why))
				}
			}
			return nil
		})
		if err != nil {
			return nil, nil, fmt.Errorf("scan %s for format versions: %w", scan, err)
		}
	}
	sort.Strings(found)
	sort.Strings(problems)
	return found, problems, nil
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

func TestPublicSurface_EveryEntryHasVersionAndGuard(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	list := readSurfaceList(t, root)
	reportProblems(t, validateSurfaceList(root, list))
}

func TestPublicSurface_EveryGuardIsListed(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	list := readSurfaceList(t, root)
	ci, err := loadCITestFilter(root)
	if err != nil {
		t.Fatal(err)
	}
	markers, problems, err := findGuardMarkers(root, ci)
	if err != nil {
		t.Fatal(err)
	}
	if len(markers) == 0 {
		t.Fatal("no guard marker found in the repository: the walk is broken")
	}
	reportProblems(t, append(problems, checkGuardsListed(list, markers)...))
}

// freezeByOtherMeans are the guards that cannot call
// testutil.CheckReleasedGolden, each with the function of its package its test
// must reach, or the test beside it that CI must run.
var freezeByOtherMeans = map[string]struct{ reaches, test string }{
	// sdk/go is a module of its own and cannot import pkg/testutil.
	"sdk-api-diff": {reaches: "releaseProblems"},
	// scripts/check-proto-breaking.sh compares two trees and has no golden file.
	"proto-breaking": {test: "TestProtoBreaking_RaisedVersionFailsWhenFrozen"},
}

// TestPublicSurface_FreezeCoversEveryGuard: every built guard of the list
// reads the freeze switch and compares with the last release.
func TestPublicSurface_FreezeCoversEveryGuard(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	ci, err := loadCITestFilter(root)
	if err != nil {
		t.Fatal(err)
	}
	reportProblems(t, checkFreezeCoverage(root, readSurfaceList(t, root), ci))
}

// checkFreezeCoverage names each built guard whose test does not reach, by
// direct calls within its package, testutil.CheckReleasedGolden with the
// guard's id written out, or what freezeByOtherMeans names in its place.
func checkFreezeCoverage(root string, list surfaceList, ci ciTestFilter) []string {
	bctx, err := ciBuildContext()
	if err != nil {
		return []string{fmt.Sprintf("freeze: %v", err)}
	}
	var problems []string
	for _, g := range list.Guards {
		if g.Status != "built" {
			continue
		}
		dir, test, ok := splitSymbol(g.Test)
		if !ok {
			problems = append(problems, fmt.Sprintf("guard %s: %q does not name a test", g.ID, g.Test))
			continue
		}
		other := freezeByOtherMeans[g.ID]
		if other.test != "" {
			declared, notRun, err := declaredTestFuncs(bctx, ci, root, dir)
			switch {
			case err != nil:
				problems = append(problems, fmt.Sprintf("guard %s: %v", g.ID, err))
			case !declared[other.test]:
				problems = append(problems, fmt.Sprintf("guard %s: %s declares no %s that CI runs %s", g.ID, dir, other.test, notRun[other.test]))
			}
			continue
		}
		calls, compared, err := reachedFrom(bctx, root, dir, test)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("guard %s: %v", g.ID, err))
		case other.reaches != "" && !calls[other.reaches]:
			problems = append(problems, fmt.Sprintf("guard %s: %s does not call %s, so it accepts a break after the freeze", g.ID, g.Test, other.reaches))
		case other.reaches == "" && !compared[g.ID]:
			problems = append(problems, fmt.Sprintf("guard %s: %s does not call testutil.CheckReleasedGolden(t, %q, ...), so it accepts a break after the freeze", g.ID, g.Test, g.ID))
		}
	}
	return problems
}

// reachedFrom follows the direct calls of the function name within the
// package in dir. calls are the package's functions it reaches; compared are
// the guard ids those pass as a literal to testutil.CheckReleasedGolden.
func reachedFrom(bctx build.Context, root, dir, name string) (calls, compared map[string]bool, err error) {
	abs := filepath.Join(root, filepath.FromSlash(dir))
	entries, err := os.ReadDir(abs)
	if err != nil {
		return nil, nil, err
	}
	funcs := map[string]*ast.FuncDecl{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		built, err := bctx.MatchFile(abs, e.Name())
		if err != nil {
			return nil, nil, err
		}
		if !built {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(abs, e.Name()), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, nil, err
		}
		for _, d := range file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Body != nil {
				funcs[fn.Name.Name] = fn
			}
		}
	}
	if funcs[name] == nil {
		return nil, nil, fmt.Errorf("%s declares no %s that CI builds", dir, name)
	}
	calls, compared = map[string]bool{name: true}, map[string]bool{}
	for next := []string{name}; len(next) > 0; next = next[1:] {
		ast.Inspect(funcs[next[0]].Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fun := call.Fun.(type) {
			case *ast.Ident:
				if funcs[fun.Name] != nil && !calls[fun.Name] {
					calls[fun.Name] = true
					next = append(next, fun.Name)
				}
			case *ast.SelectorExpr:
				pkg, ok := fun.X.(*ast.Ident)
				if !ok || pkg.Name != "testutil" || fun.Sel.Name != "CheckReleasedGolden" || len(call.Args) < 2 {
					break
				}
				if id, ok := call.Args[1].(*ast.BasicLit); ok && id.Kind == token.STRING {
					if value, err := strconv.Unquote(id.Value); err == nil {
						compared[value] = true
					}
				}
			}
			return true
		})
	}
	return calls, compared, nil
}

// TestPublicSurface_FreezeCoverageRefusals shows which guards
// checkFreezeCoverage refuses.
func TestPublicSurface_FreezeCoverageRefusals(t *testing.T) {
	const head = "package fake\n\nimport \"testing\"\n\n"
	root := writeFixture(t, map[string]string{
		"go.mod":   "module example.com/fake\n\ngo 1.22\n",
		"Makefile": "TEST_SKIP := TestOther\nTEST_EXCLUDE := pkg/dropped$$\nRACE_EXCLUDE := pkg/raced$$\nTEST_UNIT_PKGS := ./pkg/a/\n",
		"pkg/a/a_test.go": head +
			"func TestDirect(t *testing.T) { testutil.CheckReleasedGolden(t, \"direct\", nil, \"a.golden\") }\n\n" +
			"func TestHelper(t *testing.T) { compare(t) }\n\n" +
			"func compare(t *testing.T) { testutil.CheckReleasedGolden(t, \"helper\", nil, \"a.golden\") }\n\n" +
			"func TestNone(t *testing.T) {}\n\n" +
			"func TestOtherID(t *testing.T) { testutil.CheckReleasedGolden(t, \"direct\", nil, \"a.golden\") }\n",
	})
	ci, err := loadCITestFilter(root)
	if err != nil {
		t.Fatal(err)
	}
	guard := func(id, test string) guardEntry { return guardEntry{ID: id, Status: "built", Test: "pkg/a." + test} }
	problems := checkFreezeCoverage(root, surfaceList{Guards: []guardEntry{
		guard("direct", "TestDirect"),
		guard("helper", "TestHelper"),
		guard("none", "TestNone"),
		guard("other-id", "TestOtherID"),
		guard("no-test", "TestAbsent"),
		guard("sdk-api-diff", "TestNone"),
		guard("proto-breaking", "TestNone"),
		{ID: "later", Status: "planned", Plan: "slice 9"},
	}}, ci)
	for _, want := range []string{
		`guard none: pkg/a.TestNone does not call testutil.CheckReleasedGolden(t, "none", ...)`,
		`guard other-id: pkg/a.TestOtherID does not call testutil.CheckReleasedGolden(t, "other-id", ...)`,
		"guard no-test: pkg/a declares no TestAbsent that CI builds",
		"guard sdk-api-diff: pkg/a.TestNone does not call releaseProblems",
		"guard proto-breaking: pkg/a declares no TestProtoBreaking_RaisedVersionFailsWhenFrozen that CI runs",
	} {
		requireProblem(t, problems, want)
	}
	if len(problems) != 5 {
		t.Fatalf("want exactly the five problems, got %q", problems)
	}
}

func TestPublicSurface_VersionedFormatsAreListed(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	list := readSurfaceList(t, root)
	found, problems, err := findFormatVersionConsts(root, formatScanRoots)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) == 0 {
		t.Fatal("no format version constant found under pkg/ and sdk/go/: the scan is broken")
	}
	reportProblems(t, append(problems, checkFormatsListed(list, found)...))
}

// TestPublicSurface_HostManifestIsListed: the host attestation manifest the
// attestation service persists and returns is a listed surface, read from
// manifest.HostManifestVersion; without its entry the format check fails.
func TestPublicSurface_HostManifestIsListed(t *testing.T) {
	const symbol = "pkg/attestation/manifest.HostManifestVersion"
	root := moduleRoot(t)
	list := readSurfaceList(t, root)
	found, _, err := findFormatVersionConsts(root, []string{"pkg/attestation/manifest"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(found, symbol) {
		t.Fatalf("the scan does not find %s: found %v", symbol, found)
	}
	if p := checkFormatsListed(list, found); len(p) != 0 {
		t.Fatalf("the list does not cover the host manifest: %q", p)
	}
	kept := list.Surfaces[:0:0]
	for _, s := range list.Surfaces {
		if s.VersionSource != "const:"+symbol {
			kept = append(kept, s)
		}
	}
	if len(kept) != len(list.Surfaces)-1 {
		t.Fatalf("want exactly one surface read from %s, got %d", symbol, len(list.Surfaces)-len(kept))
	}
	list.Surfaces = kept
	requireProblem(t, checkFormatsListed(list, found), "format version "+symbol+" is not in")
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
		"VERSION":                 "0.1.0-alpha\n",
		"go.mod":                  "module example.com/x\n\ngo 1.22\n\nrequire (\n\texample.com/other v1.2.0\n\texample.com/x/sdk/go v0.1.0-alpha // indirect\n)\n",
		"proto/a.proto":           "syntax = \"proto3\";\npackage x.v1;\n",
		"proto/b.proto":           "syntax = \"proto3\";\npackage x.v1;\n",
	})
}

func fixtureList() surfaceList {
	frozen := false
	return surfaceList{
		Frozen: &frozen,
		Surfaces: []surfaceEntry{
			{Name: "blob-store", Description: "d", Version: "3", VersionSource: "const:pkg/store.blobStoreVersion", Owner: "pkg/store", Guard: "blob-golden"},
			{Name: "sdk", Description: "d", Version: "v0", VersionSource: "module:sdk/go", Owner: "sdk/go", Guard: "later"},
			{Name: "api", Description: "d", Version: "v1", VersionSource: "proto-package:proto", Owner: "proto", Guard: "later"},
			{Name: "cli", Description: "d", Version: versionRelease, Owner: "pkg/store", Guard: "later"},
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
	markers, p, err := findGuardMarkers(root, ciTestFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if p = append(p, checkGuardsListed(list, markers)...); len(p) != 0 {
		t.Fatalf("clean fixture guards: %q", p)
	}
	found, unresolved, err := findFormatVersionConsts(root, []string{"pkg", "sdk/go"})
	if err != nil {
		t.Fatal(err)
	}
	if len(unresolved) != 0 {
		t.Fatalf("clean fixture unresolved formats: %q", unresolved)
	}
	if want := []string{"pkg/cache.cacheFileVersion", "pkg/store.blobStoreVersion"}; strings.Join(found, ",") != strings.Join(want, ",") {
		t.Fatalf("found %v, want %v", found, want)
	}
	if p := checkFormatsListed(list, found); len(p) != 0 {
		t.Fatalf("clean fixture formats: %q", p)
	}
}

// TestPublicSurface_LevelFieldRefused: every listed surface is stable, so an
// entry that carries the key level is refused by the surface's name, whatever
// the level is and however the entry comes by it.
func TestPublicSurface_LevelFieldRefused(t *testing.T) {
	const list = "frozen: false\nsurfaces:\n  - name: other\n    version: v1\n  - name: blob-store\n    version: \"3\"\n"
	if _, err := loadSurfaceList([]byte(list)); err != nil {
		t.Fatalf("a list with no level: %v", err)
	}
	for name, field := range map[string]string{
		"stable":    "    level: stable\n",
		"preview":   "    level: preview\n",
		"unknown":   "    level: beta\n",
		"empty":     "    level: \"\"\n",
		"no value":  "    level:\n",
		"a mapping": "    level: {after: v2}\n",
		"merged":    "    <<: {level: preview}\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadSurfaceList([]byte(list + field))
			if err == nil {
				t.Fatal("an entry with a level was accepted")
			}
			requireProblem(t, []string{err.Error()}, `surface "blob-store" has the key level`)
		})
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
		{"no description", func(l *surfaceList) { l.Surfaces[0].Description = "" }, "no description"},
		{"missing owner", func(l *surfaceList) { l.Surfaces[0].Owner = "pkg/gone" }, "not a directory"},
		{"duplicate name", func(l *surfaceList) { l.Surfaces[1].Name = "blob-store" }, "listed twice"},
		{"const version differs", func(l *surfaceList) { l.Surfaces[0].Version = "2" }, "is \"3\""},
		{"const missing", func(l *surfaceList) { l.Surfaces[0].VersionSource = "const:pkg/store.goneVersion" }, "not found"},
		{"no source", func(l *surfaceList) { l.Surfaces[0].VersionSource = "" }, "no version_source"},
		{"unknown source kind", func(l *surfaceList) { l.Surfaces[0].VersionSource = "env:X" }, "unknown version_source kind"},
		{"module major differs", func(l *surfaceList) { l.Surfaces[1].Version = "v2" }, "(major v0)"},
		{"sdk v1 for a v0 release", func(l *surfaceList) { l.Surfaces[1].Version = "v1" }, "the release of example.com/x/sdk/go is v0.1.0-alpha (major v0)"},
		{"proto version differs", func(l *surfaceList) { l.Surfaces[2].Version = "v2" }, "are \"v1\""},
		{"release with source", func(l *surfaceList) { l.Surfaces[3].VersionSource = "module:sdk/go" }, "versioned with the release"},
		{"planned guard without plan", func(l *surfaceList) { l.Guards[1].Plan = "" }, "names no plan"},
		{"built guard without test", func(l *surfaceList) { l.Guards[0].Test = "" }, "names no test"},
		{"unknown guard status", func(l *surfaceList) { l.Guards[1].Status = "maybe" }, "status \"maybe\""},
		{"unused guard", func(l *surfaceList) {
			l.Guards = append(l.Guards, guardEntry{ID: "spare", Status: "planned", Plan: "p"})
		}, "guards no listed surface"},
		{"internal without reason", func(l *surfaceList) { l.Internal[0].Reason = "" }, "gives no reason"},
		{"stale internal", func(l *surfaceList) { l.Internal[0].Symbol = "pkg/cache.goneVersion" }, "names no constant"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			list := fixtureList()
			tc.mutate(&list)
			requireProblem(t, validateSurfaceList(root, list), tc.want)
		})
	}
}

// TestPublicSurface_ModuleVersionRefusals: a module surface's version is the
// major of the release the repository requires, and its module path must
// allow that major.
func TestPublicSurface_ModuleVersionRefusals(t *testing.T) {
	sdk := surfaceEntry{Name: "sdk", Version: "v0", VersionSource: "module:sdk/go"}
	t.Run("v1 listed for a v0 release", func(t *testing.T) {
		root := fixtureTree(t)
		s := sdk
		s.Version = "v1"
		if p := checkVersionSource(root, s); !strings.Contains(p, "is v0.1.0-alpha (major v0)") {
			t.Fatalf("v1 for a v0 release: got %q", p)
		}
		if p := checkVersionSource(root, sdk); p != "" {
			t.Fatalf("v0 for a v0 release: %q", p)
		}
	})
	t.Run("v0 listed for a v1 release", func(t *testing.T) {
		root := writeFixture(t, map[string]string{
			"sdk/go/go.mod": "module example.com/x/sdk/go\n",
			"go.mod":        "module example.com/x\n\nrequire example.com/x/sdk/go v1.0.0\n",
			"VERSION":       "1.0.0\n",
		})
		if p := checkVersionSource(root, sdk); !strings.Contains(p, "is v1.0.0 (major v1)") {
			t.Fatalf("v0 for a v1 release: got %q", p)
		}
		s := sdk
		s.Version = "v1"
		if p := checkVersionSource(root, s); p != "" {
			t.Fatalf("v1 for a v1 release: %q", p)
		}
	})
	t.Run("v2 release on an unsuffixed path", func(t *testing.T) {
		root := writeFixture(t, map[string]string{
			"sdk/go/go.mod": "module example.com/x/sdk/go\n",
			"go.mod":        "module example.com/x\n\nrequire example.com/x/sdk/go v2.0.0+incompatible\n",
			"VERSION":       "2.0.0+incompatible\n",
		})
		s := sdk
		s.Version = "v2"
		if p := checkVersionSource(root, s); !strings.Contains(p, "allows [v0 v1]") {
			t.Fatalf("v2 on an unsuffixed path: got %q", p)
		}
	})
	t.Run("release not required", func(t *testing.T) {
		root := writeFixture(t, map[string]string{
			"sdk/go/go.mod": "module example.com/x/sdk/go\n",
			"go.mod":        "module example.com/x\n",
			"VERSION":       "0.1.0-alpha\n",
		})
		if p := checkVersionSource(root, sdk); !strings.Contains(p, "go.mod requires no example.com/x/sdk/go") {
			t.Fatalf("no release: got %q", p)
		}
	})
	// The root go.mod replaces the SDK with ./sdk/go, so its require line
	// builds nothing: a pin moved to v1.0.0 with the list moved to v1 must
	// not pass while VERSION, the release that is tagged and published,
	// stays at 0.1.0-alpha (#3419).
	t.Run("pin disagrees with VERSION", func(t *testing.T) {
		root := writeFixture(t, map[string]string{
			"sdk/go/go.mod": "module example.com/x/sdk/go\n",
			"go.mod":        "module example.com/x\n\nrequire example.com/x/sdk/go v1.0.0\n\nreplace example.com/x/sdk/go => ./sdk/go\n",
			"VERSION":       "0.1.0-alpha\n",
		})
		s := sdk
		s.Version = "v1"
		if p := checkVersionSource(root, s); !strings.Contains(p, "the release of example.com/x/sdk/go is v0.1.0-alpha (major v0)") {
			t.Fatalf("v1 listed with a v1 pin for a v0 VERSION: got %q", p)
		}
		if p := checkVersionSource(root, sdk); !strings.Contains(p, "go.mod pins example.com/x/sdk/go v1.0.0, the lockstep release (VERSION) is v0.1.0-alpha") {
			t.Fatalf("v0 listed with a pin that drifted from VERSION: got %q", p)
		}
	})
	t.Run("no VERSION", func(t *testing.T) {
		root := writeFixture(t, map[string]string{
			"sdk/go/go.mod": "module example.com/x/sdk/go\n",
			"go.mod":        "module example.com/x\n\nrequire example.com/x/sdk/go v0.1.0-alpha\n",
		})
		if p := checkVersionSource(root, sdk); !strings.Contains(p, "read VERSION") {
			t.Fatalf("no VERSION: got %q", p)
		}
	})
}

func TestPublicSurface_GuardRefusals(t *testing.T) {
	t.Run("marker not listed", func(t *testing.T) {
		list := fixtureList()
		list.Guards[0].ID = "renamed"
		root := fixtureTree(t)
		markers, _, err := findGuardMarkers(root, ciTestFilter{})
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
		markers, _, err := findGuardMarkers(fixtureTree(t), ciTestFilter{})
		if err != nil {
			t.Fatal(err)
		}
		requireProblem(t, checkGuardsListed(list, markers), "but the list says \"planned\"")
	})
	t.Run("wrong test named", func(t *testing.T) {
		list := fixtureList()
		list.Guards[0].Test = "pkg/store.TestOther"
		markers, _, err := findGuardMarkers(fixtureTree(t), ciTestFilter{})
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
		markers, _, err := findGuardMarkers(root, ciTestFilter{})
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
		markers, problems, err := findGuardMarkers(root, ciTestFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(markers) != 0 {
			t.Fatalf("a marker on a var was taken as a guard: %v", markers)
		}
		requireProblem(t, problems, "is not in a test function's doc comment")
	})
	t.Run("marker on a function go test does not run", func(t *testing.T) {
		for name, fn := range map[string]string{
			"lower-case after Test": "func Testhelpers(t *testing.T) {}",
			"no parameter":          "func TestA() {}",
			"benchmark parameter":   "func TestA(b *testing.B) {}",
			"a result":              "func TestA(t *testing.T) error { return nil }",
			"two parameters":        "func TestA(t *testing.T, n int) {}",
			"a method":              "func (x) TestA(t *testing.T) {}",
			"another package's T":   "func TestA(t *other.T) {}",
		} {
			t.Run(name, func(t *testing.T) {
				root := writeFixture(t, map[string]string{
					"a/a_test.go": "package a\n\nimport \"testing\"\n\ntype x struct{}\n\nvar _ testing.TB\n\n// Public surface guard: g.\n" + fn + "\n",
				})
				markers, problems, err := findGuardMarkers(root, ciTestFilter{})
				if err != nil {
					t.Fatal(err)
				}
				if len(markers) != 0 {
					t.Fatalf("a marker on %q was taken as a guard: %v", fn, markers)
				}
				requireProblem(t, problems, "is not in a test function's doc comment")
			})
		}
	})
	t.Run("marker on a test under a renamed testing import", func(t *testing.T) {
		root := writeFixture(t, map[string]string{
			"a/a_test.go": "package a\n\nimport tt \"testing\"\n\n// Public surface guard: g.\nfunc Test(t *tt.T) {}\n\n// Public surface guard: h.\nfunc Test_h(t *tt.T) {}\n",
		})
		markers, problems, err := findGuardMarkers(root, ciTestFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(problems) != 0 || strings.Join(markers["g"], ",") != "a.Test" || strings.Join(markers["h"], ",") != "a.Test_h" {
			t.Fatalf("markers %v, problems %q", markers, problems)
		}
	})
	t.Run("marker in a file go test does not build", func(t *testing.T) {
		const guarded = "import \"testing\"\n\n// Public surface guard: g.\nfunc TestA(t *testing.T) {}\n"
		for name, tc := range map[string]struct {
			files map[string]string
			want  string
		}{
			"name begins with _": {
				files: map[string]string{"a/a.go": "package a\n", "a/_guard_test.go": "package a\n\n" + guarded},
				want:  "begins with _ or .",
			},
			"name begins with .": {
				files: map[string]string{"a/a.go": "package a\n", "a/.guard_test.go": "package a\n\n" + guarded},
				want:  "begins with _ or .",
			},
			"a tag CI does not set": {
				files: map[string]string{"a/a.go": "package a\n", "a/a_test.go": "//go:build nope\n\npackage a\n\n" + guarded},
				want:  "build constraint",
			},
			"another GOOS": {
				files: map[string]string{"a/a.go": "package a\n", "a/a_windows_test.go": "package a\n\n" + guarded},
				want:  "build constraint",
			},
			"another package": {
				files: map[string]string{"a/a.go": "package a\n", "a/a_test.go": "package b\n\n" + guarded},
				want:  "is neither a nor a_test",
			},
		} {
			t.Run(name, func(t *testing.T) {
				markers, problems, err := findGuardMarkers(writeFixture(t, tc.files), ciTestFilter{})
				if err != nil {
					t.Fatal(err)
				}
				if len(markers) != 0 {
					t.Fatalf("a marker go test never runs was taken as a guard: %v", markers)
				}
				requireProblem(t, problems, tc.want)
			})
		}
	})
	t.Run("marker on a test CI skips", func(t *testing.T) {
		const guarded = "package a\n\nimport \"testing\"\n\n// Public surface guard: g.\nfunc TestA_Golden(t *testing.T) {}\n"
		const gomod = "module example.com/x\n\ngo 1.22\n"
		for name, tc := range map[string]struct {
			makefile string
			want     string
		}{
			"TEST_SKIP names the test": {
				makefile: "TEST_SKIP := TestOther|TestA_Golden\nTEST_EXCLUDE := test/integration\nRACE_EXCLUDE := ^$$\nTEST_UNIT_PKGS := ./pkg/b/\n",
				want:     "pkg/a.TestA_Golden carries \"Public surface guard:\" lines, but CI never runs it (make test runs go test -skip",
			},
			"TEST_EXCLUDE drops the package": {
				makefile: "TEST_SKIP := TestOther\nTEST_EXCLUDE := test/integration|pkg/a$$\nRACE_EXCLUDE := ^$$\nTEST_UNIT_PKGS := ./pkg/b/\n",
				want:     "make test drops example.com/x/pkg/a: TEST_EXCLUDE matches it",
			},
			"RACE_EXCLUDE drops the package": {
				makefile: "TEST_SKIP := TestOther\nTEST_EXCLUDE := test/integration\nRACE_EXCLUDE := pkg/a$$\nTEST_UNIT_PKGS := ./pkg/b/\n",
				want:     "make test-race drops example.com/x/pkg/a: RACE_EXCLUDE matches it",
			},
		} {
			t.Run(name, func(t *testing.T) {
				root := writeFixture(t, map[string]string{"go.mod": gomod, "Makefile": tc.makefile, "pkg/a/a.go": "package a\n", "pkg/a/a_test.go": guarded})
				ci, err := loadCITestFilter(root)
				if err != nil {
					t.Fatal(err)
				}
				markers, problems, err := findGuardMarkers(root, ci)
				if err != nil {
					t.Fatal(err)
				}
				if len(markers) != 0 {
					t.Fatalf("a marker CI never runs was taken as a guard: %v", markers)
				}
				requireProblem(t, problems, tc.want)
			})
		}
		t.Run("TEST_UNIT_PKGS adds an excluded package back", func(t *testing.T) {
			root := writeFixture(t, map[string]string{
				"go.mod":          gomod,
				"Makefile":        "TEST_SKIP := TestOther\nTEST_EXCLUDE := pkg/a$$\nRACE_EXCLUDE := ^$$\nTEST_UNIT_PKGS := ./pkg/b/ ./pkg/a/\n",
				"pkg/a/a.go":      "package a\n",
				"pkg/a/a_test.go": guarded,
			})
			ci, err := loadCITestFilter(root)
			if err != nil {
				t.Fatal(err)
			}
			markers, problems, err := findGuardMarkers(root, ci)
			if err != nil {
				t.Fatal(err)
			}
			if len(problems) != 0 || strings.Join(markers["g"], ",") != "pkg/a.TestA_Golden" {
				t.Fatalf("markers %v, problems %q", markers, problems)
			}
		})
		t.Run("a package of the sdk/go module runs in test-sdk-go", func(t *testing.T) {
			ci, err := parseCITestFilter("example.com/x", []byte("TEST_SKIP := TestOther\nTEST_EXCLUDE := sdk/go/gen\nRACE_EXCLUDE := ^$$\nTEST_UNIT_PKGS := ./pkg/b/\n"))
			if err != nil {
				t.Fatal(err)
			}
			if why := ci.skipped("sdk/go/internal/a", "TestA"); why != "" {
				t.Fatalf("sdk/go/internal/a: %s", why)
			}
			if why := ci.skipped("sdk/go/testdata/a", "TestA"); why == "" {
				t.Fatal("no command runs a package under testdata")
			}
		})
		t.Run("a go.mod between the discovery root and the guard", func(t *testing.T) {
			for name, tc := range map[string]struct {
				gomod string // the directory with the extra go.mod
				dir   string // the directory with the guard
				runs  bool
			}{
				"the package itself below pkg":    {gomod: "pkg/a", dir: "pkg/a"},
				"a parent below pkg":              {gomod: "pkg/a", dir: "pkg/a/b/c"},
				"pkg itself":                      {gomod: "pkg", dir: "pkg/a"},
				"the package itself below cmd":    {gomod: "cmd/a", dir: "cmd/a"},
				"a parent below cmd":              {gomod: "cmd/a", dir: "cmd/a/b"},
				"the package itself below sdk/go": {gomod: "sdk/go/a", dir: "sdk/go/a"},
				"a parent below sdk/go":           {gomod: "sdk/go/a", dir: "sdk/go/a/b"},
				"the SDK module, its root":        {gomod: "sdk/go", dir: "sdk/go", runs: true},
				"the SDK module, a package":       {gomod: "sdk/go", dir: "sdk/go/a/b", runs: true},
				"a sibling of the package":        {gomod: "pkg/b", dir: "pkg/a", runs: true},
			} {
				t.Run(name, func(t *testing.T) {
					files := map[string]string{
						"go.mod":                gomod,
						"Makefile":              "TEST_SKIP := TestOther\nTEST_EXCLUDE := test/integration\nRACE_EXCLUDE := ^$$\nTEST_UNIT_PKGS := ./pkg/unit/\n",
						"sdk/go/go.mod":         "module example.com/x/sdk/go\n\ngo 1.22\n",
						tc.dir + "/a.go":        "package a\n",
						tc.dir + "/a_test.go":   guarded,
						tc.gomod + "/go.mod":    "module example.com/nested\n\ngo 1.22\n",
						tc.gomod + "/nested.go": "package a\n",
					}
					root := writeFixture(t, files)
					ci, err := loadCITestFilter(root)
					if err != nil {
						t.Fatal(err)
					}
					markers, problems, err := findGuardMarkers(root, ci)
					if err != nil {
						t.Fatal(err)
					}
					if tc.runs {
						if len(problems) != 0 || strings.Join(markers["g"], ",") != tc.dir+".TestA_Golden" {
							t.Fatalf("markers %v, problems %q", markers, problems)
						}
						return
					}
					if len(markers) != 0 {
						t.Fatalf("a guard in a nested module was taken as a guard: %v", markers)
					}
					requireProblem(t, problems, "make test does not run example.com/x/"+tc.dir+": it is outside go list")
				})
			}
		})
		t.Run("TEST_SKIP with subtest patterns", func(t *testing.T) {
			const format = "TestFormat_UnknownVersionIsTypedError"
			for name, tc := range map[string]struct {
				skip    string
				test    string
				skipped bool
			}{
				"alternative after a subtest pattern": {skip: "TestOther/subcase|" + format, test: format, skipped: true},
				"alternative before one":              {skip: format + "|TestOther/subcase", test: format, skipped: true},
				"subtest part is no top-level name":   {skip: "TestOther/" + format, test: format},
				"second slash of an alternative":      {skip: "TestOther/a/" + format + "|TestLast", test: format},
				"subtests of the test itself":         {skip: "TestOther|" + format + "/subcase", test: format, skipped: true},
				"slash and bar in brackets":           {skip: "TestOther[/|]x|" + format, test: format, skipped: true},
				"bar in parentheses":                  {skip: "Test(Other|Format)_Unknown", test: format, skipped: true},
				"slash in parentheses":                {skip: "Test(Other/a|Format)_Unknown", test: format, skipped: true},
				"escaped bracket":                     {skip: "TestOther\\[/a|" + format, test: format, skipped: true},
				"no alternative matches":              {skip: "TestOther/subcase|TestLast", test: format},
			} {
				t.Run(name, func(t *testing.T) {
					ci, err := parseCITestFilter("example.com/x", []byte("TEST_SKIP := "+tc.skip+"\nTEST_EXCLUDE := test/integration\nRACE_EXCLUDE := ^$$\nTEST_UNIT_PKGS := ./pkg/b/\n"))
					if err != nil {
						t.Fatal(err)
					}
					if why := ci.skipped("pkg/a", tc.test); (why != "") != tc.skipped {
						t.Fatalf("TEST_SKIP %q: skipped(%s) = %q, want skipped %t", tc.skip, tc.test, why, tc.skipped)
					}
				})
			}
		})
		t.Run("a Makefile filter the check cannot read", func(t *testing.T) {
			for name, makefile := range map[string]string{
				"no TEST_SKIP":            "TEST_EXCLUDE := x\nRACE_EXCLUDE := ^$$\nTEST_UNIT_PKGS := ./pkg/b/\n",
				"assigned twice":          "TEST_SKIP := A\nTEST_SKIP := B\nTEST_EXCLUDE := x\nRACE_EXCLUDE := ^$$\nTEST_UNIT_PKGS := ./pkg/b/\n",
				"appended to":             "TEST_SKIP := A\nTEST_SKIP += B\nTEST_EXCLUDE := x\nRACE_EXCLUDE := ^$$\nTEST_UNIT_PKGS := ./pkg/b/\n",
				"a make variable":         "TEST_SKIP := A\nTEST_EXCLUDE := $(OTHER)\nRACE_EXCLUDE := ^$$\nTEST_UNIT_PKGS := ./pkg/b/\n",
				"a continued line":        "TEST_SKIP := A\nTEST_EXCLUDE := x\nRACE_EXCLUDE := ^$$\nTEST_UNIT_PKGS := ./pkg/b/ \\\n\t./pkg/a/\n",
				"no RACE_EXCLUDE":         "TEST_SKIP := A\nTEST_EXCLUDE := x\nTEST_UNIT_PKGS := ./pkg/b/\n",
				"an invalid RACE_EXCLUDE": "TEST_SKIP := A\nTEST_EXCLUDE := x\nRACE_EXCLUDE := (\nTEST_UNIT_PKGS := ./pkg/b/\n",
				"an invalid TEST_SKIP":    "TEST_SKIP := (\nTEST_EXCLUDE := x\nRACE_EXCLUDE := ^$$\nTEST_UNIT_PKGS := ./pkg/b/\n",
			} {
				t.Run(name, func(t *testing.T) {
					_, err := loadCITestFilter(writeFixture(t, map[string]string{"go.mod": gomod, "Makefile": makefile}))
					var filterErr *ErrMakefileTestFilter
					if !errors.As(err, &filterErr) {
						t.Fatalf("want an *ErrMakefileTestFilter, got %v", err)
					}
				})
			}
		})
	})
	t.Run("marker under a constraint the run satisfies", func(t *testing.T) {
		root := writeFixture(t, map[string]string{
			"a/a.go":      "package a\n",
			"a/a_test.go": "//go:build !nope && " + runtime.GOOS + "\n\npackage a_test\n\nimport \"testing\"\n\n// Public surface guard: g.\nfunc TestA(t *testing.T) {}\n",
		})
		markers, problems, err := findGuardMarkers(root, ciTestFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(problems) != 0 || strings.Join(markers["g"], ",") != "a.TestA" {
			t.Fatalf("markers %v, problems %q", markers, problems)
		}
	})
}

func TestPublicSurface_FormatRefusals(t *testing.T) {
	root := fixtureTree(t)
	found, _, err := findFormatVersionConsts(root, []string{"pkg"})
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
		got, _, err := findFormatVersionConsts(planted, []string{"pkg"})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(got, ",") != "pkg/seed.SeedFormatVersion,pkg/seed.imageLayerVersion" {
			t.Fatalf("found %v, want pkg/seed.SeedFormatVersion and pkg/seed.imageLayerVersion", got)
		}
		requireProblem(t, checkFormatsListed(fixtureList(), got), "pkg/seed.SeedFormatVersion is not in")
	})
	t.Run("format declared as a constant expression", func(t *testing.T) {
		planted := writeFixture(t, map[string]string{
			"pkg/seed/seed.go": "package seed\n\nimport \"example.com/other\"\n\nconst currentVersion = 3\n\n" +
				"const SeedFormatVersion = currentVersion\n\nconst wrapFileVersion = uint8(currentVersion)\n\n" +
				"const (\n\tjournalRecordVersion = iota\n\tbackupFormatVersion\n)\n\n" +
				"const exportStateVersion = other.Version\n\nconst snapshotFileVersion = currentVersion + 1\n",
		})
		got, problems, err := findFormatVersionConsts(planted, []string{"pkg"})
		if err != nil {
			t.Fatal(err)
		}
		want := "pkg/seed.SeedFormatVersion,pkg/seed.backupFormatVersion,pkg/seed.exportStateVersion," +
			"pkg/seed.journalRecordVersion,pkg/seed.snapshotFileVersion,pkg/seed.wrapFileVersion"
		if strings.Join(got, ",") != want {
			t.Fatalf("found %v, want %s", got, want)
		}
		requireProblem(t, checkFormatsListed(fixtureList(), got), "pkg/seed.SeedFormatVersion is not in")
		requireProblem(t, problems, "pkg/seed.journalRecordVersion is iota")
		requireProblem(t, problems, "pkg/seed.backupFormatVersion is an implicit repetition")
		requireProblem(t, problems, "pkg/seed.exportStateVersion is an expression the scan does not evaluate")
		requireProblem(t, problems, "pkg/seed.snapshotFileVersion is an expression the scan does not evaluate")
		if len(problems) != 4 {
			t.Fatalf("want 4 unresolved formats, got %q", problems)
		}
		consts, err := constLiterals(filepath.Join(planted, "pkg", "seed"))
		if err != nil {
			t.Fatal(err)
		}
		if consts.values["SeedFormatVersion"] != "3" || consts.values["wrapFileVersion"] != "3" {
			t.Fatalf("a name of a constant did not resolve: %v", consts.values)
		}
		list := fixtureList()
		list.Surfaces[0].VersionSource = "const:pkg/seed.journalRecordVersion"
		list.Surfaces[0].Owner = "pkg/seed"
		requireProblem(t, validateSurfaceList(planted, list), "whose value the scan cannot read")
	})
	// A one-argument call is not a conversion by its shape: len(digits) is 2
	// where digits is "12", so reading the argument would list "12" as the
	// value (#3419).
	t.Run("one-argument call whose result differs from its argument", func(t *testing.T) {
		planted := writeFixture(t, map[string]string{
			"pkg/seed/seed.go": "package seed\n\ntype Tag string\n\ntype Wide = Tag\n\n" +
				"const digits = \"12\"\n\nconst lengthRecordVersion = len(digits)\n\n" +
				"const kindFormatVersion = string(65)\n\n" +
				"const tagFileVersion = Tag(\"1.0\")\n\nconst wideFileVersion = Wide(digits)\n\nconst byteFileVersion = uint8(1)\n",
		})
		consts, err := constLiterals(filepath.Join(planted, "pkg", "seed"))
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]string{"tagFileVersion": "1.0", "wideFileVersion": "12", "byteFileVersion": "1"} {
			if got := consts.values[name]; got != want {
				t.Fatalf("%s = %q, want %q (values %v, unresolved %v)", name, got, want, consts.values, consts.unresolved)
			}
		}
		for name, want := range map[string]string{
			"lengthRecordVersion": "a call the scan does not evaluate (len)",
			"kindFormatVersion":   "a conversion to string that changes the value's kind",
		} {
			if v, ok := consts.values[name]; ok {
				t.Fatalf("%s read as %q", name, v)
			}
			if got := consts.unresolved[name]; got != want {
				t.Fatalf("%s unresolved as %q, want %q", name, got, want)
			}
		}
		list := fixtureList()
		list.Surfaces[0].VersionSource = "const:pkg/seed.lengthRecordVersion"
		list.Surfaces[0].Owner = "pkg/seed"
		list.Surfaces[0].Version = "12"
		requireProblem(t, validateSurfaceList(planted, list), "constant pkg/seed.lengthRecordVersion is a call the scan does not evaluate (len), whose value the scan cannot read")
	})
	t.Run("a name declared in more than one file", func(t *testing.T) {
		planted := writeFixture(t, map[string]string{
			"pkg/seed/seed_linux.go": "package seed\n\ntype Tag string\n\nconst platformFormatVersion = 1\n",
			"pkg/seed/seed_other.go": "//go:build !linux\n\npackage seed\n\ntype Tag int\n\nconst platformFormatVersion = 2\n",
			"pkg/seed/seed.go": "package seed\n\nconst aliasFormatVersion = platformFormatVersion\n\n" +
				"const tagFileVersion = Tag(\"1\")\n\nconst onceFileVersion = 3\n",
		})
		consts, err := constLiterals(filepath.Join(planted, "pkg", "seed"))
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]string{
			"platformFormatVersion": "the name platformFormatVersion, which is declared in more than one file (seed_linux.go, seed_other.go)",
			"aliasFormatVersion":    "the name platformFormatVersion, which is declared in more than one file (seed_linux.go, seed_other.go)",
			"tagFileVersion":        "the name Tag, which is declared in more than one file (seed_linux.go, seed_other.go)",
		} {
			if v, ok := consts.values[name]; ok {
				t.Fatalf("%s read as %q", name, v)
			}
			if got := consts.unresolved[name]; got != want {
				t.Fatalf("%s unresolved as %q, want %q", name, got, want)
			}
		}
		if consts.values["onceFileVersion"] != "3" {
			t.Fatalf("a constant declared once did not resolve: %v", consts.values)
		}
		_, problems, err := findFormatVersionConsts(planted, []string{"pkg"})
		if err != nil {
			t.Fatal(err)
		}
		requireProblem(t, problems, "format version pkg/seed.platformFormatVersion is the name platformFormatVersion, which is declared in more than one file")
	})
	t.Run("a float conversion and a non-decimal integer", func(t *testing.T) {
		planted := writeFixture(t, map[string]string{
			"pkg/seed/seed.go": "package seed\n\ntype Ratio float64\n\n" +
				"const floatFileVersion = float64(1.5)\n\nconst ratioFileVersion = Ratio(2.0)\n\nconst wideFormatVersion = float32(2)\n\n" +
				"const hexFileVersion = 0x2\n\nconst octalFileVersion = uint8(0o10)\n\nconst binaryFileVersion = 0b11\n\nconst groupedFileVersion = 1_000\n",
		})
		consts, err := constLiterals(filepath.Join(planted, "pkg", "seed"))
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]string{"hexFileVersion": "2", "octalFileVersion": "8", "binaryFileVersion": "3", "groupedFileVersion": "1000"} {
			if got := consts.values[name]; got != want {
				t.Fatalf("%s = %q, want %q (values %v, unresolved %v)", name, got, want, consts.values, consts.unresolved)
			}
		}
		for name, want := range map[string]string{
			"floatFileVersion":  "a call the scan does not evaluate (float64)",
			"ratioFileVersion":  "a call the scan does not evaluate (Ratio)",
			"wideFormatVersion": "a call the scan does not evaluate (float32)",
		} {
			if v, ok := consts.values[name]; ok {
				t.Fatalf("%s read as %q", name, v)
			}
			if got := consts.unresolved[name]; got != want {
				t.Fatalf("%s unresolved as %q, want %q", name, got, want)
			}
		}
	})
	t.Run("unknown list key", func(t *testing.T) {
		if _, err := loadSurfaceList([]byte("frozen: false\nsurfaces: []\nguardz: []\n")); err == nil {
			t.Fatal("an unknown key in the list was accepted")
		}
	})
}

// TestCIBuildContext_RaceTag proves a guard file constrained to a sanitizer
// counts as built when the run sets that sanitizer, whatever order the
// settings come in, and only then.
func TestCIBuildContext_RaceTag(t *testing.T) {
	dir := writeFixture(t, map[string]string{
		"race_test.go": "//go:build race && codec_msgpack\n\npackage a\n",
		"msan_test.go": "//go:build msan\n\npackage a\n",
		"asan_test.go": "//go:build asan\n\npackage a\n",
	})
	built := func(settings []debug.BuildSetting, name string) bool {
		t.Helper()
		ok, _, err := guardFileBuilt(buildContextFrom(&debug.BuildInfo{Settings: settings}), dir, name)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	tags := debug.BuildSetting{Key: "-tags", Value: "codec_msgpack"}
	for _, tag := range []string{"race", "msan", "asan"} {
		on := debug.BuildSetting{Key: "-" + tag, Value: "true"}
		if tag == "race" {
			if !built([]debug.BuildSetting{on, tags}, "race_test.go") || !built([]debug.BuildSetting{tags, on}, "race_test.go") {
				t.Fatal("a race-constrained file was not counted as built under -race")
			}
			if built([]debug.BuildSetting{tags}, "race_test.go") {
				t.Fatal("a race-constrained file was counted as built without -race")
			}
			continue
		}
		if !built([]debug.BuildSetting{on}, tag+"_test.go") {
			t.Fatalf("a %s-constrained file was not counted as built under -%s", tag, tag)
		}
		if built([]debug.BuildSetting{{Key: "-" + tag, Value: "false"}}, tag+"_test.go") {
			t.Fatalf("a %s-constrained file was counted as built without -%s", tag, tag)
		}
	}
}
