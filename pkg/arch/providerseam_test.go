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

// providerseam_test.go — provider seam guard.
//
// A provider built outside this repository uses the SDK clients. It can do so
// only when every type in their exported signatures comes from a package it
// can import: the standard library, the SDK module, or a module the SDK
// requires directly.
//
// sdkguard_test.go reads import closures, which says what the SDK links. This
// guard reads signatures, which says what a caller must be able to name.
package arch_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// providerSeamPackages are the SDK client packages a provider is built on.
var providerSeamPackages = []string{
	"sdk/go/services/proxy",
	"sdk/go/services/gateway",
	"sdk/go/services/dns",
	"sdk/go/services/sdn",
	"sdk/go/services/overlay",
	"sdk/go/services/compute",
	"sdk/go/services/tenant",
}

// providerSeamMajorVersion matches the major version element of a module path.
var providerSeamMajorVersion = regexp.MustCompile(`^v[0-9]+$`)

// providerSeamRequires reads the modules a go.mod requires. The value is true
// for a direct requirement and false for an "// indirect" one.
func providerSeamRequires(goMod string) map[string]bool {
	requires := make(map[string]bool)
	inBlock := false
	for _, line := range strings.Split(goMod, "\n") {
		code, comment, _ := strings.Cut(line, "//")
		fields := strings.Fields(code)
		switch {
		case len(fields) == 0:
			continue
		case inBlock && fields[0] == ")":
			inBlock = false
			continue
		case !inBlock && fields[0] != "require":
			continue
		case !inBlock:
			fields = fields[1:]
			if len(fields) == 1 && fields[0] == "(" {
				inBlock = true
				continue
			}
		}
		if len(fields) != 2 {
			continue
		}
		comment = strings.TrimSpace(comment)
		indirect := comment == "indirect" || strings.HasPrefix(comment, "indirect;")
		requires[strings.Trim(fields[0], `"`)] = !indirect
	}
	return requires
}

// providerSeamRefusal says why a package outside this repository cannot name
// a type of importPath, or returns "" when it can.
func providerSeamRefusal(requires map[string]bool, importPath string) string {
	elements := strings.Split(importPath, "/")
	if slices.Contains(elements, "internal") {
		return "an internal package cannot be imported by another module"
	}
	if importPath == "C" {
		return "a cgo type cannot be named by another package"
	}
	if !strings.Contains(elements[0], ".") {
		return "" // standard library
	}
	sdkModule := modulePrefix + sdkRoot
	if importPath == sdkModule || strings.HasPrefix(importPath, sdkModule+"/") {
		return ""
	}
	// The longest module path that is a prefix at a path boundary owns it.
	for n := len(elements); n > 0; n-- {
		module := strings.Join(elements[:n], "/")
		direct, required := requires[module]
		if !required {
			continue
		}
		if direct {
			return ""
		}
		return "module " + module + " is only an indirect requirement of " + sdkRoot + "/go.mod"
	}
	return "the package is outside " + sdkRoot + " and the modules it requires directly"
}

// providerSeamImports resolves the package names one file can use.
type providerSeamImports struct {
	// known maps a name that is certain (an import alias, or the package
	// clause of a package in this repository) to its import path.
	known map[string]string
	// guessed maps a name derived from an import path to every path it was
	// derived from.
	guessed map[string][]string
}

// resolve returns the import path name stands for; ok is false when the name
// matches no import, or more than one guess.
func (i providerSeamImports) resolve(name string) (importPath string, ok bool) {
	if importPath, ok = i.known[name]; ok {
		return importPath, true
	}
	if guesses := i.guessed[name]; len(guesses) == 1 {
		return guesses[0], true
	}
	return "", false
}

// providerSeamPackageName reads the package clause of a package in this
// repository; it returns "" for any other package.
func providerSeamPackageName(root, importPath string) string {
	rel, ok := strings.CutPrefix(importPath, modulePrefix)
	if !ok {
		return ""
	}
	dir := filepath.Join(root, filepath.FromSlash(rel))
	files, err := providerSeamFiles(dir)
	if err != nil {
		return ""
	}
	for _, file := range files {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.PackageClauseOnly)
		if err == nil && parsed.Name.Name != "main" {
			return parsed.Name.Name
		}
	}
	return ""
}

// providerSeamGuessName derives a package name from its import path: the last
// element, without a major version.
func providerSeamGuessName(importPath string) string {
	base := path.Base(importPath)
	if providerSeamMajorVersion.MatchString(base) && path.Dir(importPath) != "." {
		base = path.Base(path.Dir(importPath))
	}
	if name, version, ok := strings.Cut(base, "."); ok && providerSeamMajorVersion.MatchString(version) {
		base = name
	}
	return base
}

// providerSeamFiles lists the non-test Go files of dir.
func providerSeamFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() && strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			files = append(files, filepath.Join(dir, name))
		}
	}
	return files, nil
}

// providerSeamType is one type declaration with the imports of its file.
type providerSeamType struct {
	spec    *ast.TypeSpec
	imports providerSeamImports
}

// providerSeamMethod is one method declaration with the imports of its file.
type providerSeamMethod struct {
	decl    *ast.FuncDecl
	imports providerSeamImports
}

// providerSeamWalker collects the problems of one package.
type providerSeamWalker struct {
	root     string
	pkg      string
	requires map[string]bool

	types   map[string][]providerSeamType
	methods map[string][]providerSeamMethod
	walked  map[string]bool

	problems []string
}

// providerSeamScope is the place a type expression stands in.
type providerSeamScope struct {
	owner      string // the declaration, as the problem names it
	imports    providerSeamImports
	typeParams map[string]bool
}

// at returns the scope for a member of the declaration.
func (s providerSeamScope) at(member string) providerSeamScope {
	s.owner += "." + member
	return s
}

// with returns the scope with more type parameters declared.
func (s providerSeamScope) with(names ...string) providerSeamScope {
	params := make(map[string]bool, len(s.typeParams)+len(names))
	for name := range s.typeParams {
		params[name] = true
	}
	for _, name := range names {
		params[name] = true
	}
	s.typeParams = params
	return s
}

// providerSeamProblems reports every type in the exported API of the given
// module-relative folders that a package outside this repository cannot name,
// and every folder that holds no exported client type. A type is taken from
// what the source states: the inferred type of a variable is not checked.
func providerSeamProblems(t *testing.T, root string, folders []string) []string {
	t.Helper()

	goMod, err := os.ReadFile(filepath.Join(root, sdkRoot, "go.mod"))
	if err != nil {
		t.Fatalf("read the SDK go.mod: %v", err)
	}
	requires := providerSeamRequires(string(goMod))

	var problems []string
	for _, folder := range folders {
		w := &providerSeamWalker{
			root:     root,
			pkg:      folder,
			requires: requires,
			types:    make(map[string][]providerSeamType),
			methods:  make(map[string][]providerSeamMethod),
			walked:   make(map[string]bool),
		}
		w.walkFolder()
		slices.Sort(w.problems)
		problems = append(problems, slices.Compact(w.problems)...)
	}
	return problems
}

func (w *providerSeamWalker) report(owner, format string, args ...any) {
	w.problems = append(w.problems, w.pkg+": "+owner+": "+fmt.Sprintf(format, args...))
}

// walkFolder parses the package, indexes its declarations and walks the
// exported ones.
func (w *providerSeamWalker) walkFolder() {
	files, err := providerSeamFiles(filepath.Join(w.root, filepath.FromSlash(w.pkg)))
	if err != nil {
		w.report("package", "%v", err)
		return
	}
	if len(files) == 0 {
		w.report("package", "no Go files")
		return
	}

	parsed := make([]*ast.File, 0, len(files))
	imports := make([]providerSeamImports, 0, len(files))
	for _, file := range files {
		tree, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		if err != nil {
			w.report(filepath.Base(file), "%v", err)
			continue
		}
		parsed = append(parsed, tree)
		imports = append(imports, w.fileImports(filepath.Base(file), tree))
	}

	// Index first: a type and its methods may stand in different files.
	for i, tree := range parsed {
		w.index(tree, imports[i])
	}

	hasClient := false
	for name := range w.types {
		if ast.IsExported(name) {
			hasClient = hasClient || strings.HasSuffix(name, "Client")
			w.walkNamed(name)
		}
	}
	if !hasClient {
		w.report("package", "no exported client type")
	}
	for i, tree := range parsed {
		for _, decl := range tree.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.IsExported() {
					w.walkFunc(providerSeamScope{owner: d.Name.Name, imports: imports[i]}, d.Type)
				}
			case *ast.GenDecl:
				if d.Tok == token.VAR || d.Tok == token.CONST {
					w.walkValues(d, imports[i])
				}
			}
		}
	}
}

// fileImports reads the imports of one file and reports a dot import, whose
// names cannot be told from the names of the package.
func (w *providerSeamWalker) fileImports(file string, tree *ast.File) providerSeamImports {
	imports := providerSeamImports{known: make(map[string]string), guessed: make(map[string][]string)}
	for _, spec := range tree.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			w.report(file, "import %s: %v", spec.Path.Value, err)
			continue
		}
		if spec.Name != nil {
			switch spec.Name.Name {
			case "_":
			case ".":
				w.report(file, "dot import of %q hides the package of its types", importPath)
			default:
				imports.known[spec.Name.Name] = importPath
			}
			continue
		}
		if name := providerSeamPackageName(w.root, importPath); name != "" {
			imports.known[name] = importPath
			continue
		}
		guess := providerSeamGuessName(importPath)
		imports.guessed[guess] = append(imports.guessed[guess], importPath)
	}
	return imports
}

// index records the type and method declarations of one file.
func (w *providerSeamWalker) index(tree *ast.File, imports providerSeamImports) {
	for _, decl := range tree.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv != nil && len(d.Recv.List) == 1 {
				receiver, _ := providerSeamReceiver(d.Recv.List[0].Type)
				w.methods[receiver] = append(w.methods[receiver], providerSeamMethod{decl: d, imports: imports})
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if typeSpec, ok := spec.(*ast.TypeSpec); ok {
					name := typeSpec.Name.Name
					w.types[name] = append(w.types[name], providerSeamType{spec: typeSpec, imports: imports})
				}
			}
		}
	}
}

// providerSeamReceiver returns the type name of a method receiver and the
// names it gives the type parameters.
func providerSeamReceiver(expr ast.Expr) (name string, typeParams []string) {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name, nil
	case *ast.ParenExpr:
		return providerSeamReceiver(e.X)
	case *ast.StarExpr:
		return providerSeamReceiver(e.X)
	case *ast.IndexExpr:
		name, _ = providerSeamReceiver(e.X)
		return name, providerSeamIdents(e.Index)
	case *ast.IndexListExpr:
		name, _ = providerSeamReceiver(e.X)
		return name, providerSeamIdents(e.Indices...)
	}
	return "", nil
}

// providerSeamIdents returns the names of the identifiers in exprs.
func providerSeamIdents(exprs ...ast.Expr) []string {
	var names []string
	for _, expr := range exprs {
		if ident, ok := expr.(*ast.Ident); ok {
			names = append(names, ident.Name)
		}
	}
	return names
}

// walkNamed walks a type of the package and its exported methods, once. An
// unexported type is walked when an exported signature uses it, because the
// caller then reaches its exported members.
func (w *providerSeamWalker) walkNamed(name string) {
	if w.walked[name] {
		return
	}
	w.walked[name] = true

	for _, declared := range w.types[name] {
		scope := providerSeamScope{owner: name, imports: declared.imports}
		scope = w.walkTypeParams(scope, declared.spec.TypeParams)
		w.walkType(scope, declared.spec.Type)
	}
	for _, method := range w.methods[name] {
		if !method.decl.Name.IsExported() {
			continue
		}
		_, typeParams := providerSeamReceiver(method.decl.Recv.List[0].Type)
		scope := providerSeamScope{owner: name, imports: method.imports}.with(typeParams...)
		w.walkFunc(scope.at(method.decl.Name.Name), method.decl.Type)
	}
}

// walkValues walks the stated types of exported variables and constants. A
// constant with neither type nor value repeats the type before it.
func (w *providerSeamWalker) walkValues(decl *ast.GenDecl, imports providerSeamImports) {
	var stated ast.Expr
	for _, spec := range decl.Specs {
		value, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		if value.Type != nil || len(value.Values) > 0 {
			stated = value.Type
		}
		if stated == nil {
			continue
		}
		for _, name := range value.Names {
			if name.IsExported() {
				w.walkType(providerSeamScope{owner: name.Name, imports: imports}, stated)
			}
		}
	}
}

// walkTypeParams declares type parameters and walks their constraints.
func (w *providerSeamWalker) walkTypeParams(scope providerSeamScope, params *ast.FieldList) providerSeamScope {
	if params == nil {
		return scope
	}
	for _, field := range params.List {
		for _, name := range field.Names {
			scope = scope.with(name.Name)
		}
	}
	w.walkFields(scope, params)
	return scope
}

// walkFunc walks the type parameters, parameters and results of a function.
func (w *providerSeamWalker) walkFunc(scope providerSeamScope, fn *ast.FuncType) {
	scope = w.walkTypeParams(scope, fn.TypeParams)
	w.walkFields(scope, fn.Params)
	w.walkFields(scope, fn.Results)
}

// walkFields walks the type of every field.
func (w *providerSeamWalker) walkFields(scope providerSeamScope, fields *ast.FieldList) {
	if fields == nil {
		return
	}
	for _, field := range fields.List {
		w.walkType(scope, field.Type)
	}
}

// walkMembers walks the embedded types and the exported fields or methods of
// a struct or an interface.
func (w *providerSeamWalker) walkMembers(scope providerSeamScope, members *ast.FieldList) {
	for _, member := range members.List {
		if len(member.Names) == 0 {
			w.walkType(scope, member.Type)
		}
		for _, name := range member.Names {
			if name.IsExported() {
				w.walkType(scope.at(name.Name), member.Type)
			}
		}
	}
}

// walkType reports every type in expr that a caller cannot name. An
// expression it does not know is a problem, never skipped.
func (w *providerSeamWalker) walkType(scope providerSeamScope, expr ast.Expr) {
	switch e := expr.(type) {
	case *ast.Ident:
		w.walkIdent(scope, e.Name)
	case *ast.SelectorExpr:
		w.walkSelector(scope, e)
	case *ast.ParenExpr:
		w.walkType(scope, e.X)
	case *ast.StarExpr:
		w.walkType(scope, e.X)
	case *ast.Ellipsis:
		w.walkType(scope, e.Elt)
	case *ast.ArrayType: // the length is a number, not a type
		w.walkType(scope, e.Elt)
	case *ast.MapType:
		w.walkType(scope, e.Key)
		w.walkType(scope, e.Value)
	case *ast.ChanType:
		w.walkType(scope, e.Value)
	case *ast.FuncType:
		w.walkFunc(scope, e)
	case *ast.StructType:
		w.walkMembers(scope, e.Fields)
	case *ast.InterfaceType:
		w.walkMembers(scope, e.Methods)
	case *ast.IndexExpr:
		w.walkType(scope, e.X)
		w.walkType(scope, e.Index)
	case *ast.IndexListExpr:
		w.walkType(scope, e.X)
		for _, index := range e.Indices {
			w.walkType(scope, index)
		}
	case *ast.UnaryExpr: // ~T in a constraint
		w.walkType(scope, e.X)
	case *ast.BinaryExpr: // A | B in a constraint
		w.walkType(scope, e.X)
		w.walkType(scope, e.Y)
	default:
		w.report(scope.owner, "cannot read a type written as %T", expr)
	}
}

// walkIdent follows a type of the package itself.
func (w *providerSeamWalker) walkIdent(scope providerSeamScope, name string) {
	if scope.typeParams[name] {
		return
	}
	if _, declared := w.types[name]; declared {
		w.walkNamed(name)
		return
	}
	if types.Universe.Lookup(name) == nil {
		w.report(scope.owner, "cannot resolve type %s", name)
	}
}

// walkSelector checks a type of another package.
func (w *providerSeamWalker) walkSelector(scope providerSeamScope, selector *ast.SelectorExpr) {
	qualifier, ok := selector.X.(*ast.Ident)
	if !ok {
		w.report(scope.owner, "cannot resolve the package of type %s", selector.Sel.Name)
		return
	}
	importPath, ok := scope.imports.resolve(qualifier.Name)
	if !ok {
		w.report(scope.owner, "cannot resolve type %s.%s: give its import an explicit name",
			qualifier.Name, selector.Sel.Name)
		return
	}
	if refusal := providerSeamRefusal(w.requires, importPath); refusal != "" {
		w.report(scope.owner, "type %s.%s: %s", importPath, selector.Sel.Name, refusal)
	}
}

// providerSeamAssert compares problems with the wanted ones, in any order.
func providerSeamAssert(t *testing.T, got, want []string) {
	t.Helper()
	for _, problem := range got {
		if !slices.Contains(want, problem) {
			t.Errorf("unexpected problem: %s", problem)
		}
	}
	for _, problem := range want {
		if !slices.Contains(got, problem) {
			t.Errorf("problem not reported: %s", problem)
		}
	}
}

func TestProviderSeam_ExportedTypesInsideSDK(t *testing.T) {
	for _, problem := range providerSeamProblems(t, moduleRoot(t), providerSeamPackages) {
		t.Errorf("an external provider cannot use this SDK package: %s", problem)
	}
}

// TestProviderSeam_DetectsForeignType proves the guard is not vacuous.
func TestProviderSeam_DetectsForeignType(t *testing.T) {
	const (
		folder  = "pkg/arch/testdata/providerseam"
		refusal = ": the package is outside sdk/go and the modules it requires directly"
	)
	providerSeamAssert(t, providerSeamProblems(t, moduleRoot(t), []string{folder}), []string{
		folder + ": Client.Create: type " + modulePrefix + "pkg/sdn.Spec" + refusal,
		folder + ": Client.List: type " + modulePrefix + "pkg/sdn.Port" + refusal,
		folder + ": Client.Network: type " + modulePrefix + "pkg/sdn.Network" + refusal,
		folder + ": Client.Limit: type " + modulePrefix + "pkg/tenant.Quotas" + refusal,
	})
}

// TestProviderSeam_Walk covers the declarations and the import forms the two
// tests above do not reach, on packages written for the test.
func TestProviderSeam_Walk(t *testing.T) {
	const header = "package p\n\ntype Client struct{}\n\n"
	const refusal = ": the package is outside sdk/go and the modules it requires directly"

	tests := []struct {
		name   string
		source string // "" writes no file
		want   []string
	}{
		{"no files", "", []string{"p: package: no Go files"}},
		{"no client", "package p\n\ntype client struct{}\n", []string{"p: package: no exported client type"}},
		{"allowed types", `package p

import (
	"net/http"

	"google.golang.org/grpc"
	"example.com/direct/v2"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

type Client[T any] struct {
	HTTP *http.Client
	Conn grpc.ClientConn
	Gen  platformv1.Thing
	Item T
}

func (c *Client[U]) Do(in U, d direct.Thing) (out [4]U, err error) { return }
`, nil},
		{"unresolved selector", header + "func F(x missing.T) {}\n",
			[]string{"p: F: cannot resolve type missing.T: give its import an explicit name"}},
		{"dot import", "package p\n\nimport . \"example.com/f\"\n\ntype Client struct{ X Thing }\n",
			[]string{
				`p: p.go: dot import of "example.com/f" hides the package of its types`,
				"p: Client.X: cannot resolve type Thing",
			}},
		{"package clause differs from path", `package p

import "github.com/jeremyhahn/go-trusted-platform/pkg/named"

type Client struct{ X other.T }
`, []string{"p: Client.X: type " + modulePrefix + "pkg/named.T" + refusal}},
		{"declarations", `package p

import "example.com/f"

type Client interface {
	f.Embedded
	Call(func(...f.Param) <-chan f.Result)
	hidden(f.Hidden)
}

type Alias = f.Alias

type Defined f.Defined

type ErrBad struct {
	Cause  f.Cause
	hidden f.Hidden
}

type Limited[T ~[]f.Item | f.Union] struct{}

type Outer struct{ inner }

type inner struct{ Leak f.Leak }

func (inner) Get() f.Got { return nil }

type unused struct{ X f.Hidden }

var Default f.Default

var Generic Limited[f.Arg]

const (
	first f.Kind = iota
	Second
)
`, []string{
			"p: Client: type example.com/f.Embedded" + refusal,
			"p: Client.Call: type example.com/f.Param" + refusal,
			"p: Client.Call: type example.com/f.Result" + refusal,
			"p: Alias: type example.com/f.Alias" + refusal,
			"p: Defined: type example.com/f.Defined" + refusal,
			"p: ErrBad.Cause: type example.com/f.Cause" + refusal,
			"p: Limited: type example.com/f.Item" + refusal,
			"p: Limited: type example.com/f.Union" + refusal,
			"p: inner.Leak: type example.com/f.Leak" + refusal,
			"p: inner.Get: type example.com/f.Got" + refusal,
			"p: Default: type example.com/f.Default" + refusal,
			"p: Generic: type example.com/f.Arg" + refusal,
			"p: Second: type example.com/f.Kind" + refusal,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"sdk/go/go.mod":      "module m\n\nrequire google.golang.org/grpc v1.0.0\nrequire example.com/direct/v2 v2.0.0\n",
				"pkg/named/named.go": "package other\n",
				"p/p_test.go":        "package p\n\nimport . \"example.com/ignored\"\n",
			}
			if tt.source != "" {
				files["p/p.go"] = tt.source
			}
			for name, content := range files {
				file := filepath.Join(root, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			providerSeamAssert(t, providerSeamProblems(t, root, []string{"p"}), tt.want)
		})
	}
}

func TestProviderSeam_AllowedPackages(t *testing.T) {
	requires := providerSeamRequires(`module example.com/sdk

require example.com/single v1.0.0

require (
	example.com/direct v1.0.0 // held: not indirect by choice
	example.com/direct/nested v1.0.0 // indirect
	example.com/other v1.0.0 // indirect; kept for a tool
)

replace example.com/replaced v1.0.0 => ../replaced
`)
	tests := map[string]bool{
		"context":                             true,
		"net/http":                            true,
		"C":                                   false,
		"internal/abi":                        false,
		"example.com/single":                  true,
		"example.com/direct":                  true,
		"example.com/direct/pkg":              true,
		"example.com/direct/internal/pkg":     false,
		"example.com/directory":               false,
		"example.com/direct/nested/pkg":       false,
		"example.com/other":                   false,
		"example.com/replaced":                false,
		modulePrefix + "sdk/go":               true,
		modulePrefix + "sdk/go/gen":           true,
		modulePrefix + "sdk/go/internal/wire": false,
		modulePrefix + "sdk/gopher":           false,
		modulePrefix + "pkg/tenant":           false,
	}
	for importPath, allowed := range tests {
		if refusal := providerSeamRefusal(requires, importPath); (refusal == "") != allowed {
			t.Errorf("%s: allowed = %t (%q), want %t", importPath, refusal == "", refusal, allowed)
		}
	}
}
