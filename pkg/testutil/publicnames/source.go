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

package publicnames

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// Literal is one composite literal of a type in the production code.
type Literal struct {
	// Dir is the module-relative directory of the package that builds it.
	Dir string
	// Pos is the module-relative file and line.
	Pos string
	// Fields holds the source text of each named field's value.
	Fields map[string]string
}

// Literals finds every composite literal of the type importPath.typ in the
// production code of the module: where the platform builds such a value.
func Literals(importPath, typ string) ([]Literal, error) {
	root, err := moduleRoot()
	if err != nil {
		return nil, err
	}
	var out []Literal
	for _, top := range []string{"cmd", "internal", "pkg"} {
		dir := filepath.Join(root, top)
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if n := d.Name(); n == "testdata" || n == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if !bytes.Contains(src, []byte(strconv.Quote(importPath))) {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			found, err := literalsInFile(filepath.ToSlash(rel), src, importPath, typ)
			out = append(out, found...)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func literalsInFile(rel string, src []byte, importPath, typ string) ([]Literal, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	local := ""
	for _, imp := range file.Imports {
		if imp.Path.Value != strconv.Quote(importPath) {
			continue
		}
		local = path.Base(importPath)
		if imp.Name != nil {
			local = imp.Name.Name
		}
	}
	if local == "" {
		return nil, nil
	}
	want := local + "." + typ
	if local == "." {
		want = typ
	}
	var out []Literal
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok || lit.Type == nil || types.ExprString(lit.Type) != want {
			return true
		}
		l := Literal{
			Dir:    path.Dir(rel),
			Pos:    fmt.Sprintf("%s:%d", rel, fset.Position(lit.Pos()).Line),
			Fields: map[string]string{},
		}
		for _, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				l.Fields[types.ExprString(kv.Key)] = types.ExprString(kv.Value)
			}
		}
		out = append(out, l)
		return true
	})
	return out, nil
}
