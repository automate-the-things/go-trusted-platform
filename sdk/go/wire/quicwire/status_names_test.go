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

package quicwire

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

// TestStatusToString_NamesEveryStatus reads the constants from the source, so
// a status that is added without a name is found.
func TestStatusToString_NamesEveryStatus(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "protocol.go", nil, 0)
	if err != nil {
		t.Fatalf("parse protocol.go: %v", err)
	}
	found := 0
	for _, decl := range file.Decls {
		group, ok := decl.(*ast.GenDecl)
		if !ok || group.Tok != token.CONST {
			continue
		}
		for _, spec := range group.Specs {
			constant, ok := spec.(*ast.ValueSpec)
			if !ok || !strings.HasPrefix(constant.Names[0].Name, "Status") {
				continue
			}
			name := constant.Names[0].Name
			if len(constant.Names) != 1 || len(constant.Values) != 1 {
				t.Fatalf("%s is not declared with its own value", name)
			}
			literal, ok := constant.Values[0].(*ast.BasicLit)
			if !ok {
				t.Fatalf("%s is not a literal", name)
			}
			value, err := strconv.ParseUint(literal.Value, 0, 8)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			found++
			if got, want := StatusToString(byte(value)), strings.TrimPrefix(name, "Status"); got != want {
				t.Errorf("StatusToString(%s) = %q, want %q", name, got, want)
			}
		}
	}
	if found != len(statusNames) {
		t.Errorf("protocol.go declares %d statuses and names %d", found, len(statusNames))
	}
}
