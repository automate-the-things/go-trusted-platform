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
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// raftMembershipAllowed are the trees that may declare a type which changes
// Raft membership: the servicer over the embedded go-quicbaas service and the
// API that serves it.
var raftMembershipAllowed = []string{"pkg/app/backends", "pkg/api"}

// raftMembershipMethods are the methods that add, remove or promote a member.
// True marks a name only Raft has. The others also name things that have
// nothing to do with Raft (an IAM group's AddMember), so they count only on a
// type that carries a Raft mark (isRaftType).
var raftMembershipMethods = map[string]bool{
	"AddVoter":         true,
	"AddNonvoter":      true,
	"PromoteVoter":     true,
	"PromoteNonvoter":  true,
	"AddNode":          false,
	"AddMember":        false,
	"RemoveNode":       false,
	"RemoveMember":     false,
	"RemoveServer":     false,
	"PromoteNode":      false,
	"PromoteMember":    false,
	"PromoteNonVoting": true,
}

// raftLeadershipMethods are the methods that ask a consensus group for its
// leader or term. A type with one of them is a Raft type.
var raftLeadershipMethods = map[string]bool{
	"IsLeader":      true,
	"GetLeader":     true,
	"WaitForLeader": true,
	"GetTerm":       true,
}

// raftName matches an identifier that names Raft, and not one that only holds
// the letters ("Draft").
var raftName = regexp.MustCompile(`(?:^|[^A-Za-z]|[Qq]uic)raft|Raft|RAFT`)

// RaftMembershipError reports a declared type that changes Raft membership.
type RaftMembershipError struct {
	File   string
	Line   int
	Type   string
	Method string
}

// Error names the file, the type and the method.
func (e RaftMembershipError) Error() string {
	return fmt.Sprintf("%s:%d: type %s declares %s: cluster membership is go-qrdb's, reached through go-quicbaas/sdk/go",
		e.File, e.Line, e.Type, e.Method)
}

// membershipMethod is one method of a declared type.
type membershipMethod struct {
	name string
	file string
	line int
	sig  *ast.FuncType
}

// membershipType is a declared type with the methods of all its files.
type membershipType struct {
	name    string
	spec    ast.Expr
	methods []membershipMethod
}

// raftMembershipDecls returns the methods in files that change Raft
// membership. The keys of files are slash-separated paths relative to the
// module root. The files of a directory are read together whatever their
// build tags, because a type and its methods may be in different files.
func raftMembershipDecls(fset *token.FileSet, files map[string]*ast.File) []RaftMembershipError {
	types := map[string]*membershipType{}
	typeOf := func(file, name string) *membershipType {
		key := path.Dir(file) + "." + name
		if types[key] == nil {
			types[key] = &membershipType{name: name}
		}
		return types[key]
	}
	for file, syntax := range files {
		if raftMembershipIsAllowed(file) {
			continue
		}
		line := func(n ast.Node) int { return fset.Position(n.Pos()).Line }
		for _, decl := range syntax.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok {
				if name := receiverTypeName(fn); name != "" {
					typ := typeOf(file, name)
					typ.methods = append(typ.methods, membershipMethod{fn.Name.Name, file, line(fn), fn.Type})
				}
			}
		}
		// Inspect also reaches a type declared inside a function.
		ast.Inspect(syntax, func(n ast.Node) bool {
			spec, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			typ := typeOf(file, spec.Name.Name)
			typ.spec = spec.Type
			iface, ok := spec.Type.(*ast.InterfaceType)
			if !ok {
				return true
			}
			for _, field := range iface.Methods.List {
				sig, ok := field.Type.(*ast.FuncType)
				if !ok {
					continue
				}
				for _, name := range field.Names {
					typ.methods = append(typ.methods, membershipMethod{name.Name, file, line(name), sig})
				}
			}
			return true
		})
	}

	var found []RaftMembershipError
	for _, typ := range types {
		raft := isRaftType(typ)
		for _, m := range typ.methods {
			onlyRaft, changes := raftMembershipMethods[m.name]
			if changes && (onlyRaft || raft || takesUint64(m.sig)) {
				found = append(found, RaftMembershipError{File: m.file, Line: m.line, Type: typ.name, Method: m.name})
			}
		}
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].File != found[j].File {
			return found[i].File < found[j].File
		}
		return found[i].Line < found[j].Line
	})
	return found
}

// raftMembershipIsAllowed reports whether file lies in an allowed tree.
func raftMembershipIsAllowed(file string) bool {
	for _, dir := range raftMembershipAllowed {
		if strings.HasPrefix(file, dir+"/") {
			return true
		}
	}
	return false
}

// receiverTypeName returns the name of the type fn is a method of, or "".
func receiverTypeName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	expr := fn.Recv.List[0].Type
	for {
		switch e := expr.(type) {
		case *ast.StarExpr:
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.IndexListExpr:
			expr = e.X
		case *ast.Ident:
			return e.Name
		default:
			return ""
		}
	}
}

// isRaftType reports whether typ asks for a leader or a term, or names Raft
// in its own name, its fields or its methods' signatures.
func isRaftType(typ *membershipType) bool {
	if raftName.MatchString(typ.name) || (typ.spec != nil && namesRaft(typ.spec)) {
		return true
	}
	for _, m := range typ.methods {
		if raftLeadershipMethods[m.name] || namesRaft(m.sig) {
			return true
		}
	}
	return false
}

// namesRaft reports whether an identifier under n names Raft.
func namesRaft(n ast.Node) bool {
	found := false
	ast.Inspect(n, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && raftName.MatchString(id.Name) {
			found = true
		}
		return !found
	})
	return found
}

// takesUint64 reports whether sig has a uint64 parameter, the type of a Raft
// member's ID. The platform's own identifiers are strings.
func takesUint64(sig *ast.FuncType) bool {
	for _, param := range sig.Params.List {
		if id, ok := param.Type.(*ast.Ident); ok && id.Name == "uint64" {
			return true
		}
	}
	return false
}

// parseModuleSources parses every Go file under root that is not a test,
// whatever its build tags.
func parseModuleSources(t *testing.T, fset *token.FileSet, root string) map[string]*ast.File {
	t.Helper()

	files := map[string]*ast.File{}
	walkErr := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			// A root-owned directory a devcontainer suite left behind holds
			// nothing the guard checks (see layerguard_test.go).
			if d != nil && d.IsDir() && errors.Is(err, fs.ErrPermission) {
				t.Logf("skipping unreadable directory %s: %v", name, err)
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
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		syntax, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Errorf("parse %s: %v", rel, err)
			return nil
		}
		files[filepath.ToSlash(rel)] = syntax
		return nil
	})
	if walkErr != nil {
		t.Fatalf("walk %s: %v", root, walkErr)
	}
	return files
}

// TestNoClusterMembershipInThePlatform asserts that the platform declares no
// type that adds, removes or promotes a Raft member. go-qrdb forms and grows
// the cluster; the platform reads it.
func TestNoClusterMembershipInThePlatform(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	files := parseModuleSources(t, fset, moduleRoot(t))
	if len(files) == 0 {
		t.Fatal("no files parsed; the guard is not scanning the module")
	}
	for _, found := range raftMembershipDecls(fset, files) {
		t.Error(found)
	}
}

// TestRaftMembershipRule shows what the rule refuses and what it lets pass.
func TestRaftMembershipRule(t *testing.T) {
	const manager = `package x
type manager struct{ nodes map[string]string }
func (m *manager) IsLeader() bool { return false }
func (m *manager) AddNode(id, address string) error { return nil }
`
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{
			name: "interface over a Raft engine",
			files: map[string]string{"pkg/x/raft.go": `package x
type Operator interface {
	AddVoter(id string) error
	RemoveServer(id uint64) error
}`},
			want: []string{"pkg/x/raft.go Operator AddVoter", "pkg/x/raft.go Operator RemoveServer"},
		},
		{
			name:  "type that knows the leader",
			files: map[string]string{"pkg/x/manager.go": manager},
			want:  []string{"pkg/x/manager.go manager AddNode"},
		},
		{
			name: "type and method in two files, one behind a build tag",
			files: map[string]string{
				"pkg/x/type.go":   "package x\ntype group struct{ raftAddress string }",
				"pkg/x/tagged.go": "//go:build probe\n\npackage x\nfunc (g group) PromoteMember(id string) error { return nil }",
			},
			want: []string{"pkg/x/tagged.go group PromoteMember"},
		},
		{
			name:  "the servicer's own tree",
			files: map[string]string{"pkg/app/backends/manager.go": manager, "pkg/api/daemon/manager.go": manager},
		},
		{
			name: "IAM group members",
			files: map[string]string{"pkg/iam/group.go": `package iam
type DraftGroup struct{}
type GroupService interface {
	AddMember(tenantID, groupID, userID string) error
	RemoveMember(tenantID, groupID, userID string) error
}
func (g *DraftGroup) AddMember(userID string) error { return nil }`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			files := map[string]*ast.File{}
			for name, src := range tc.files {
				syntax, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
				if err != nil {
					t.Fatalf("parse %s: %v", name, err)
				}
				files[name] = syntax
			}
			var got []string
			for _, found := range raftMembershipDecls(fset, files) {
				got = append(got, found.File+" "+found.Type+" "+found.Method)
			}
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Errorf("found %q, want %q", got, tc.want)
			}
		})
	}
}
