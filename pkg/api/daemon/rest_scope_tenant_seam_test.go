package daemon

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	sdktransport "github.com/jeremyhahn/go-quicbaas/sdk/go/transport"
	"github.com/stretchr/testify/require"
)

// sdkTenantSetterAllowed is every exported context tenant setter in the
// pinned go-quicbaas sdk/go (v0.12.0-alpha): only the transport's own key,
// which the IAM layer does not read.
var sdkTenantSetterAllowed = map[string]bool{
	"sdk/go/transport.ContextWithTenant": true,
}

// TestRESTTenantBinding_SDKTenantDoesNotReachIAMYet is a canary for the
// interim pkg/iam tenant binding owner ruling 1873 (3) approved until
// go-quicbaas #2987 ships. restScopeAuthorization.authorize (rest_scope.go)
// binds the caller's tenant with qbiam.ContextWithTenant because the SDK
// transport's tenant key does not reach go-quicbaas IAM. When this fails,
// #2987 has shipped as "transport.ContextWithTenant is enough": remove the
// qbiam.ContextWithTenant call and the go-quicbaas/pkg/iam import, then
// delete this test.
func TestRESTTenantBinding_SDKTenantDoesNotReachIAMYet(t *testing.T) {
	ctx := sdktransport.ContextWithTenant(context.Background(), "tenant-a")
	require.Empty(t, qbiam.TenantFromContext(ctx),
		"go-quicbaas #2987 has shipped: sdk/go/transport.ContextWithTenant now sets the IAM tenant. "+
			"Remove qbiam.ContextWithTenant from restScopeAuthorization.authorize (rest_scope.go) and the "+
			"go-quicbaas/pkg/iam import, then delete this test (ruling 1873 (3)).")
}

// TestRESTTenantBinding_SDKHasNoIAMTenantSetterYet is the second canary for
// owner ruling 1873 (3): it scans the pinned go-quicbaas sdk/go for an
// exported context tenant setter beyond the transport's own. When this
// fails, go-quicbaas #2987 may have shipped an SDK setter the IAM layer
// reads: switch restScopeAuthorization.authorize (rest_scope.go) from
// qbiam.ContextWithTenant to that SDK call, drop the go-quicbaas/pkg/iam
// import, and delete this test.
func TestRESTTenantBinding_SDKHasNoIAMTenantSetterYet(t *testing.T) {
	// sdk/go is its own module (github.com/jeremyhahn/go-quicbaas/sdk/go),
	// pinned beside the root module; ids keep the repo path "sdk/go/...".
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/jeremyhahn/go-quicbaas/sdk/go").Output()
	if err != nil {
		t.Fatalf("go list go-quicbaas sdk/go module dir: %v", err)
	}
	root := strings.TrimSpace(string(out))
	if root == "" {
		t.Fatalf("go list returned no directory for go-quicbaas sdk/go")
	}

	parsed := 0
	var found []string
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != root && (d.Name() == "internal" || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if perr != nil {
			return perr
		}
		parsed++
		rel, rerr := filepath.Rel(root, filepath.Dir(path))
		if rerr != nil {
			return rerr
		}
		for _, name := range sdkTenantSetters(f) {
			found = append(found, filepath.ToSlash(filepath.Join("sdk", "go", rel))+"."+name)
		}
		return nil
	})
	require.NoError(t, err)
	require.Positive(t, parsed, "no go-quicbaas sdk/go files parsed under %s", root)
	require.Contains(t, found, "sdk/go/transport.ContextWithTenant",
		"go-quicbaas sdk/go/transport.ContextWithTenant not found: the scan no longer sees the SDK")

	var extra []string
	for _, id := range found {
		if !sdkTenantSetterAllowed[id] {
			extra = append(extra, id)
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		t.Fatalf("go-quicbaas sdk/go now exports %s: go-quicbaas #2987 may have shipped. "+
			"Switch restScopeAuthorization.authorize (rest_scope.go) from qbiam.ContextWithTenant to that SDK call, "+
			"drop the go-quicbaas/pkg/iam import, and delete this test (ruling 1873 (3)).", strings.Join(extra, ", "))
	}
}

// sdkTenantSetters returns the exported top-level names in f containing
// "Tenant" that are a receiver-less func taking and returning a
// context.Context, or a package-level var/const aliasing a setter-shaped
// selector (isTenantSetterName), such as
// ContextWithIAMTenant = iam.ContextWithTenant. Re-exported constants and
// predicates (TenantIsolationRaft, IsSystemTenant) are not setters.
func sdkTenantSetters(f *ast.File) []string {
	var names []string
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv != nil || !d.Name.IsExported() || !strings.Contains(d.Name.Name, "Tenant") {
				continue
			}
			if fieldsHaveContext(d.Type.Params) && fieldsHaveContext(d.Type.Results) {
				names = append(names, d.Name.Name)
			}
		case *ast.GenDecl:
			if d.Tok != token.VAR && d.Tok != token.CONST {
				continue
			}
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, n := range vs.Names {
					if !n.IsExported() || !strings.Contains(n.Name, "Tenant") || i >= len(vs.Values) {
						continue
					}
					if sel, ok := vs.Values[i].(*ast.SelectorExpr); ok && isTenantSetterName(sel.Sel.Name) {
						names = append(names, n.Name)
					}
				}
			}
		}
	}
	return names
}

// isTenantSetterName reports whether name reads as a context tenant setter:
// it contains "Tenant" and starts with "ContextWith" or "With".
func isTenantSetterName(name string) bool {
	return strings.Contains(name, "Tenant") &&
		(strings.HasPrefix(name, "ContextWith") || strings.HasPrefix(name, "With"))
}

// fieldsHaveContext reports whether fl has a field of type context.Context.
func fieldsHaveContext(fl *ast.FieldList) bool {
	if fl == nil {
		return false
	}
	for _, field := range fl.List {
		sel, ok := field.Type.(*ast.SelectorExpr)
		if !ok {
			continue
		}
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "context" && sel.Sel.Name == "Context" {
			return true
		}
	}
	return false
}
