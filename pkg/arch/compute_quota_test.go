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

package arch_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// computeRoot holds every package that creates a tenant's machine or container.
const computeRoot = "pkg/compute"

// computeBackends are the packages through which a machine or a container can
// be created. A file outside computeRoot is checked when it imports one; the
// harness under test/ runs its machines on the test host, for no tenant.
var computeBackends = []string{
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu",
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/podman",
	"github.com/aws/aws-sdk-go-v2/service/ec2",
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute",
	"cloud.google.com/go/compute",
	"github.com/containers/podman",
}

// noTenantCreates are the functions that make a machine no tenant's quota
// counts, with the reason. A key is "file function".
var noTenantCreates = map[string]string{
	"pkg/diskimage/boot.go Boot":                   "boots a factory image on the build host",
	"pkg/cli/commands/iso/host_seams.go newQEMUVM": "boots an installer image on the operator's host",
}

// claimedByCallers are the functions that make a machine whose allocation their
// callers take: each use of one, or of a variable of the package that holds it,
// is judged like a create. A key is "file function".
var claimedByCallers = map[string]bool{
	"pkg/compute/vm_receive.go defaultNewIncomingReceiver": true,
}

var (
	createVerb = regexp.MustCompile(`^(Create|BeginCreate|Insert|Run|Launch|Provision|New)`)
	unitMethod = regexp.MustCompile(`^((Create|Insert|Run|Launch|Provision)(VM|VirtualMachine|Machine|Instance|Server|Domain|Container)s?|New(VM|VirtualMachine))$`)
	unitHolder = regexp.MustCompile(`(?i)(vm|virtualmachine|machine|instance|server|domain|container)s?$`)
	bareCreate = regexp.MustCompile(`^(Create|BeginCreate|Insert|Run|Launch|Provision)(OrUpdate)?$`)
)

// lastName returns the last name of a selector chain: "vms" for c.vms.
func lastName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	case *ast.CallExpr:
		return lastName(e.Fun)
	}
	return ""
}

// createsUnit reports whether sel names the creation of a machine or a
// container: client.RunInstances, qemu.NewVM, c.vms.BeginCreateOrUpdate.
func createsUnit(sel *ast.SelectorExpr) bool {
	name := sel.Sel.Name
	if !createVerb.MatchString(name) {
		return false
	}
	return unitMethod.MatchString(name) || bareCreate.MatchString(name) && unitHolder.MatchString(lastName(sel.X))
}

// returnsHold reports whether fn answers a *computequota.Hold.
func returnsHold(fn *ast.FuncDecl) bool {
	if fn.Type.Results == nil {
		return false
	}
	return slices.ContainsFunc(fn.Type.Results.List, func(field *ast.Field) bool {
		star, ok := field.Type.(*ast.StarExpr)
		return ok && lastName(star.X) == "Hold"
	})
}

// computePackage is what the rule reads of one package.
type computePackage struct {
	funcs map[string][]*ast.FuncDecl
	types map[string]map[string]*ast.FuncDecl
}

// reservation returns where fn takes from the quota on every path: the first
// statement of its body, outside any branch or loop, that calls the guard's
// Reserve, or its Receive for a migrated machine, or a function of the package that answers its hold, and
// whose error fn returns before it does anything else. It is token.NoPos when
// fn has none.
func (p *computePackage) reservation(fn *ast.FuncDecl) token.Pos {
	if fn.Body == nil {
		return token.NoPos
	}
	for i, stmt := range fn.Body.List {
		var exprs []ast.Expr
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			errName := lastName(s.Lhs[len(s.Lhs)-1])
			if !p.returnsError(errName, fn.Body.List[i+1:]) || deferOverwrites(fn.Body, errName) {
				continue
			}
			exprs = s.Rhs
		case *ast.ReturnStmt:
			exprs = s.Results
		}
		for _, expr := range exprs {
			if call, ok := expr.(*ast.CallExpr); ok && p.reserves(call) {
				return call.Pos()
			}
		}
	}
	return token.NoPos
}

// returnsError reports whether the first of stmts leaves the function with the
// error in the variable errName, without making anything on the way: "return
// hold, err", or "if err != nil" around such returns.
func (p *computePackage) returnsError(errName string, stmts []ast.Stmt) bool {
	if errName == "" || errName == "_" || len(stmts) == 0 {
		return false
	}
	failure, last := stmts[0], stmts[0]
	if branch, ok := failure.(*ast.IfStmt); ok {
		cond, ok := branch.Cond.(*ast.BinaryExpr)
		if !ok || branch.Init != nil || cond.Op != token.NEQ || lastName(cond.X) != errName || lastName(cond.Y) != "nil" || len(branch.Body.List) == 0 {
			return false
		}
		failure, last = branch.Body, branch.Body.List[len(branch.Body.List)-1]
	}
	if _, ok := last.(*ast.ReturnStmt); !ok || overwrites(failure, errName) || p.creates(failure, map[*ast.FuncDecl]bool{}) {
		return false
	}
	every := true
	ast.Inspect(failure, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			return false // its returns are not the function's
		case *ast.ReturnStmt:
			every = every && slices.ContainsFunc(n.Results, func(result ast.Expr) bool { return names(result, errName) })
		}
		return true
	})
	return every
}

// overwrites reports whether node gives the variable another value that does
// not come from its own, as "err = cleanUp()" does and "err = errors.Join(err,
// cleanUp())" does not. A new variable of the same name counts as well, unless
// it is local to a function literal.
func overwrites(node ast.Node, variable string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		isVariable := func(expr ast.Expr) bool {
			id, ok := expr.(*ast.Ident)
			return ok && id.Name == variable
		}
		switch n := n.(type) {
		case *ast.FuncLit:
			found = found || assigns(n.Body, variable)
			return false
		case *ast.AssignStmt:
			found = found || slices.ContainsFunc(n.Lhs, isVariable) && !slices.ContainsFunc(n.Rhs, func(value ast.Expr) bool { return names(value, variable) })
		case *ast.RangeStmt:
			found = found || isVariable(n.Key) || isVariable(n.Value)
		case *ast.ValueSpec:
			found = found || slices.ContainsFunc(n.Names, func(id *ast.Ident) bool { return id.Name == variable })
		case *ast.UnaryExpr:
			found = found || n.Op == token.AND && isVariable(n.X) // written through the pointer
		}
		return !found
	})
	return found
}

// assigns reports whether the body of a function literal gives the variable
// around it a value that does not come from its own.
func assigns(body *ast.BlockStmt, variable string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if assign, ok := n.(*ast.AssignStmt); ok && assign.Tok == token.ASSIGN {
			found = found || overwrites(assign, variable)
		}
		return !found
	})
	return found
}

// deferOverwrites reports whether a deferred function of body overwrites the
// variable, which hides the error a return gave a named result.
func deferOverwrites(body *ast.BlockStmt, variable string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if deferred, ok := n.(*ast.DeferStmt); ok {
			found = found || overwrites(deferred.Call, variable)
		}
		return !found
	})
	return found
}

// names reports whether expr uses the variable.
func names(expr ast.Expr, variable string) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		found = found || ok && id.Name == variable
		return !found
	})
	return found
}

// creates reports whether node, or a function of the package it calls, makes a
// machine or a container.
func (p *computePackage) creates(node ast.Node, seen map[*ast.FuncDecl]bool) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && createsUnit(sel) {
			found = true
		}
		if call, ok := n.(*ast.CallExpr); ok && !found {
			found = slices.ContainsFunc(p.funcs[lastName(call.Fun)], func(callee *ast.FuncDecl) bool {
				if seen[callee] || callee.Body == nil {
					return false
				}
				seen[callee] = true
				return p.creates(callee.Body, seen)
			})
		}
		return !found
	})
	return found
}

func (p *computePackage) reserves(call *ast.CallExpr) bool {
	name := lastName(call.Fun)
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (name == "Reserve" || name == "Receive") {
		return lastName(sel.X) == "quotaGuard"
	}
	return slices.ContainsFunc(p.funcs[name], func(fn *ast.FuncDecl) bool {
		return returnsHold(fn) && p.reservation(fn).IsValid()
	})
}

// reaches reports whether fn, or a function of the package it calls, reserves.
func (p *computePackage) reaches(fn *ast.FuncDecl, seen map[*ast.FuncDecl]bool) bool {
	if seen[fn] || fn.Body == nil {
		return false
	}
	seen[fn] = true
	if p.reservation(fn).IsValid() {
		return true
	}
	found := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && !found {
			found = slices.ContainsFunc(p.funcs[lastName(call.Fun)], func(callee *ast.FuncDecl) bool {
				return p.reaches(callee, seen)
			})
		}
		return !found
	})
	return found
}

// importsBackend reports whether file imports a compute backend.
func importsBackend(file *ast.File) bool {
	return slices.ContainsFunc(file.Imports, func(spec *ast.ImportSpec) bool {
		imported := strings.Trim(spec.Path.Value, `"`)
		return slices.ContainsFunc(computeBackends, func(backend string) bool {
			return imported == backend || strings.HasPrefix(imported, backend+"/")
		})
	})
}

// orchestratorMethods returns the method names of compute.Orchestrator.
func orchestratorMethods(files map[string]*ast.File) []string {
	var methods []string
	for name, file := range files {
		if path.Dir(name) != computeRoot {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			spec, ok := n.(*ast.TypeSpec)
			if !ok || spec.Name.Name != "Orchestrator" {
				return true
			}
			if iface, ok := spec.Type.(*ast.InterfaceType); ok {
				for _, method := range iface.Methods.List {
					for _, id := range method.Names {
						methods = append(methods, id.Name)
					}
				}
			}
			return false
		})
	}
	return methods
}

// unreservedCreates returns every place in files that makes a machine or a
// container without a reservation from its tenant's quota before it, the
// number of creation calls it judged, and the noTenantCreates it met.
func unreservedCreates(fset *token.FileSet, files map[string]*ast.File) (findings []string, judged int, exempt map[string]bool) {
	exempt = map[string]bool{}
	packages := map[string]*computePackage{}
	checked := map[string]*ast.File{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		file := files[name]
		if strings.HasPrefix(name, "test/") || !strings.HasPrefix(name, computeRoot+"/") && !importsBackend(file) {
			continue
		}
		checked[name] = file
		dir := path.Dir(name)
		if packages[dir] == nil {
			packages[dir] = &computePackage{funcs: map[string][]*ast.FuncDecl{}, types: map[string]map[string]*ast.FuncDecl{}}
		}
		pkg := packages[dir]
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			pkg.funcs[fn.Name.Name] = append(pkg.funcs[fn.Name.Name], fn)
			if recv := receiverName(fn); recv != "" {
				if pkg.types[recv] == nil {
					pkg.types[recv] = map[string]*ast.FuncDecl{}
				}
				pkg.types[recv][fn.Name.Name] = fn
			}
		}
	}

	// A type that is an Orchestrator reserves in its Create, whatever its
	// backend calls its own creation.
	methods := orchestratorMethods(files)
	for _, dir := range slices.Sorted(maps.Keys(packages)) {
		pkg := packages[dir]
		for _, typ := range slices.Sorted(maps.Keys(pkg.types)) {
			declared := pkg.types[typ]
			if len(methods) == 0 || slices.ContainsFunc(methods, func(m string) bool { return declared[m] == nil }) {
				continue
			}
			judged++
			if !pkg.reaches(declared["Create"], map[*ast.FuncDecl]bool{}) {
				findings = append(findings, fmt.Sprintf("%s: %s.Create reaches no reservation from the tenant's quota", fset.Position(declared["Create"].Pos()), typ))
			}
		}
	}

	for _, name := range slices.Sorted(maps.Keys(checked)) {
		pkg := packages[path.Dir(name)]
		for _, decl := range checked[name].Decls {
			owner, reserved := "", token.NoPos
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner, reserved = fn.Name.Name, pkg.reservation(fn)
				if unitMethod.MatchString(owner) && fn.Recv != nil {
					// A client's own create call: its callers are judged.
					continue
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if spec, ok := n.(*ast.ValueSpec); ok && len(spec.Names) > 0 {
					if _, inFunc := decl.(*ast.FuncDecl); !inFunc {
						owner = spec.Names[0].Name
					}
				}
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || !createsUnit(sel) {
					return true
				}
				judged++
				key := name + " " + owner
				if noTenantCreates[key] != "" || claimedByCallers[key] {
					exempt[key] = true
					return true
				}
				if reserved.IsValid() && reserved < sel.Pos() {
					return true
				}
				// The package's own create, which reserves for its callers.
				if own := pkg.funcs[sel.Sel.Name]; bareCreate.MatchString(sel.Sel.Name) && slices.ContainsFunc(own, func(fn *ast.FuncDecl) bool {
					return pkg.reservation(fn).IsValid()
				}) {
					return true
				}
				findings = append(findings, fmt.Sprintf("%s: %s calls %s.%s with no reservation from the tenant's quota before it",
					fset.Position(sel.Pos()), owner, lastName(sel.X), sel.Sel.Name))
				return true
			})
		}
	}

	for _, key := range slices.Sorted(maps.Keys(claimedByCallers)) {
		file, maker, _ := strings.Cut(key, " ")
		if pkg := packages[path.Dir(file)]; pkg != nil && exempt[key] {
			for _, name := range slices.Sorted(maps.Keys(checked)) {
				if path.Dir(name) == path.Dir(file) {
					holders := append(holdersOf(checked, path.Dir(file), maker), maker)
					uses, unclaimed := pkg.unclaimedUses(checked[name], holders)
					judged += uses
					for _, pos := range unclaimed {
						findings = append(findings, fmt.Sprintf("%s: %s is used before the allocation of its machine is taken", fset.Position(pos), maker))
					}
				}
			}
		}
	}
	return findings, judged, exempt
}

// holdersOf returns the package-level variables of dir declared with the
// function as their value.
func holdersOf(files map[string]*ast.File, dir, function string) []string {
	var holders []string
	for name, file := range files {
		if path.Dir(name) != dir {
			continue
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gen.Specs {
				if value, ok := spec.(*ast.ValueSpec); ok && len(value.Names) == 1 && len(value.Values) == 1 && lastName(value.Values[0]) == function {
					holders = append(holders, value.Names[0].Name)
				}
			}
		}
	}
	return holders
}

// unclaimedUses returns how often the functions of file use one of names, and
// where they do so before they reserve.
func (p *computePackage) unclaimedUses(file *ast.File, names []string) (uses int, unclaimed []token.Pos) {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		reserved := p.reservation(fn)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && slices.Contains(names, id.Name) {
				uses++
				if !reserved.IsValid() || id.Pos() < reserved {
					unclaimed = append(unclaimed, id.Pos())
				}
			}
			return true
		})
	}
	return uses, unclaimed
}

// TestCompute_CreatesOnlyThroughAReservation asserts that every create of a
// machine or a container, on every backend and behind every build tag, takes
// it from its tenant's quota first.
func TestCompute_CreatesOnlyThroughAReservation(t *testing.T) {
	fset := token.NewFileSet()
	files := parseModuleSources(t, fset, moduleRoot(t))
	if len(orchestratorMethods(files)) == 0 {
		t.Fatal("compute.Orchestrator was not found; the guard does not know what an orchestrator is")
	}
	findings, judged, exempt := unreservedCreates(fset, files)
	if judged == 0 {
		t.Fatal("no create was found; the guard is not reading the backends")
	}
	for _, finding := range findings {
		t.Error(finding)
	}
	for key := range noTenantCreates {
		if !exempt[key] {
			t.Errorf("noTenantCreates names %q, which creates nothing", key)
		}
	}
	for key := range claimedByCallers {
		if !exempt[key] {
			t.Errorf("claimedByCallers names %q, which creates nothing", key)
		}
	}
}

// quotaMethods returns the exported functions and methods of the compute
// packages that take or return a type of the quota guard. A caller of the
// public API could set or clear an orchestrator's guard through one.
func quotaMethods(files map[string]*ast.File) []string {
	var found []string
	for file, parsed := range files {
		if !strings.HasPrefix(file, computeRoot+"/") || strings.Contains(file, "/internal/") {
			continue
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !fn.Name.IsExported() {
				continue
			}
			ast.Inspect(fn.Type, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && lastName(sel.X) == "computequota" {
					found = append(found, file+" "+fn.Name.Name)
					return false
				}
				return true
			})
		}
	}
	slices.Sort(found)
	return slices.Compact(found)
}

func TestCompute_GuardIsNotPublicAPI(t *testing.T) {
	for _, method := range quotaMethods(parseModuleSources(t, token.NewFileSet(), moduleRoot(t))) {
		t.Errorf("%s: only computequota.Install sets an orchestrator's guard", method)
	}

	parsed, err := parser.ParseFile(token.NewFileSet(), "a.go", `package aws
func (o *Orch) SetQuotaGuard(guard *computequota.Guard) {}
func (o *Orch) bindQuota(guard *computequota.Guard) {}`, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := quotaMethods(map[string]*ast.File{"pkg/compute/aws/a.go": parsed})
	if want := []string{"pkg/compute/aws/a.go SetQuotaGuard"}; !slices.Equal(got, want) {
		t.Errorf("methods = %q, want %q", got, want)
	}
}

// TestComputeReservationRule shows what the rule refuses and what it lets pass.
func TestComputeReservationRule(t *testing.T) {
	const iface = `package compute
type Orchestrator interface { Create() error; Delete() error }
`
	for _, tc := range []struct {
		name, file, src string
		want            int
	}{
		{"reserved before the call", "pkg/compute/aws/a.go", `package aws
func (o *orch) launch() error {
	hold, err := o.quotaGuard.Reserve()
	if err != nil { return err }
	defer hold.GiveBack()
	return o.client.RunInstances()
}`, 0},
		{"reserved through a helper", "pkg/compute/aws/a.go", `package aws
func (o *orch) take() (*computequota.Hold, error) { return o.quotaGuard.Reserve() }
func (o *orch) launch() error {
	hold, err := o.take()
	if err != nil { return fmt.Errorf("launch: %w", err) }
	return o.client.RunInstances()
}`, 0},
		{"reserved through a helper that answers more", "pkg/compute/aws/a.go", `package aws
func (o *orch) take() (*computequota.Hold, int, error) {
	hold, err := o.quotaGuard.Reserve()
	return hold, 1, err
}
func (o *orch) launch() error {
	hold, disk, err := o.take()
	if err != nil { return err }
	return o.client.RunInstances()
}`, 0},
		{"failed reservation not looked at", "pkg/compute/aws/a.go", `package aws
func (o *orch) take() (*computequota.Hold, error) { return o.quotaGuard.Reserve() }
func (o *orch) launch() error {
	hold, err := o.take()
	return o.client.RunInstances()
}`, 1},
		{"failed reservation dropped", "pkg/compute/aws/a.go", `package aws
func (o *orch) launch() error {
	hold, _ := o.quotaGuard.Reserve()
	return o.client.RunInstances()
}`, 1},
		{"failed reservation only logged", "pkg/compute/aws/a.go", `package aws
func (o *orch) launch() error {
	hold, err := o.quotaGuard.Reserve()
	if err != nil { o.logger.Warn(err) }
	return o.client.RunInstances()
}`, 1},
		{"failed reservation hidden by the helper", "pkg/compute/aws/a.go", `package aws
func (o *orch) take() (*computequota.Hold, error) {
	hold, err := o.quotaGuard.Reserve()
	if err != nil { return nil, nil }
	return hold, nil
}
func (o *orch) launch() error {
	hold, err := o.take()
	if err != nil { return err }
	return o.client.RunInstances()
}`, 1},
		{"created in the error branch", "pkg/compute/aws/a.go", `package aws
func (o *orch) launch() error {
	hold, err := o.quotaGuard.Reserve()
	if err != nil {
		o.client.RunInstances()
		return err
	}
	return nil
}`, 1},
		{"created in the error's return", "pkg/compute/aws/a.go", `package aws
func (o *orch) launch() error {
	hold, err := o.quotaGuard.Reserve()
	if err != nil { return errors.Join(err, o.client.RunInstances()) }
	return nil
}`, 1},
		{"created by a helper in the error branch", "pkg/compute/aws/a.go", `package aws
func (o *orch) spawn() error {
	hold, err := o.quotaGuard.Reserve()
	if err != nil { return err }
	return o.client.RunInstances()
}
func (o *orch) launch() error {
	hold, err := o.quotaGuard.Reserve()
	if err != nil {
		o.spawn()
		return err
	}
	return o.client.RunInstances()
}`, 1},
		{"failed reservation overwritten by the clean-up", "pkg/compute/aws/a.go", `package aws
func (o *orch) take() (*computequota.Hold, error) {
	hold, err := o.quotaGuard.Reserve()
	if err != nil {
		err = o.cleanUp()
		return nil, err
	}
	return hold, nil
}
func (o *orch) launch() error {
	hold, err := o.take()
	if err != nil { return err }
	return o.client.RunInstances()
}`, 1},
		{"failed reservation shadowed by the clean-up", "pkg/compute/aws/a.go", `package aws
func (o *orch) take() (*computequota.Hold, error) {
	hold, err := o.quotaGuard.Reserve()
	if err != nil {
		if err := o.cleanUp(); err != nil { return nil, err }
		return nil, err
	}
	return hold, nil
}
func (o *orch) launch() error {
	hold, err := o.take()
	if err != nil { return err }
	return o.client.RunInstances()
}`, 1},
		{"failed reservation written through a pointer", "pkg/compute/aws/a.go", `package aws
func (o *orch) take() (*computequota.Hold, error) {
	hold, err := o.quotaGuard.Reserve()
	if err != nil {
		o.cleanUp(&err)
		return nil, err
	}
	return hold, nil
}
func (o *orch) launch() error {
	hold, err := o.take()
	if err != nil { return err }
	return o.client.RunInstances()
}`, 1},
		{"failed reservation overwritten by a deferred clean-up", "pkg/compute/aws/a.go", `package aws
func (o *orch) take() (hold *computequota.Hold, err error) {
	defer func() { err = o.cleanUp() }()
	hold, err = o.quotaGuard.Reserve()
	if err != nil { return nil, err }
	return hold, nil
}
func (o *orch) launch() error {
	hold, err := o.take()
	if err != nil { return err }
	return o.client.RunInstances()
}`, 1},
		{"failed reservation joined with the clean-up", "pkg/compute/aws/a.go", `package aws
func (o *orch) take() (*computequota.Hold, error) {
	defer func() {
		if err := o.close(); err != nil { o.logger.Warn(err) }
	}()
	hold, err := o.quotaGuard.Reserve()
	if err != nil {
		err = errors.Join(err, o.cleanUp())
		return nil, err
	}
	return hold, nil
}
func (o *orch) launch() error {
	hold, err := o.take()
	if err != nil { return err }
	return o.client.RunInstances()
}`, 0},
		{"receiver after the claim", "pkg/compute/vm_receive.go", `package compute
var newIncomingReceiver = defaultNewIncomingReceiver
func defaultNewIncomingReceiver() error { return qemu.NewVM() }
func (o *orch) receiveHold() (*computequota.Hold, error) { return o.quotaGuard.Receive() }
func (o *orch) ReceiveIncoming() error {
	hold, err := o.receiveHold()
	if err != nil { return err }
	return newIncomingReceiver()
}`, 0},
		{"receiver without a claim", "pkg/compute/vm_receive.go", `package compute
var newIncomingReceiver = defaultNewIncomingReceiver
func defaultNewIncomingReceiver() error { return qemu.NewVM() }
func (o *orch) receiveHold() (*computequota.Hold, error) { return o.quotaGuard.Receive() }
func (o *orch) ReceiveIncoming() error {
	return newIncomingReceiver()
}`, 1},
		{"receiver before the claim", "pkg/compute/vm_receive.go", `package compute
var newIncomingReceiver = defaultNewIncomingReceiver
func defaultNewIncomingReceiver() error { return qemu.NewVM() }
func (o *orch) receiveHold() (*computequota.Hold, error) { return o.quotaGuard.Receive() }
func (o *orch) ReceiveIncoming() error {
	recv := newIncomingReceiver()
	hold, err := o.receiveHold()
	if err != nil { return err }
	return recv
}`, 1},
		{"receiver made directly without a claim", "pkg/compute/vm_receive.go", `package compute
var newIncomingReceiver = defaultNewIncomingReceiver
func defaultNewIncomingReceiver() error { return qemu.NewVM() }
func (o *orch) receiveHold() (*computequota.Hold, error) { return o.quotaGuard.Receive() }
func (o *orch) ReceiveIncoming() error {
	return defaultNewIncomingReceiver()
}`, 1},
		{"receiver after a claim whose failure is dropped", "pkg/compute/vm_receive.go", `package compute
var newIncomingReceiver = defaultNewIncomingReceiver
func defaultNewIncomingReceiver() error { return qemu.NewVM() }
func (o *orch) receiveHold() (*computequota.Hold, error) { return o.quotaGuard.Receive() }
func (o *orch) ReceiveIncoming() error {
	hold, _ := o.receiveHold()
	return newIncomingReceiver()
}`, 1},
		{"one failure path without the error", "pkg/compute/aws/a.go", `package aws
func (o *orch) take() (*computequota.Hold, error) {
	hold, err := o.quotaGuard.Reserve()
	if err != nil {
		if o.lenient { return nil, nil }
		return nil, err
	}
	return hold, nil
}
func (o *orch) launch() error {
	hold, err := o.take()
	if err != nil { return err }
	return o.client.RunInstances()
}`, 1},
		{"no reservation", "pkg/compute/aws/a.go", `package aws
func (o *orch) clone() error { return o.client.RunInstances() }`, 1},
		{"reserved after the call", "pkg/compute/aws/a.go", `package aws
func (o *orch) clone() error {
	err := o.client.RunInstances()
	hold, err := o.quotaGuard.Reserve()
	return err
}`, 1},
		{"reserved on one branch only", "pkg/compute/aws/a.go", `package aws
func (o *orch) clone() error {
	if o.counted { hold, err := o.quotaGuard.Reserve() }
	return o.client.RunInstances()
}`, 1},
		{"another reservation", "pkg/compute/aws/a.go", `package aws
func (o *orch) clone() error {
	port, err := o.ports.Reserve()
	return o.client.RunInstances()
}`, 1},
		{"create named by its client", "pkg/compute/azure/a.go", `package azure
func (o *orch) restore() error { return o.vms.BeginCreateOrUpdate() }`, 1},
		{"disk", "pkg/compute/azure/a.go", `package azure
func (o *orch) restore() error { return o.disks.BeginCreateOrUpdate() }`, 0},
		{"new backend with its own verbs", "pkg/compute/new/a.go", `package new
type cloud struct{}
func (c *cloud) Create() error { return c.api.Spawn() }
func (c *cloud) Delete() error { return nil }`, 1},
		{"backend used outside the compute packages", "pkg/api/a.go", `package api
import "github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
func quick() error { return qemu.NewVM() }`, 1},
		{"client of the compute service", "pkg/api/a.go", `package api
func (h *handler) create() error { return h.server.CreateVM() }`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			files := map[string]*ast.File{}
			for name, src := range map[string]string{computeRoot + "/orchestrator.go": iface, tc.file: tc.src} {
				file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
				if err != nil {
					t.Fatalf("parse %s: %v", name, err)
				}
				files[name] = file
			}
			if findings, _, _ := unreservedCreates(fset, files); len(findings) != tc.want {
				t.Errorf("findings = %q, want %d", findings, tc.want)
			}
		})
	}
}
