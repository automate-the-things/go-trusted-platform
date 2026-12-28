package arch

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// appFixtureDirs are the directories whose test files must take their
// example addresses from the documentation ranges (RFC 5737, RFC 2544,
// RFC 3849), never from RFC 1918. Only the test files directly in each
// directory are read, not its subdirectories.
var appFixtureDirs = []string{
	"cmd/deployer-pin",
	"cmd/platformctl",
	"pkg/app",
	"pkg/app/backends",
}

// appFixtureExemptions are the test files in appFixtureDirs that still
// carry a private address, each with its reason. An exempt file that is gone
// or no longer has a finding fails the guard, so the list only shrinks.
var appFixtureExemptions = map[string]string{
	"pkg/app/bmc_enroll_test.go":   "an open pull request edits this file; a later slice of #2350 changes it",
	"pkg/app/coverage_964_test.go": "an open pull request edits this file; a later slice of #2350 changes it",
}

// numericPrivateAddressFindings returns one "name:line: addr" finding per RFC
// 1918 address that the Go source data builds from four integer literals, which
// privateAddressFindings cannot see: net.IPv4(a, b, c, d), a net.IP or [4]byte
// literal, and a []byte literal given to net.IP or netip.AddrFromSlice. Any
// other []byte literal is plain data, not an address.
func numericPrivateAddressFindings(name, data string) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, data, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var findings []string
	check := func(at token.Pos, octets []ast.Expr) {
		addr, ok := literalIPv4(octets)
		if !ok {
			return
		}
		for _, block := range privateRanges {
			if block.Contains(addr) {
				findings = append(findings, fmt.Sprintf("%s:%d: %s", name, fset.Position(at).Line, addr))
				return
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			switch calledName(n.Fun) {
			case "IPv4":
				check(n.Pos(), n.Args)
			case "IP", "AddrFromSlice":
				if len(n.Args) != 1 {
					break
				}
				if lit, ok := n.Args[0].(*ast.CompositeLit); ok && isByteArray(lit.Type, false) {
					check(lit.Pos(), lit.Elts)
				}
			}
		case *ast.CompositeLit:
			if isAddressType(n.Type) {
				check(n.Pos(), n.Elts)
			}
			// The elements of a slice, array or map literal may leave out
			// their type: [][4]byte{{a, b, c, d}}.
			var elem ast.Expr
			switch typ := n.Type.(type) {
			case *ast.ArrayType:
				elem = typ.Elt
			case *ast.MapType:
				elem = typ.Value
			}
			if !isAddressType(elem) {
				break
			}
			for _, elt := range n.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					elt = kv.Value
				}
				if lit, ok := elt.(*ast.CompositeLit); ok && lit.Type == nil {
					check(lit.Pos(), lit.Elts)
				}
			}
		}
		return true
	})
	return findings, nil
}

// literalIPv4 returns the address that four integer literals spell, in any
// base Go accepts.
func literalIPv4(octets []ast.Expr) (netip.Addr, bool) {
	var quad [4]byte
	if len(octets) != len(quad) {
		return netip.Addr{}, false
	}
	for i, octet := range octets {
		lit, ok := octet.(*ast.BasicLit)
		if !ok || lit.Kind != token.INT {
			return netip.Addr{}, false
		}
		value, err := strconv.ParseUint(lit.Value, 0, 8)
		if err != nil {
			return netip.Addr{}, false
		}
		quad[i] = byte(value)
	}
	return netip.AddrFrom4(quad), true
}

// calledName returns the last name of a possibly package-qualified name, so
// an import alias does not hide a constructor.
func calledName(expr ast.Expr) string {
	switch expr := expr.(type) {
	case *ast.SelectorExpr:
		return expr.Sel.Name
	case *ast.Ident:
		return expr.Name
	}
	return ""
}

// isAddressType reports whether typ is net.IP or an array of four bytes.
func isAddressType(typ ast.Expr) bool {
	return calledName(typ) == "IP" || isByteArray(typ, true)
}

// isByteArray reports whether typ is an array of bytes with a length (sized)
// or a slice of bytes.
func isByteArray(typ ast.Expr, sized bool) bool {
	array, ok := typ.(*ast.ArrayType)
	if !ok || (array.Len != nil) != sized {
		return false
	}
	elem := calledName(array.Elt)
	return elem == "byte" || elem == "uint8"
}

// appFixtureFindings walks the test files directly in appFixtureDirs below
// root and returns their private address findings, keyed by file.
func appFixtureFindings(t *testing.T, root string) map[string][]string {
	t.Helper()
	byFile := map[string][]string{}
	for _, dir := range appFixtureDirs {
		base := filepath.Join(root, filepath.FromSlash(dir))
		err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path != base {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			name := dir + "/" + d.Name()
			numeric, err := numericPrivateAddressFindings(name, string(data))
			if err != nil {
				return err
			}
			if found := append(privateAddressFindings(name, string(data)), numeric...); len(found) > 0 {
				byFile[name] = found
			}
			return nil
		})
		require.NoError(t, err, dir)
	}
	return byFile
}

// TestAppFixturesCarryNoPrivateAddresses requires the app, platformctl and
// deployer-pin test fixtures to carry no RFC 1918 address (#2350): the
// repository is public.
func TestAppFixturesCarryNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	byFile := appFixtureFindings(t, root)

	var findings []string
	for name, found := range byFile {
		if _, exempt := appFixtureExemptions[name]; exempt {
			continue
		}
		findings = append(findings, found...)
	}
	sort.Strings(findings)
	require.Empty(t, findings, "test fixtures must use RFC 5737, RFC 2544 or RFC 3849 addresses, not RFC 1918")

	var stale []string
	for name, reason := range appFixtureExemptions {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(name))); err != nil {
			stale = append(stale, name+": exempt ("+reason+") but absent")
			continue
		}
		if len(byFile[name]) == 0 {
			stale = append(stale, name+": exempt ("+reason+") but has no private address left")
		}
	}
	sort.Strings(stale)
	require.Empty(t, stale, "drop the exemption of a file that no longer needs it")
}

// TestNumericPrivateAddressFindings pins the numeric half of the fixture
// guard: an RFC 1918 address built from integer literals is a finding.
func TestNumericPrivateAddressFindings(t *testing.T) {
	scan := func(expr string) []string {
		t.Helper()
		found, err := numericPrivateAddressFindings("x_test.go", "package x\n\nvar _ = "+expr+"\n")
		require.NoError(t, err, expr)
		return found
	}
	for _, octets := range []string{"10, 4, 6, 2", "172, 20, 1, 1", "192, 168, 7, 9", "0x0a, 0b1, 0o2, 3"} {
		for _, form := range []string{
			"net.IPv4(%s)",
			"stdnet.IPv4(%s).To4()",
			"net.IP{%s}",
			"net.IP([]byte{%s})",
			"netip.AddrFrom4([4]byte{%s})",
			"netip.AddrFrom4([...]uint8{%s})",
			"first(netip.AddrFromSlice([]byte{%s}))",
			"[]net.IP{{%s}}",
			"[][4]byte{{%s}}",
			`map[string]net.IP{"a": {%s}}`,
		} {
			expr := fmt.Sprintf(form, octets)
			require.Len(t, scan(expr), 1, expr)
		}
	}
	private := netip.AddrFrom4([4]byte{10, 4, 6, 2}).String()
	require.Equal(t, []string{"x_test.go:3: " + private}, scan("net.IPv4(10, 4, 6, 2)"))

	for _, expr := range []string{
		"net.IPv4(198, 18, 6, 2)",
		"net.IPv4(127, 0, 0, 1)",
		"net.IPv4(172, 32, 0, 1)",
		"net.IPv4(10, 4, 6, host)",
		"netip.AddrFrom4([4]byte{192, 0, 2, 10})",
		"send([]byte{10, 4, 6, 2})",
		"date(10, 19, 12, 0)",
	} {
		require.Empty(t, scan(expr), expr)
	}

	_, err := numericPrivateAddressFindings("x_test.go", "not go")
	require.Error(t, err)
}

// TestAppFixtureFindingsReportsNumericAddresses pins that the walk over the
// fixture directories reports an address built from integer literals.
func TestAppFixtureFindingsReportsNumericAddresses(t *testing.T) {
	root := t.TempDir()
	for _, dir := range appFixtureDirs {
		require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0o755))
	}
	fixture := filepath.Join(root, "pkg", "app", "x_test.go")
	require.NoError(t, os.WriteFile(fixture, []byte("package app\n\nvar _ = net.IPv4(10, 4, 6, 2)\n"), 0o600))

	private := netip.AddrFrom4([4]byte{10, 4, 6, 2}).String()
	require.Equal(t, map[string][]string{
		"pkg/app/x_test.go": {
			"pkg/app/x_test.go:3: net.IPv4(10, 4, ...)",
			"pkg/app/x_test.go:3: " + private,
		},
	}, appFixtureFindings(t, root))
}
