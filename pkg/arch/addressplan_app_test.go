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
// 1918 address that the Go source data builds from integer literals, which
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
	check := func(at token.Pos, typ ast.Expr, octets []ast.Expr) {
		addr, ok := literalIPv4(typ, octets)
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
				check(n.Pos(), nil, n.Args)
			case "IP", "AddrFromSlice":
				if len(n.Args) != 1 {
					break
				}
				if lit, ok := n.Args[0].(*ast.CompositeLit); ok && isByteArray(lit.Type, false) {
					check(lit.Pos(), lit.Type, lit.Elts)
				}
			}
		case *ast.CompositeLit:
			if isAddressType(n.Type) {
				check(n.Pos(), n.Type, n.Elts)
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
					check(lit.Pos(), elem, lit.Elts)
				}
			}
		}
		return true
	})
	return findings, nil
}

// literalIPv4 returns the address that the integer literals octets spell, in
// any base Go accepts, as elements of a literal of type typ (nil for call
// arguments). As in Go, a key sets the position of its element, an element
// without a key follows the one before it, and a position left out is zero.
func literalIPv4(typ ast.Expr, octets []ast.Expr) (netip.Addr, bool) {
	var quad [4]byte
	var next, size uint64
	if array, ok := typ.(*ast.ArrayType); ok {
		// A slice or a [...] array has no length literal: its last
		// position alone sets its size.
		size, _ = literalUint(array.Len)
	}
	for _, octet := range octets {
		if kv, ok := octet.(*ast.KeyValueExpr); ok {
			if next, ok = literalUint(kv.Key); !ok {
				return netip.Addr{}, false
			}
			octet = kv.Value
		}
		value, ok := literalUint(octet)
		if !ok || value > 0xff || next >= uint64(len(quad)) {
			return netip.Addr{}, false
		}
		quad[next] = byte(value)
		next++
		size = max(size, next)
	}
	return netip.AddrFrom4(quad), size == uint64(len(quad))
}

// literalUint returns the value of an integer literal.
func literalUint(expr ast.Expr) (uint64, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, false
	}
	value, err := strconv.ParseUint(lit.Value, 0, 32)
	return value, err == nil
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
	t.Parallel()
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
	for _, octets := range []string{
		"0: 10, 1: 4, 2: 6, 3: 2",
		"3: 2, 1: 4, 0: 10, 2: 6",
		"2: 6, 2, 0: 10, 4",
		"0x0: 10, 4, 0b10: 6, 2",
	} {
		for _, form := range []string{
			"net.IP{%s}",
			"net.IP([]byte{%s})",
			"netip.AddrFrom4([4]byte{%s})",
			"netip.AddrFrom4([...]byte{%s})",
			"[][4]byte{{%s}}",
			"[]net.IP{1: {%s}}",
		} {
			expr := fmt.Sprintf(form, octets)
			require.Equal(t, []string{"x_test.go:3: " + private}, scan(expr), expr)
		}
	}
	sparse := netip.AddrFrom4([4]byte{10, 0, 0, 2}).String()
	require.Equal(t, []string{"x_test.go:3: " + sparse}, scan("net.IP{3: 2, 0: 10}"))
	network := netip.AddrFrom4([4]byte{10, 0, 0, 0}).String()
	require.Equal(t, []string{"x_test.go:3: " + network}, scan("[4]byte{0: 10}"))
	require.Equal(t, []string{"x_test.go:3: " + network}, scan("[][4]byte{{10}}"))

	require.Equal(t, []string{"x_test.go:3: " + private}, scan("net.IPv4(10, 4, 6, 2)"))

	for _, expr := range []string{
		"net.IPv4(198, 18, 6, 2)",
		"net.IPv4(127, 0, 0, 1)",
		"net.IPv4(172, 32, 0, 1)",
		"net.IPv4(10, 4, 6, host)",
		"netip.AddrFrom4([4]byte{192, 0, 2, 10})",
		"send([]byte{10, 4, 6, 2})",
		"date(10, 19, 12, 0)",
		"[4]byte{3: 10, 2: 4, 1: 6, 0: 2}",
		"[4]byte{first: 10, 4, 6, 2}",
		"[4]byte{0: 10, 1: 4, 2: 6, 3: host}",
		"net.IP{0: 10}",
		"net.IP{0: 10, 4: 1}",
		"[8]byte{0: 10, 1: 4, 2: 6, 3: 2}",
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
