package arch

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// octetAddressFindings returns one "name:line: expression" finding per IPv4
// address that Go source src builds from numeric octets inside an RFC 1918
// block: an IPv4(a, b, c, d) call, or a net.IP, byte slice or byte array
// literal of 4 octets (or 16, IPv4-mapped). privateAddressFindings sees only
// dotted quads, so it misses these. An octet that is not a constant expression
// of literals may hold any value: the address is a finding when the constant
// octets alone place it in a block.
func octetAddressFindings(name, src string) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var findings []string
	report := func(n ast.Expr, octets []ast.Expr) {
		if privateOctets(octets) {
			findings = append(findings, fmt.Sprintf("%s:%d: %s", name, fset.Position(n.Pos()).Line, octetsString(octets)))
		}
	}
	// elided holds the type of each composite literal that leaves it to the
	// enclosing literal, as the elements of [][4]byte{{...}} do.
	elided := map[*ast.CompositeLit]ast.Expr{}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if len(n.Args) == 4 && baseName(n.Fun) == "IPv4" {
				report(n, n.Args)
			}
		case *ast.CompositeLit:
			typ := n.Type
			if typ == nil {
				typ = elided[n]
			}
			elideElementTypes(elided, typ, n)
			if octets, ok := literalOctets(typ, n); ok {
				report(n, octets)
			}
		}
		return true
	})
	return findings, nil
}

// elideElementTypes records the element type of lit, whose own type is typ,
// for each of its keys and values that is a literal without a type.
func elideElementTypes(elided map[*ast.CompositeLit]ast.Expr, typ ast.Expr, lit *ast.CompositeLit) {
	var key, value ast.Expr
	switch typ := typ.(type) {
	case *ast.ArrayType:
		value = typ.Elt
	case *ast.MapType:
		key, value = typ.Key, typ.Value
	default:
		return
	}
	record := func(e, t ast.Expr) {
		if child, ok := e.(*ast.CompositeLit); ok && child.Type == nil && t != nil {
			elided[child] = t
		}
	}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			record(kv.Key, key)
			elt = kv.Value
		}
		record(elt, value)
	}
}

// literalOctets returns the 4 or 16 octets of lit when typ is net.IP or a
// slice or array of bytes. An octet the literal leaves out is nil.
func literalOctets(typ ast.Expr, lit *ast.CompositeLit) ([]ast.Expr, bool) {
	size := 0
	if array, ok := typ.(*ast.ArrayType); ok {
		if elt := baseName(array.Elt); elt != "byte" && elt != "uint8" {
			return nil, false
		}
		if n, ok := constantValue(array.Len); ok && n <= 16 {
			size = int(n)
		}
	} else if typ == nil || baseName(typ) != "IP" {
		return nil, false
	}
	var octets [16]ast.Expr
	next := 0
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			i, ok := constantValue(kv.Key)
			if !ok || i >= 16 {
				return nil, false
			}
			next, elt = int(i), kv.Value
		}
		if next >= len(octets) {
			return nil, false
		}
		octets[next] = elt
		next++
		size = max(size, next)
	}
	return octets[:size], size == 4 || size == 16
}

// privateOctets reports whether the constant octets place the address in an
// RFC 1918 block whatever the other octets hold.
func privateOctets(octets []ast.Expr) bool {
	low, high := make([]byte, len(octets)), make([]byte, len(octets))
	for i, e := range octets {
		if e == nil {
			continue
		}
		v, ok := constantValue(e)
		switch {
		case !ok:
			high[i] = 0xff
		case v > 0xff:
			return false
		default:
			low[i], high[i] = byte(v), byte(v)
		}
	}
	first, ok := netip.AddrFromSlice(low)
	if !ok {
		return false
	}
	last, _ := netip.AddrFromSlice(high)
	for _, block := range privateRanges {
		if block.Contains(first.Unmap()) && block.Contains(last.Unmap()) {
			return true
		}
	}
	return false
}

// constantValue evaluates e when it is a non-negative integer constant built
// from literals and predeclared types only, such as 10, 0x0a or byte(10).
func constantValue(e ast.Expr) (uint64, bool) {
	if e == nil {
		return 0, false
	}
	tv, err := types.Eval(token.NewFileSet(), nil, token.NoPos, types.ExprString(e))
	if err != nil || tv.Value == nil {
		return 0, false
	}
	v := constant.ToInt(tv.Value)
	if v.Kind() != constant.Int {
		return 0, false
	}
	return constant.Uint64Val(v)
}

// baseName returns the identifier e names, without its package qualifier.
func baseName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	}
	return ""
}

// octetsString prints octets as the source has them.
func octetsString(octets []ast.Expr) string {
	parts := make([]string, len(octets))
	for i, e := range octets {
		parts[i] = "0"
		if e != nil {
			parts[i] = types.ExprString(e)
		}
	}
	return "octets " + strings.Join(parts, ", ")
}

// TestOctetAddressFindings pins the numeric-octet scanner itself.
func TestOctetAddressFindings(t *testing.T) {
	tests := map[string]struct {
		expr string
		want int
	}{
		"IPv4 call, as arp/dad_test.go had":           {"net.IPv4(10, 4, 200, 1)", 1},
		"AddrFrom4, as overlay/benchmark_test.go had": {"netip.AddrFrom4([4]byte{172, 16, byte(n >> 8), byte(n)})", 1},
		"net.IP literal":                           {"net.IP{192, 168, 1, 100}", 1},
		"byte slice":                               {"net.IP([]byte{10, 0, 0, 1})", 1},
		"uint8 array":                              {"[4]uint8{10, 0, 0, 1}", 1},
		"array of inferred length":                 {"[...]byte{10, 0, 0, 1}", 1},
		"array with octets left out":               {"[4]byte{10}", 1},
		"keyed octets":                             {"[4]byte{3: 1, 0: 192, 1: 168}", 1},
		"hexadecimal and converted octets":         {"net.IPv4(0xc0, byte(168), 0, 1)", 1},
		"IPv4-mapped net.IP":                       {"net.IP{10: 0xff, 11: 0xff, 12: 10, 13: 0, 14: 0, 15: 1}", 1},
		"elided element types":                     {"[][4]byte{{10, 0, 0, 1}, {192, 0, 2, 1}, {172, 31, 0, 1}}", 2},
		"elided map key and value types":           {"map[[4]byte]net.IP{{10, 0, 0, 1}: {10, 0, 0, 2}}", 2},
		"call over several lines":                  {"net.IPv4(\n10,\n0,\n0,\n1,\n)", 1},
		"documentation range":                      {"net.IPv4(192, 0, 2, 1)", 0},
		"benchmark range":                          {"netip.AddrFrom4([4]byte{198, 18, byte(n >> 8), byte(n)})", 0},
		"next to a private block":                  {"[][4]byte{{172, 15, 0, 1}, {172, 32, 0, 1}, {192, 169, 0, 1}, {11, 0, 0, 1}}", 0},
		"octets that do not settle the block":      {"[][4]byte{{172, byte(n), 0, 1}, {byte(n), 0, 0, 1}}", 0},
		"MAC address":                              {"net.HardwareAddr{10, 0, 0, 0, 0, 1}", 0},
		"bytes that are no address":                {"[]byte{10, 0, 0, 1, 2}", 0},
		"16 bytes that are no IPv4-mapped address": {"[16]byte{10, 0, 0, 1}", 0},
		"more than 16 bytes":                       {"[]byte{10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}", 0},
		"integers that are no bytes":               {"[]int{10, 0, 0, 1}", 0},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := octetAddressFindings("x_test.go", "package x\n\nvar v = "+tc.expr+"\n")
			require.NoError(t, err)
			require.Len(t, got, tc.want)
			for _, f := range got {
				require.True(t, strings.HasPrefix(f, "x_test.go:3: octets "), f)
			}
		})
	}
	_, err := octetAddressFindings("x_test.go", "not Go")
	require.Error(t, err)
}
