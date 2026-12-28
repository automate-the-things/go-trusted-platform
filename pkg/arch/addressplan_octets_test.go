package arch

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// octetAddressFindings returns one "name:line: expression" finding per IPv4
// address that Go source src builds from numeric octets inside an RFC 1918
// block: an IPv4(a, b, c, d) call, or a net.IP, byte slice or byte array
// literal of 4 octets (or 16, IPv4-mapped). privateAddressFindings sees only
// dotted quads, so it misses these. An octet that is not a constant expression
// may hold any value: the address is a finding when the constant octets alone
// place it in a block. Constants declared in src resolve, and so do the
// package-level ones of siblings, the sources of the other files in its
// directory; an imported constant does not.
func octetAddressFindings(name, src string, siblings ...string) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	consts, err := newConstantScope(fset, file, siblings)
	if err != nil {
		return nil, err
	}
	var findings []string
	report := func(n ast.Expr, octets []ast.Expr) {
		if consts.privateOctets(octets) {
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
			if octets, ok := consts.literalOctets(typ, n); ok {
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
func (c constantScope) literalOctets(typ ast.Expr, lit *ast.CompositeLit) ([]ast.Expr, bool) {
	size := 0
	if array, ok := typ.(*ast.ArrayType); ok {
		if elt := baseName(array.Elt); elt != "byte" && elt != "uint8" {
			return nil, false
		}
		// An array of a stated length is an address only when that length is
		// known to be 4 or 16, however few of its elements are written out.
		if _, inferred := array.Len.(*ast.Ellipsis); array.Len != nil && !inferred {
			n, ok := c.value(array.Len)
			if !ok || (n != 4 && n != 16) {
				return nil, false
			}
			size = int(n)
		}
	} else if typ == nil || baseName(typ) != "IP" {
		return nil, false
	}
	var octets [16]ast.Expr
	next := 0
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			i, ok := c.value(kv.Key)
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
func (c constantScope) privateOctets(octets []ast.Expr) bool {
	low, high := make([]byte, len(octets)), make([]byte, len(octets))
	for i, e := range octets {
		if e == nil {
			continue
		}
		v, ok := c.value(e)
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

// constantScope evaluates the constant expressions of one parsed file.
type constantScope struct {
	fset *token.FileSet
	pkg  *types.Package
}

// newConstantScope type-checks file with the package-level constants and types
// of siblings. Imports stay unresolved and type errors are ignored: only the
// constants matter, and one that does not resolve has no value.
func newConstantScope(fset *token.FileSet, file *ast.File, siblings []string) (constantScope, error) {
	// The checker takes the package name of the first file and skips the
	// files of any other package, such as x beside x_test.
	files := []*ast.File{file}
	for i, src := range siblings {
		sibling, err := parser.ParseFile(fset, fmt.Sprintf("sibling%d.go", i), src, parser.SkipObjectResolution)
		if err != nil {
			return constantScope{}, err
		}
		sibling.Decls = slices.DeleteFunc(sibling.Decls, func(d ast.Decl) bool {
			gen, ok := d.(*ast.GenDecl)
			return !ok || (gen.Tok != token.CONST && gen.Tok != token.TYPE)
		})
		files = append(files, sibling)
	}
	conf := types.Config{Error: func(error) {}}
	pkg, _ := conf.Check(file.Name.Name, fset, files, nil)
	return constantScope{fset: fset, pkg: pkg}, nil
}

// value evaluates e, an expression of the file, when it is a non-negative
// integer constant where it stands, such as 10, byte(0x0a) or a named constant.
func (c constantScope) value(e ast.Expr) (uint64, bool) {
	if e == nil {
		return 0, false
	}
	tv, err := types.Eval(c.fset, c.pkg, e.Pos(), types.ExprString(e))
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
		"larger array with 4 octets set":           {"[32]byte{10, 0, 0, 1}", 0},
		"larger array with keyed octets":           {"[32]byte{0: 192, 1: 168, 3: 1}", 0},
		"larger array with 16 octets set":          {"[20]byte{10: 0xff, 11: 0xff, 12: 10, 15: 1}", 0},
		"array of 5 to 15 bytes":                   {"[6]byte{10, 0, 0, 1}", 0},
		"array of unknown length":                  {"[sha256.Size]byte{10, 0, 0, 1}", 0},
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

// TestOctetAddressFindingsResolvesNamedConstants pins which named constants
// the scanner resolves: those in scope where the address stands.
func TestOctetAddressFindingsResolvesNamedConstants(t *testing.T) {
	tests := map[string]struct {
		src      string
		siblings []string
		want     []string
	}{
		"package constant in a call": {
			src:  "package x\nimport \"net\"\nconst prefix = 10\nvar v = net.IPv4(prefix, 4, 200, 1)\n",
			want: []string{"x_test.go:4: octets prefix, 4, 200, 1"},
		},
		"typed and derived constants declared later": {
			src:  "package x\nvar v = [4]byte{a, b + 1, 0, 1}\nconst (\na byte = 172\nb = 15\n)\n",
			want: []string{"x_test.go:2: octets a, b + 1, 0, 1"},
		},
		"iota": {
			src:  "package x\nconst (\n_ = iota + 9\nten\n)\nvar v = []byte{ten, 0, 0, 1}\n",
			want: []string{"x_test.go:6: octets ten, 0, 0, 1"},
		},
		"local constant": {
			src:  "package x\nfunc f() {\nconst prefix = 10\n_ = net.IP{prefix, 0, 0, 1}\n}\n",
			want: []string{"x_test.go:4: octets prefix, 0, 0, 1"},
		},
		"named length and key": {
			src:  "package x\nconst size, first = 4, 0\nvar v = [size]byte{first: 10}\n",
			want: []string{"x_test.go:3: octets 10, 0, 0, 0"},
		},
		"named length of a larger array": {
			src: "package x\nconst size = 32\nvar v = [size]byte{10, 0, 0, 1}\n",
		},
		"constant of a public prefix": {
			src: "package x\nconst prefix = 198\nvar v = net.IPv4(prefix, 18, 0, 1)\n",
		},
		"variable shadowing the constant": {
			src: "package x\nconst prefix = 10\nfunc f(prefix byte) { _ = net.IPv4(prefix, 0, 0, 1) }\n",
		},
		"imported constant": {
			src: "package x\nimport \"example.com/y\"\nvar v = net.IPv4(y.Prefix, 0, 0, 1)\n",
		},
		"constant of a sibling file": {
			src:      "package x\nvar v = net.IPv4(prefix, 0, 0, 1)\n",
			siblings: []string{"package x\ntype octet byte\nconst prefix octet = 10\nfunc f() {}\n"},
			want:     []string{"x_test.go:2: octets prefix, 0, 0, 1"},
		},
		"constant of another package in the directory": {
			src:      "package x_test\nvar v = net.IPv4(prefix, 0, 0, 1)\n",
			siblings: []string{"package x\nconst prefix = 10\n"},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := octetAddressFindings("x_test.go", tc.src, tc.siblings...)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	_, err := octetAddressFindings("x_test.go", "package x", "not Go")
	require.Error(t, err)
}
