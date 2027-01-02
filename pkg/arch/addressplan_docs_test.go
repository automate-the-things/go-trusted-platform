package arch

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/require"
)

// privateRanges are the RFC 1918 blocks. They are built from bytes so that no
// private dotted quad is typed in Go source.
var privateRanges = []netip.Prefix{
	netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), 8),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, 0, 0}), 12),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, 0, 0}), 16),
}

// docsAddressFiles are the docs whose example addresses must come from the
// documentation ranges (RFC 5737 or 198.18/15), never from RFC 1918 (#2350
// row 2). Docs quote public addresses and OIDs, so this guard flags only the
// private blocks; the strict addressPlanFiles guard covers the IPAM docs.
//
// Left off, because they state a value the Go code ships as its default:
//   - docs/architecture/reference-network.md, docs/architecture/deployment-reference.md
//     and docs/bootstrap/user.md derive the reference plan from
//     netplan.DefaultBase (pkg/sdn/netplan/number.go), an IPv4 /8 that no
//     documentation range can hold;
//   - docs/gateway/user.md, docs/installer/user.md, docs/ntp/architecture.md,
//     docs/ntp/user.md, docs/operations/gateway-bringup.md and
//     docs/plans/1994.md quote addresses of that same block-4 reference plan,
//     as do docs/sdn/api-reference-rest.md, docs/sdn/configuration.md,
//     docs/sdn/ipam/configuration.md, docs/sdn/overlay/configuration.md,
//     docs/sdn/tunnel/README.md, docs/sdn/tunnel/configuration.md and
//     docs/sdn/user.md;
//   - docs/ipxe/cli.md, docs/ipxe/engineering.md and docs/ipxe/user.md quote
//     the PXE test environment constants of pkg/ipxe/testenv.go;
//   - docs/dns/configuration.md quotes the default forwarders of
//     pkg/dns/config.go.
//
// Their other example addresses use the documentation ranges all the same.
var docsAddressFiles = []string{
	"docs/bootstrap/cli.md",
	"docs/bootstrap/dane-bootstrap-flow.mmd",
	"docs/bootstrap/engineering.md",
	"docs/device-templates.md",
	"docs/device/api-reference-rest.md",
	"docs/dns/api.md",
	"docs/factory-image/user.md",
	"docs/gateway/api.md",
	"docs/gateway/cli.md",
	"docs/gateway/engineering.md",
	"docs/iam/configuration.md",
	"docs/ntp/engineering.md",
	"docs/provisioning/README.md",
	"docs/provisioning/client.md",
	"docs/sdn/INDEX.md",
	"docs/sdn/cli-usage.md",
	"docs/sdn/dhcp/architecture.md",
	"docs/sdn/dhcp/cli-usage.md",
	"docs/sdn/dhcp/configuration.md",
	"docs/sdn/firewall/README.md",
	"docs/sdn/firewall/configuration.md",
	"docs/sdn/ipam/README.md",
	"docs/sdn/ipam/api-reference-unix.md",
	"docs/sdn/ipam/architecture.md",
	"docs/sdn/overlay/README.md",
	"docs/sdn/overlay/operations.md",
	"docs/sdn/provisioning.md",
	"docs/trust/engineering.md",
	"docs/trust/user.md",
	"docs/vpn/api.md",
}

// ipv4Constructor matches a net.IPv4 call up to its arguments.
var ipv4Constructor = regexp.MustCompile(`\bnet\.IPv4\(`)

// isProse reports whether name is a prose document, where text may name a
// private block by its own prefix to explain RFC 1918. Source, golden and
// config fixtures never get the block exemption: a block there is a private
// network in use.
func isProse(name string) bool {
	return strings.HasSuffix(name, ".md") || strings.HasSuffix(name, ".mmd")
}

// formattedIPv4 matches a dotted quad with a literal first octet in which a
// format verb may stand for, or inside, any later octet: "a.b.c.%d".
var formattedIPv4 = regexp.MustCompile(`\b\d{1,3}(?:\.(?:\d|` + formatVerb + `)+){3}`)

// formatVerb matches the fmt verbs that can write an octet, in the order fmt
// reads one: flags, width, precision, verb. The width and the precision are
// each a number or a "*", and an argument index may stand before a "*" and
// before the verb.
const formatVerb = `%[-+# 0]*` + formatNumber + `(?:\.` + formatNumber + `)?` + formatIndex + `[dsv]`

// formatNumber matches an optional width or precision of a format verb.
const formatNumber = `(?:` + formatIndex + `\*|\d*)`

// formatIndex matches an optional argument index of a format verb.
const formatIndex = `(?:\[\d+\])?`

// verbOctet matches an octet that holds a format verb.
var verbOctet = regexp.MustCompile(`\d*(?:` + formatVerb + `\d*)+`)

// leadingVerb matches text that starts with a format verb.
var leadingVerb = regexp.MustCompile(`^` + formatVerb)

// privateAddress is one private address of a file: its 1-based line, its byte
// offset in the file and the address as written, format verbs included, or its
// net.IPv4 call.
// goEscape matches one backslash escape of Go source. An escaped backslash is
// a match of its own, so the letter after it starts no escape.
var goEscape = regexp.MustCompile(`\\(?:x[0-9a-fA-F]{2}|[0-7]{3}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[^\n])`)

// blankEscapedSpace replaces each escape in Go source that stands for a
// whitespace with as many tabs as it has bytes, so every line and offset stays
// the same. The last character of such an escape is a word character, which
// hides the word boundary in front of an address. A tab, unlike a space, is
// not a flag of a format verb.
func blankEscapedSpace(src string) string {
	return goEscape.ReplaceAllStringFunc(src, func(escape string) string {
		r, _, _, err := strconv.UnquoteChar(escape, 0)
		if err != nil || !unicode.IsSpace(r) {
			return escape
		}
		// A hex or octal escape above ASCII is one byte of a longer sequence.
		if r > unicode.MaxASCII && escape[1] != 'u' && escape[1] != 'U' {
			return escape
		}
		return strings.Repeat("\t", len(escape))
	})
}

type privateAddress struct {
	line   int
	offset int
	addr   string
}

// privateAddresses returns the IPv4 literals in data inside an RFC 1918
// block, the format strings whose fixed octets put every address they write
// inside one, and the net.IPv4 calls whose leading octets do. In prose, a
// block's own network address followed by its own prefix length names the
// block as a concept and is not returned. In Go source, an escaped whitespace
// separates words as the whitespace it stands for.
func privateAddresses(name, data string) []privateAddress {
	if strings.HasSuffix(name, ".go") {
		data = blankEscapedSpace(data)
	}
	var found []privateAddress
	next := 0
	for i, line := range strings.Split(data, "\n") {
		start := next
		next += len(line) + 1
		for _, loc := range ipv4Literal.FindAllStringIndex(line, -1) {
			addr, err := netip.ParseAddr(line[loc[0]:loc[1]])
			if err != nil || !addr.Is4() {
				continue
			}
			if leadingVerb.MatchString(line[loc[1]:]) {
				continue // a verb writes the rest of the last octet: see formattedIPv4
			}
			for _, block := range privateRanges {
				if !block.Contains(addr) {
					continue
				}
				if isProse(name) && addr == block.Addr() && namesBlock(line[loc[1]:], block.Bits()) {
					break
				}
				found = append(found, privateAddress{line: i + 1, offset: start + loc[0], addr: addr.String()})
				break
			}
		}
		for _, loc := range formattedIPv4.FindAllStringIndex(line, -1) {
			text := line[loc[0]:loc[1]]
			if !strings.Contains(text, "%") {
				continue
			}
			// A formatted octet reads as 0, which is outside the 172.16/12
			// and 192.168/16 blocks: those need their second octet fixed.
			addr, err := netip.ParseAddr(verbOctet.ReplaceAllString(text, "0"))
			if err != nil {
				continue
			}
			for _, block := range privateRanges {
				if block.Contains(addr) {
					found = append(found, privateAddress{line: i + 1, offset: start + loc[0], addr: text})
					break
				}
			}
		}
	}
	for _, m := range ipv4Constructor.FindAllStringIndex(data, -1) {
		first, second, ok := leadingArguments(data[m[1]:])
		if ok && privateIPv4Prefix(first, second) {
			found = append(found, privateAddress{
				line:   1 + strings.Count(data[:m[0]], "\n"),
				offset: m[0],
				addr:   fmt.Sprintf("net.IPv4(%s, %s, ...)", first, second),
			})
		}
	}
	return found
}

// privateAddressFindings returns one "name:line: addr" finding per private
// address of data.
func privateAddressFindings(name, data string) []string {
	var findings []string
	for _, p := range privateAddresses(name, data) {
		findings = append(findings, fmt.Sprintf("%s:%d: %s", name, p.line, p.addr))
	}
	return findings
}

// leadingArguments returns the complete source text of the first two arguments
// of a call, given the text after its opening parenthesis. They decide RFC 1918
// membership; the later ones are often computed. The text need not be Go beyond
// them: a call quoted in prose or in a string counts too.
func leadingArguments(rest string) (first, second string, ok bool) {
	src := []byte(rest)
	file := token.NewFileSet().AddFile("", -1, len(src))
	var scan scanner.Scanner
	scan.Init(file, src, nil, 0)
	var args []string
	depth, start := 0, 0
	for {
		pos, tok, _ := scan.Scan()
		at := file.Offset(pos)
		closes := false
		switch tok {
		case token.EOF:
			return "", "", false
		case token.LPAREN, token.LBRACK, token.LBRACE:
			depth++
		case token.RPAREN, token.RBRACK, token.RBRACE:
			closes = depth == 0
			depth--
		}
		if !closes && (tok != token.COMMA || depth > 0) {
			continue
		}
		args = append(args, strings.Join(strings.Fields(rest[start:at]), " "))
		if len(args) == 2 {
			return args[0], args[1], true
		}
		if closes {
			return "", "", false
		}
		start = at + 1
	}
}

// privateIPv4Prefix reports whether an address whose first two octets are the Go
// expressions first and second is inside an RFC 1918 block. Constant expressions
// such as 15+1 count by their value. A second octet that is not constant leaves
// only the /8 block decidable, from the first octet alone.
func privateIPv4Prefix(first, second string) bool {
	octets := make([]ast.Expr, 4) // the last two do not decide membership
	for i, text := range []string{first, second} {
		expr, err := parser.ParseExpr(text)
		if err != nil {
			expr = &ast.BadExpr{} // has no value, as a computed octet
		}
		octets[i] = expr
	}
	return constantScope{fset: token.NewFileSet()}.privateOctets(octets)
}

// namesBlock reports whether rest starts with "/bits" and no further digit.
func namesBlock(rest string, bits int) bool {
	suffix := "/" + strconv.Itoa(bits)
	if !strings.HasPrefix(rest, suffix) {
		return false
	}
	rest = rest[len(suffix):]
	return rest == "" || rest[0] < '0' || rest[0] > '9'
}

// TestDocsCarryNoPrivateAddresses requires the listed docs to carry no RFC
// 1918 address: the repository is public, and examples use RFC 5737 or
// 198.18/15.
func TestDocsCarryNoPrivateAddresses(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	var findings []string
	for _, name := range docsAddressFiles {
		data, err := os.ReadFile(filepath.Join(root, name))
		require.NoError(t, err)
		findings = append(findings, privateAddressFindings(name, string(data))...)
	}
	require.Empty(t, findings, "docs examples must use RFC 5737 or 198.18/15 addresses, not RFC 1918")
}

// TestPrivateAddressFindingsFlagEachBlock pins the docs guard itself.
func TestPrivateAddressFindingsFlagEachBlock(t *testing.T) {
	for _, addr := range []netip.Addr{
		netip.AddrFrom4([4]byte{10, 1, 2, 3}),
		netip.AddrFrom4([4]byte{172, 20, 1, 1}),
		netip.AddrFrom4([4]byte{192, 168, 7, 9}),
	} {
		require.Len(t, privateAddressFindings("x.md", "a "+addr.String()+" b"), 1, addr.String())
	}
	block := netip.AddrFrom4([4]byte{192, 168, 0, 0})
	require.Empty(t, privateAddressFindings("x.md", "a "+block.String()+"/16 b"))
	require.Len(t, privateAddressFindings("x.md", "a "+block.String()+"/24 b"), 1)
	require.Empty(t, privateAddressFindings("x.md", "a 192.0.2.10 b"))
	require.Empty(t, privateAddressFindings("x.md", "a 198.19.4.1 b"))
}

func TestPrivateAddressFindingsFlagBlocksInSource(t *testing.T) {
	blocks := []string{
		netip.AddrFrom4([4]byte{10, 0, 0, 0}).String() + "/8",
		netip.AddrFrom4([4]byte{172, 16, 0, 0}).String() + "/12",
		netip.AddrFrom4([4]byte{192, 168, 0, 0}).String() + "/16",
	}
	for _, name := range []string{"x_test.go", "x.go", "x.ts", "x.tsx", "x.golden", "x.nft"} {
		for _, block := range blocks {
			line := `ListenNetworks: []string{"` + block + `"}`
			require.Len(t, privateAddressFindings(name, line), 1, name+" "+block)
		}
	}
}

// TestPrivateAddressFindingsFlagIPv4Constructors pins the net.IPv4 form: a
// private address built from octets is a finding, whether or not its host
// octets are computed (#3589), and a leading octet counts by the value of its
// whole expression (#3764).
func TestPrivateAddressFindingsFlagIPv4Constructors(t *testing.T) {
	for _, call := range []string{
		"net.IPv4(10, 0, byte(i>>8), byte(i))",
		"net.IPv4(10, byte(i>>8), byte(i), 1)",
		"net.IPv4(0x0a, 1, 2, 3)",
		"net.IPv4(172, 16, 0, 1)",
		"net.IPv4(172, 31, 0, 1)",
		"net.IPv4(192, 168, 7, 9)",
		"net.IPv4(\n\t192,\n\t168,\n\t7,\n\t9,\n)",
		"net.IPv4(172, 15+1, 0, 1)",
		"net.IPv4(172, 32-1, 0, 1)",
		"net.IPv4(172, (1<<4), 0, 1)",
		"net.IPv4(172, byte(16), 0, 1)",
		"net.IPv4(171+1, 16, 0, 1)",
		"net.IPv4(192, 167+1, 0, 1)",
		"net.IPv4(10, 1+i, 0, 1)",
		"net.IPv4(10, octet(i, 2), 0, 1)",
	} {
		findings := privateAddressFindings("x_test.go", "package x\n\nl.allow("+call+".String())\n")
		require.Len(t, findings, 1, call)
		require.Contains(t, findings[0], "x_test.go:3: net.IPv4(", call)
	}
	for _, call := range []string{
		"net.IPv4(198, 18, byte(i>>8), byte(i))",
		"net.IPv4(192, 0, 2, 1)",
		"net.IPv4(127, 0, 0, 1)",
		"net.IPv4(172, 15, 0, 1)",
		"net.IPv4(172, 32, 0, 1)",
		"net.IPv4(192, byte(i), 2, 1)",
		"net.IPv4(a, b, c, d)",
		"net.IPv4(172, 16+16, 0, 1)",
		"net.IPv4(172, 16-1, 0, 1)",
		"net.IPv4(172, 16+i, 0, 1)",
		"net.IPv4(172, octet(16, 16), 0, 1)",
		"net.IPv4(10+1, 0, 0, 1)",
		"net.IPv4(10+i, 0, 0, 1)",
		"net.IPv4(192, 168+1, 0, 1)",
		"net.IPv4(10)",
		"net.IPv4(10, 0",
	} {
		require.Empty(t, privateAddressFindings("x_test.go", call), call)
	}
}

// TestPrivateAddressFindingsFlagFormattedAddresses covers an address whose
// host octets a format verb writes: the fixed prefix alone makes it private.
func TestPrivateAddressFindingsFlagFormattedAddresses(t *testing.T) {
	const name = "x_test.go"
	for _, addr := range []string{
		"10.4.144.%d",
		"10.4.144.2%d",
		"10.4.%d.%d",
		"10.%d.0.1",
		"172.20.1.%s",
		"192.168.7.%v",
		"192.168.7.%[1]d",
	} {
		line := `"address": fmt.Sprintf("` + addr + `/32", n)`
		require.Equal(t, []string{name + ":2: " + addr}, privateAddressFindings(name, "\n"+line), addr)
	}
	for _, addr := range []string{
		"198.18.144.%d",
		"192.0.2.%d",
		"172.32.1.%d",
		"172.%d.1.1",
		"192.%d.1.1",
		"10.4.%d",
	} {
		require.Empty(t, privateAddressFindings(name, `fmt.Sprintf("`+addr+`/32", n)`), addr)
	}
}

// TestPrivateAddressFindingsFlagEveryVerbForm covers each form in which fmt
// accepts a verb: flags, width, precision, "*" and an argument index.
func TestPrivateAddressFindingsFlagEveryVerbForm(t *testing.T) {
	const name = "x_test.go"
	private := netip.AddrFrom4([4]byte{192, 168, 7, 0}).String()
	private = strings.TrimSuffix(private, "0")
	for _, verb := range []string{
		"%d",
		"%s",
		"%v",
		"%-d",
		"%+v",
		"%#v",
		"% d",
		"%03d",
		"%-3d",
		"%3d",
		"%*d",
		"%-*d",
		"%.d",
		"%.1d",
		"%3.1d",
		"%03.1d",
		"%.*d",
		"%3.*d",
		"%*.1d",
		"%*.*d",
		"%[1]d",
		"%-[1]d",
		"%3[1]d",
		"%[1]*d",
		"%[2]*[1]d",
		"%.1[1]d",
		"%.[1]*d",
		"%.[2]*[1]d",
		"%3.[2]*[1]d",
		"%[3]*.[2]*[1]d",
		"%-[3]*.[2]*[1]d",
	} {
		t.Run(verb, func(t *testing.T) {
			for _, addr := range []string{
				private + verb,
				private + "2" + verb,
				strings.TrimSuffix(private, "7.") + verb + ".9",
			} {
				line := `fmt.Sprintf("` + addr + `/32", args...)`
				require.Equal(t, []string{name + ":2: " + addr}, privateAddressFindings(name, "\n"+line))
			}
			require.Empty(t, privateAddressFindings(name, `fmt.Sprintf("198.18.7.`+verb+`/32", args...)`))
		})
	}
}

// TestDeviceTemplatesRpi4ParagraphMatchesTheTemplate keeps the device
// templates guide's rpi4 example honest: an address its prose names must be
// one the shipped rpi4 compute template's dnsmasq upstream-servers holds.
func TestDeviceTemplatesRpi4ParagraphMatchesTheTemplate(t *testing.T) {
	root := repoRoot(t)
	doc, err := os.ReadFile(filepath.Join(root, "docs", "device-templates.md"))
	require.NoError(t, err)
	const start = "The rpi4 compute template is a rack node"
	at := strings.Index(string(doc), start)
	require.GreaterOrEqual(t, at, 0, "docs/device-templates.md has no paragraph starting %q", start)
	paragraph, _, _ := strings.Cut(string(doc)[at:], "\n\n")

	tmpl, err := os.ReadFile(filepath.Join(root, "configs", "platform", "templates", "dedicated",
		"raspberrypi", "rpi4", "compute.yaml"))
	require.NoError(t, err)
	var upstreams []string
	inUpstreams := false
	for _, line := range strings.Split(string(tmpl), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "upstream-servers:":
			inUpstreams = true
		case inUpstreams && strings.HasPrefix(trimmed, "- "):
			upstreams = append(upstreams, trimmed)
		default:
			inUpstreams = false
		}
	}
	require.NotEmpty(t, upstreams, "the rpi4 compute template has no dnsmasq upstream-servers")
	held := strings.Join(upstreams, "\n")
	heldAddrs := ipv4Literal.FindAllString(held, -1)

	for _, addr := range ipv4Literal.FindAllString(paragraph, -1) {
		require.Contains(t, heldAddrs, addr,
			"the rpi4 paragraph names %s, which the template's upstream-servers do not hold:\n%s", addr, held)
	}
}
