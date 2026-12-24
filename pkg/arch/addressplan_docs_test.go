package arch

import (
	"fmt"
	"go/constant"
	"go/scanner"
	"go/token"
	"go/types"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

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

// ipv4Constructor matches the opening of a net.IPv4 call; leadingArgs reads the
// arguments after it.
var ipv4Constructor = regexp.MustCompile(`\bnet\.IPv4\(`)

// isProse reports whether name is a prose document, where text may name a
// private block by its own prefix to explain RFC 1918. Source, golden and
// config fixtures never get the block exemption: a block there is a private
// network in use.
func isProse(name string) bool {
	return strings.HasSuffix(name, ".md") || strings.HasSuffix(name, ".mmd")
}

// privateAddressFindings returns one "name:line: addr" finding per IPv4
// literal, and per net.IPv4 call, in data inside an RFC 1918 block. In prose,
// a block's own network address followed by its own prefix length names the
// block as a concept and is not a finding.
func privateAddressFindings(name, data string) []string {
	var findings []string
	for i, line := range strings.Split(data, "\n") {
		for _, loc := range ipv4Literal.FindAllStringIndex(line, -1) {
			addr, err := netip.ParseAddr(line[loc[0]:loc[1]])
			if err != nil || !addr.Is4() {
				continue
			}
			for _, block := range privateRanges {
				if !block.Contains(addr) {
					continue
				}
				if isProse(name) && addr == block.Addr() && namesBlock(line[loc[1]:], block.Bits()) {
					break
				}
				findings = append(findings, fmt.Sprintf("%s:%d: %s", name, i+1, addr))
				break
			}
		}
	}
	for _, loc := range ipv4Constructor.FindAllStringIndex(data, -1) {
		first, second, ok := leadingArgs(data[loc[1]:])
		if ok && privateIPv4Prefix(first, second) {
			line := 1 + strings.Count(data[:loc[0]], "\n")
			findings = append(findings, fmt.Sprintf("%s:%d: net.IPv4(%s, %s, ...)", name, line, first, second))
		}
	}
	return findings
}

// leadingArgs returns the complete source text of the first two arguments of a
// Go call, given the text after its opening parenthesis. They decide RFC 1918
// membership; the later ones are often computed. ok is false when the text ends
// before the second argument does.
func leadingArgs(src string) (first, second string, ok bool) {
	file := token.NewFileSet().AddFile("", -1, len(src))
	var scan scanner.Scanner
	scan.Init(file, []byte(src), nil, 0)
	var args []string
	start, depth := 0, 0
	for {
		pos, tok, _ := scan.Scan()
		switch tok {
		case token.EOF:
			return "", "", false
		case token.LPAREN, token.LBRACK, token.LBRACE:
			depth++
			continue
		case token.RPAREN, token.RBRACK, token.RBRACE:
			if depth > 0 {
				depth--
				continue
			}
		case token.COMMA:
			if depth > 0 {
				continue
			}
		default:
			continue
		}
		end := file.Offset(pos)
		args = append(args, strings.TrimSpace(src[start:end]))
		start = end + 1
		if len(args) == 2 {
			return args[0], args[1], true
		}
		if tok != token.COMMA {
			return "", "", false
		}
	}
}

// constantOctet returns the value of the Go expression expr when it is a
// constant that fits an octet, such as 16, 0x10, 15+1 or byte(16). An
// expression that names a variable or a declared constant is not decidable.
func constantOctet(expr string) (octet byte, ok bool) {
	tv, err := types.Eval(token.NewFileSet(), nil, token.NoPos, expr)
	if err != nil || tv.Value == nil {
		return 0, false
	}
	value := constant.ToInt(tv.Value)
	if value.Kind() != constant.Int {
		return 0, false
	}
	n, exact := constant.Uint64Val(value)
	if !exact || n > 255 {
		return 0, false
	}
	return byte(n), true
}

// privateIPv4Prefix reports whether an address whose first two octets are the Go
// expressions first and second is inside an RFC 1918 block. A second octet that
// is not constant leaves only the /8 block decidable, from the first octet alone.
func privateIPv4Prefix(first, second string) bool {
	a, ok := constantOctet(first)
	if !ok {
		return false
	}
	b, constantSecond := constantOctet(second)
	for _, block := range privateRanges {
		if !constantSecond && block.Bits() > 8 {
			continue
		}
		if block.Contains(netip.AddrFrom4([4]byte{a, b, 0, 0})) {
			return true
		}
	}
	return false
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
// octets are computed (#3589), and a constant expression counts as its value,
// not as its first token (#3764).
func TestPrivateAddressFindingsFlagIPv4Constructors(t *testing.T) {
	for _, call := range []string{
		"net.IPv4(10, 0, byte(i>>8), byte(i))",
		"net.IPv4(10, byte(i>>8), byte(i), 1)",
		"net.IPv4(0x0a, 1, 2, 3)",
		"net.IPv4(172, 16, 0, 1)",
		"net.IPv4(172, 31, 0, 1)",
		"net.IPv4(192, 168, 7, 9)",
		"net.IPv4(172, 15+1, 0, 1)",
		"net.IPv4(172, 32-1, 0, 1)",
		"net.IPv4(172, byte(16), 0, 1)",
		"net.IPv4(172, (15 + 1), 0, 1)",
		"net.IPv4(172, 1<<4, 0, 1)",
		"net.IPv4(192, 160+8, 0, 1)",
		"net.IPv4(5+5, 1, 2, 3)",
		"net.IPv4(10, f(i, 1), 2, 3)",
		"net.IPv4(\n\t192,\n\t168,\n\t7,\n\t9,\n)",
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
		"net.IPv4(172, 16+16, 0, 1)",
		"net.IPv4(172, 16-1, 0, 1)",
		"net.IPv4(172, 16+i, 0, 1)",
		"net.IPv4(192, 168+1, 0, 1)",
		"net.IPv4(10+1, 0, 0, 1)",
		"net.IPv4(172, f(16, 16), 0, 1)",
		"net.IPv4(192, byte(i), 2, 1)",
		"net.IPv4(a, b, c, d)",
	} {
		require.Empty(t, privateAddressFindings("x_test.go", call), call)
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
