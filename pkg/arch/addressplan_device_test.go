package arch

import (
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// deviceProfileAddressDir is the device profile web service: its default
// admitted profile and every fixture of the package name example addresses
// only (#2350 row 2).
const deviceProfileAddressDir = "pkg/webservice/v1/device"

// installerExampleAddressFiles are the installer files whose addresses are
// examples, not values netplan derives from the shipped templates: the bond
// rendering tests and the field comments of the installer config types.
var installerExampleAddressFiles = []string{
	"pkg/installer/alpine_bond_vlan_test.go",
	"pkg/installer/types.go",
}

// TestDeviceProfileAndInstallerExamplesCarryNoPrivateAddresses requires the
// device profile service (source and tests) and the installer's example
// addresses to come from the RFC 5737 or RFC 2544 ranges: an RFC 1918 or a
// globally routable address is a finding; loopback, link-local, unspecified,
// broadcast and dotted netmasks are the narrow exceptions (#3231).
func TestDeviceProfileAndInstallerExamplesCarryNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	files := append([]string(nil), installerExampleAddressFiles...)
	err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(deviceProfileAddressDir)), func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	require.NoError(t, err, "walk %s", deviceProfileAddressDir)
	require.Greater(t, len(files), len(installerExampleAddressFiles), "%s holds no Go file", deviceProfileAddressDir)

	findings, err := scanDeviceExampleFiles(root, files)
	require.NoError(t, err)
	require.Empty(t, findings, "device profile and installer example addresses must use RFC 5737 or RFC 2544 addresses")
}

// scanDeviceExampleFiles reads each file (slash-separated, relative to
// root) and returns its deviceExampleFindings: the scan the device guard
// runs on the repository.
func scanDeviceExampleFiles(root string, files []string) ([]string, error) {
	var findings []string
	for _, name := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			return nil, err
		}
		findings = append(findings, deviceExampleFindings(name, string(data))...)
	}
	return findings, nil
}

// TestDeviceExampleGuardRefusesRoutableAddresses pins the guard through the
// scan the device test runs, on a temporary Go fixture: a globally routable
// address and a non-contiguous mask are findings; documentation addresses,
// loopback and netmasks are not; a mask-shaped gateway on the line of a
// netmask field is a finding, the netmask field's value is not (#3231,
// #3245, #3260).
func TestDeviceExampleGuardRefusesRoutableAddresses(t *testing.T) {
	routable := netip.AddrFrom4([4]byte{8, 8, 8, 8})
	broken := netip.AddrFrom4([4]byte{255, 0, 255, 0})
	short := netip.AddrFrom4([4]byte{254, 0, 0, 0})
	data := strings.Join([]string{
		"package fixture",
		"",
		"const dst = \"" + routable.String() + "\"",
		"const mask = \"" + broken.String() + "\"",
		"const dns = \"192.0.2.53 198.51.100.2 203.0.113.2 198.18.0.1\"",
		"const lo = \"127.0.0.1\" // mask 255.255.255.0, netmask 255.255.255.255, mask=255.0.0.0 // netmask (e.g., \"255.255.0.0\")",
		"var nic = Config{IPv4Netmask: \"255.255.255.0\", IPv4Gateway: \"" + short.String() + "\"}",
		"var lan = Config{IPv4Gateway: \"" + short.String() + "\", IPv4Netmask: \"" + short.String() + "\"}",
	}, "\n")
	root := t.TempDir()
	name := "pkg/fixture/fixture.go"
	require.NoError(t, os.MkdirAll(filepath.Join(root, "pkg", "fixture"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(data), 0o600))

	findings, err := scanDeviceExampleFiles(root, []string{name})
	require.NoError(t, err)
	require.Equal(t, []string{
		name + ":3: " + routable.String() + " is outside the documentation ranges",
		name + ":4: " + broken.String() + " is outside the documentation ranges",
		name + ":7: " + short.String() + " is outside the documentation ranges",
		name + ":8: " + short.String() + " is outside the documentation ranges",
	}, findings)
}

// TestDeviceExampleGuardAcceptsShortContiguousNetmasks pins the netmask
// check: in a netmask field a contiguous mask shorter than /8 (254.0.0.0,
// /7, which firstbootStaticAddress accepts) is not a finding, a
// non-contiguous one is, and outside a netmask field a mask-shaped literal
// is a host and a finding (#3245). An en dash between range endpoints
// continues the value, so the first endpoint of a range after "netmask" is
// a host and a finding (#3339).
//
// TestDeviceExampleGuardAcceptsRawStringAndShortDeclaredNetmasks pins the
// netmask exception through the file scan for the two Go forms the installer
// fixtures also use: a backtick raw string as the netmask field's value and
// a short declaration of a mask variable are not findings, and a
// mask-shaped gateway next to either on the same line still is (#3269).
func TestDeviceExampleGuardAcceptsRawStringAndShortDeclaredNetmasks(t *testing.T) {
	gateway := netip.AddrFrom4([4]byte{254, 0, 0, 0})
	data := strings.Join([]string{
		"package fixture",
		"",
		"var nic = Config{IPv4Netmask: `255.255.255.0`, IPv4Gateway: `" + gateway.String() + "`}",
		"func f() { mask := \"255.255.255.0\"; gw := \"" + gateway.String() + "\"; _, _ = mask, gw }",
		"func g() { netmask := `255.255.0.0`; _ = netmask }",
		"func h() { lastHostForMask := \"" + gateway.String() + "\"; _ = lastHostForMask }",
		"var wan = Config{IPv4Netmask: `" + gateway.String() + "/32`}",
		"var dmz = Config{IPv4Netmask: \"" + gateway.String() + "\"}",
	}, "\n")
	root := t.TempDir()
	name := "pkg/fixture/fixture.go"
	require.NoError(t, os.MkdirAll(filepath.Join(root, "pkg", "fixture"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(data), 0o600))

	findings, err := scanDeviceExampleFiles(root, []string{name})
	require.NoError(t, err)
	require.Equal(t, []string{
		name + ":3: " + gateway.String() + " is outside the documentation ranges",
		name + ":4: " + gateway.String() + " is outside the documentation ranges",
		name + ":6: " + gateway.String() + " is outside the documentation ranges",
		name + ":7: " + gateway.String() + " is outside the documentation ranges",
	}, findings)
}

func TestDeviceExampleGuardAcceptsShortContiguousNetmasks(t *testing.T) {
	short := netip.AddrFrom4([4]byte{254, 0, 0, 0})
	broken := netip.AddrFrom4([4]byte{255, 0, 255, 0})
	rangeStart := netip.AddrFrom4([4]byte{192, 0, 0, 0})
	rangeEnd := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	data := strings.Join([]string{
		"Netmask: \"" + short.String() + "\"",
		"netmask " + broken.String(),
		"gateway " + short.String(),
		"netmask " + rangeStart.String() + rangeDash + rangeEnd.String(),
		"netmask " + short.String() + " " + rangeDash + " the /7 mask",
		"netmask " + short.String() + rangeDash + "the default",
		"netmask " + short.String() + rangeDash + "1 host",
		"netmask " + short.String() + rangeDash + "999.1.2.3 firmware",
	}, "\n")
	require.Equal(t, []string{
		"fixture.go:2: " + broken.String() + " is outside the documentation ranges",
		"fixture.go:3: " + short.String() + " is outside the documentation ranges",
		"fixture.go:4: " + rangeStart.String() + " is outside the documentation ranges",
	}, deviceExampleFindings("fixture.go", data))
}

// netmaskFieldValue matches the text before an IPv4 literal when that
// literal is the value of a netmask field: the field name, an optional
// quote, ":", "=", Go's ":=" or a comment's "(e.g.,", and an optional
// opening quote (double, single or a raw string's backtick) end right where
// the literal starts. Group 1 is the whole identifier, which must be one of
// netmaskFieldNames, so a host variable whose name only ends in "mask"
// (lastHostForMask) keeps the host rule; group 2 is the opening quote, which
// must close right after the dotted quad (#3275). Only there is a dotted mask
// a mask and not a host; another address on the same line keeps the host
// rule (#3260, #3269).
var netmaskFieldValue = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])([A-Za-z0-9_]*(?i:mask))["'` + "`" + `]?\s*(?::=|[:=]|\(e\.g\.,?)?\s*(["'` + "`" + `]?)$`)

// netmaskFieldNames are the netmask field and variable names, lower-cased,
// whose dotted value is a mask: the installer's IPv4Netmask, a YAML or JSON
// "netmask" key, and the short "mask" of a Go declaration or a comment.
var netmaskFieldNames = map[string]bool{
	"mask":         true,
	"netmask":      true,
	"ipv4netmask":  true,
	"ipv4_netmask": true,
	"subnetmask":   true,
	"subnet_mask":  true,
	// pkg/ipxe DefaultSubnetMask, the PXE server's default mask (#3325).
	"defaultsubnetmask": true,
}

// netmaskValueAt reports whether the IPv4 literal at line[start:end] is the
// whole value of a netmask field: the identifier before it is a netmask
// name, and a quoted value closes with its own quote right after the dotted
// quad, so "254.0.0.0/32" stays a host (#3275); an unquoted value ends at a
// value boundary (unquotedValueEnds), so netmask 128.0.0.0/24 stays a CIDR
// (#3332).
func netmaskValueAt(line string, start, end int) bool {
	m := netmaskFieldValue.FindStringSubmatch(line[:start])
	if len(m) < 3 || !netmaskFieldNames[strings.ToLower(m[1])] {
		return false
	}
	if m[2] != "" {
		return strings.HasPrefix(line[end:], m[2])
	}
	return unquotedValueEnds(line[end:])
}

// unquotedValueEnds reports whether an unquoted dotted quad ends its value
// where rest begins: at the end of the line, or at a character that cannot
// continue an address, so "netmask 128.0.0.0/24" stays a CIDR and a host,
// while "netmask 255.255.255.0." or "netmask 255.255.0.0, gateway" is a mask
// (#3332).
func unquotedValueEnds(rest string) bool {
	if rest == "" {
		return true
	}
	if continuesValue(rest[0]) {
		return false
	}
	if (rest[0] == '.' || rest[0] == ':' || rest[0] == '-') && len(rest) > 1 && continuesValue(rest[1]) {
		return false
	}
	if after, ok := strings.CutPrefix(rest, rangeDash); ok && startsWithIPv4(after) {
		return false
	}
	return true
}

// rangeDash is the en dash the documentation writes between the endpoints
// of an address range (docs/sdn/configuration.md: 10.4.6.50–10.4.6.254):
// followed by an IPv4 endpoint it continues the value, so the first
// endpoint of "netmask <a>–<b>" is not a standalone mask (#3339); followed
// by prose ("netmask 255.255.255.0–the default") the mask stands (#3345).
const rangeDash = "\u2013"

// startsWithIPv4 reports whether s begins with a dotted-quad IPv4 address,
// the second endpoint of an en-dash range. The literal must parse: a dotted
// quad netip rejects ("999.1.2.3") is no endpoint, so the mask before the
// dash stands, as the scanner skips that literal too (#3379).
func startsWithIPv4(s string) bool {
	loc := ipv4Literal.FindStringIndex(s)
	if len(loc) != 2 || loc[0] != 0 {
		return false
	}
	addr, err := netip.ParseAddr(s[loc[0]:loc[1]])
	return err == nil && addr.Is4()
}

// continuesValue reports whether c continues an address value: a letter, a
// digit, an underscore or a CIDR's "/".
func continuesValue(c byte) bool {
	return c == '/' || c == '_' || ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// deviceExampleFindings is the device and installer example rule: the IPAM
// rule of addressPlanFindings, plus a dotted netmask as the value of a
// netmask field, which names no host (#3245, #3260).
func deviceExampleFindings(name, data string) []string {
	var findings []string
	for i, line := range strings.Split(data, "\n") {
		for _, loc := range ipv4Literal.FindAllStringIndex(line, -1) {
			addr, err := netip.ParseAddr(line[loc[0]:loc[1]])
			if err != nil || !addr.Is4() || allowedExampleAddress(addr) {
				continue
			}
			if isNetmask(addr) && netmaskValueAt(line, loc[0], loc[1]) {
				continue
			}
			findings = append(findings, fmt.Sprintf("%s:%d: %s is outside the documentation ranges", name, i+1, addr))
		}
	}
	return findings
}

// isNetmask reports whether addr is a contiguous IPv4 netmask of any length,
// 254.0.0.0 (/7) included: the installer's check (firstbootStaticAddress),
// net.IPMask.Size, which reports zero bits for a non-contiguous mask.
func isNetmask(addr netip.Addr) bool {
	b := addr.As4()
	_, bits := net.IPMask(b[:]).Size()
	return bits != 0
}
