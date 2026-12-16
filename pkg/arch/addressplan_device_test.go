package arch

import (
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
// loopback and netmasks are not (#3231, #3245).
func TestDeviceExampleGuardRefusesRoutableAddresses(t *testing.T) {
	routable := netip.AddrFrom4([4]byte{8, 8, 8, 8})
	broken := netip.AddrFrom4([4]byte{255, 0, 255, 0})
	data := strings.Join([]string{
		"package fixture",
		"",
		"const dst = \"" + routable.String() + "\"",
		"const mask = \"" + broken.String() + "\"",
		"const dns = \"192.0.2.53 198.51.100.2 203.0.113.2 198.18.0.1\"",
		"const lo = \"127.0.0.1\" // mask 255.255.255.0 255.255.255.255 255.0.0.0",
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
	}, findings)
}


// TestDeviceExampleGuardAcceptsShortContiguousNetmasks pins the netmask
// check: in a netmask field a contiguous mask shorter than /8 (254.0.0.0,
// /7, which firstbootStaticAddress accepts) is not a finding, a
// non-contiguous one is, and outside a netmask field a mask-shaped literal
// is a host and a finding (#3245).
func TestDeviceExampleGuardAcceptsShortContiguousNetmasks(t *testing.T) {
	short := netip.AddrFrom4([4]byte{254, 0, 0, 0})
	broken := netip.AddrFrom4([4]byte{255, 0, 255, 0})
	data := strings.Join([]string{
		"Netmask: \"" + short.String() + "\"",
		"netmask " + broken.String(),
		"gateway " + short.String(),
	}, "\n")
	require.Equal(t, []string{
		"fixture.go:2: " + broken.String() + " is outside the documentation ranges",
		"fixture.go:3: " + short.String() + " is outside the documentation ranges",
	}, deviceExampleFindings("fixture.go", data))
}

// netmaskField matches a line that names a netmask field ("netmask",
// "Netmask:", "mask"): only there is a dotted mask a mask and not a host.
var netmaskField = regexp.MustCompile(`(?i)mask`)

// deviceExampleFindings is the device and installer example rule: the IPAM
// rule of addressPlanFindings, plus a dotted netmask in a netmask field,
// which names no host (#3245).
func deviceExampleFindings(name, data string) []string {
	return literalFindings(name, data, func(line string, addr netip.Addr) bool {
		return allowedExampleAddress(addr) || netmaskField.MatchString(line) && isNetmask(addr)
	})
}

// isNetmask reports whether addr is a contiguous IPv4 netmask of any length,
// 254.0.0.0 (/7) included: the installer's check (firstbootStaticAddress),
// net.IPMask.Size, which reports zero bits for a non-contiguous mask.
func isNetmask(addr netip.Addr) bool {
	b := addr.As4()
	_, bits := net.IPMask(b[:]).Size()
	return bits != 0
}
