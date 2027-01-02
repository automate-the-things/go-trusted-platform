package arch

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// productionExampleAddressFiles are production sources whose doc comments
// and example configurations name addresses. Their examples use the RFC 5737
// documentation ranges or the RFC 2544 benchmark range, never RFC 1918: the
// repository is public, and a deployment's real address plan comes from its
// platform configuration (PLATFORM_CONFIG_DIR) (#2350 row 2).
var productionExampleAddressFiles = []string{
	"pkg/api/mcp/gateway_tools.go",
	"pkg/compute/pxe/doc.go",
	"pkg/initrd/nbd_overlay_config.go",
	"pkg/ipxe/config.go",
	"pkg/sdn/arp/arp.go",
	"pkg/sdn/ipsec/config/config.go",
	"pkg/sdn/ovs/flow.go",
	"pkg/sdn/policy/quarantine.go",
	"pkg/sdn/tunnel/doc.go",
	"pkg/sdn/tunnel/tun.go",
}

// TestProductionExampleAddressesUseDocumentationRanges requires every file in
// productionExampleAddressFiles to exist and every IPv4 literal in its code,
// comments or doc strings to sit in a documentation range or a reserved
// special. The one exception is a dotted subnet mask written as the value of
// a mask field (deviceExampleFindings): any other address, private or
// globally routable, is a finding (#3325).
func TestProductionExampleAddressesUseDocumentationRanges(t *testing.T) {
	findings, err := scanProductionExampleFiles(repoRoot(t), productionExampleAddressFiles)
	require.NoError(t, err)
	require.Empty(t, findings, "production comments and examples must use RFC 5737 or RFC 2544 addresses")
}

// scanProductionExampleFiles reads each of rels under root and returns the
// documentation-range findings of their IPv4 literals.
func scanProductionExampleFiles(root string, rels []string) ([]string, error) {
	var findings []string
	for _, rel := range rels {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return nil, err
		}
		findings = append(findings, deviceExampleFindings(rel, string(data))...)
	}
	return findings, nil
}

// TestProductionExampleGuardRefusesPublicAddresses pins the guard itself: a
// globally routable address and an RFC 1918 address are findings, while
// documentation addresses and a dotted mask in a mask field are not (#3325);
// an unquoted CIDR after a mask field is not a mask (#3332).
func TestProductionExampleGuardRefusesPublicAddresses(t *testing.T) {
	routable := netip.AddrFrom4([4]byte{8, 8, 4, 4})
	private := netip.AddrFrom4([4]byte{10, 1, 2, 3})
	// 128.0.0.0 alone is a contiguous /1 mask; followed by /24 it is a CIDR
	// outside the documentation ranges, not a mask (#3332).
	cidr := netip.AddrFrom4([4]byte{128, 0, 0, 0})
	data := strings.Join([]string{
		"package fixture",
		"// The NBD server, for example " + routable.String() + ":10809.",
		"// The overlay peer, for example " + private.String() + ".",
		"// Example: server 192.0.2.10, peer 198.51.100.7, bench 198.18.0.1, netmask 255.255.255.0.",
		"\tDefaultSubnetMask = \"255.255.255.0\"",
		"\tDefaultGateway = \"255.255.255.0\"",
		"// The tenant subnet, netmask " + cidr.String() + "/24.",
		"// The uplink, netmask 255.255.0.0, gateway 192.0.2.1.",
	}, "\n")
	root := t.TempDir()
	name := "pkg/fixture/doc.go"
	require.NoError(t, os.MkdirAll(filepath.Join(root, "pkg", "fixture"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(data), 0o600))

	findings, err := scanProductionExampleFiles(root, []string{name})
	require.NoError(t, err)
	require.Equal(t, []string{
		name + ":2: " + routable.String() + " is outside the documentation ranges",
		name + ":3: " + private.String() + " is outside the documentation ranges",
		name + ":6: 255.255.255.0 is outside the documentation ranges",
		name + ":7: " + cidr.String() + " is outside the documentation ranges",
	}, findings)

	_, err = scanProductionExampleFiles(root, []string{"pkg/fixture/missing.go"})
	require.Error(t, err)
}
