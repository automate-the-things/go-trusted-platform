package arch

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// gatewayFixtureDirs are the SDN packages whose test fixtures must use the
// documentation ranges (RFC 5737, RFC 2544, RFC 3849), never RFC 1918. Only
// the *_test.go files directly in each directory are walked. The arp,
// openflow, overlay, ovs and tunnel packages have their own slice.
var gatewayFixtureDirs = []string{
	"pkg/sdn",
	"pkg/sdn/bgp",
	"pkg/sdn/cluster",
	"pkg/sdn/dhcp",
	"pkg/sdn/fabric/nexus",
	"pkg/sdn/gateway",
	"pkg/sdn/gateway/commands",
	"pkg/sdn/gateway/services/vpn",
	"pkg/sdn/ipam",
	"pkg/sdn/ipam/backends",
	"pkg/sdn/netplan",
	"pkg/sdn/policy",
}

// gatewayFixtureExempt are the test files that still carry a private address,
// each with its reason. An exempt file must exist and must still have a
// finding, so the entry goes when the file is fixed.
var gatewayFixtureExempt = map[string]string{
	"pkg/sdn/gateway/commands/assembly_test.go": "open pull requests edit this file; a later slice fixes it",
	"pkg/sdn/config_test.go": "validates pools against the reference plan, which netplan.DefaultBase " +
		"(pkg/sdn/netplan/number.go) takes from an IPv4 /8 no documentation range can hold",
	"pkg/sdn/networks_test.go": "asserts the control-plane subnet the reference plan derives from " +
		"netplan.DefaultBase (pkg/sdn/netplan/number.go), an IPv4 /8",
	"pkg/sdn/gateway/commands/runtime_test.go": "asserts the control-plane subnet the reference plan derives from " +
		"netplan.DefaultBase (pkg/sdn/netplan/number.go), an IPv4 /8",
	"pkg/sdn/gateway/zone_service_test.go": "asserts the lab zone numbering the reference plan derives from " +
		"netplan.DefaultBase (pkg/sdn/netplan/number.go), an IPv4 /8",
	"pkg/sdn/ipam/pool_test.go":      "pins the size of an IPv4 /8 pool; no documentation range is that wide",
	"pkg/sdn/ipam/benchmark_test.go": "benchmarks an IPv4 /8 pool; no documentation range is that wide",
	// pkg/sdn/netplan numbers environments inside the reference plan: Subnet4
	// (pkg/sdn/netplan/number.go:126) builds base.E.n.0/24 from netplan.DefaultBase
	// (number.go:85), an IPv4 /8 that validateBase requires and no documentation
	// range can hold, and Subnet6 requires a fd00::/8 ULA.
	"pkg/sdn/netplan/benchmark_test.go": "looks up a host of the zone subnet Subnet4 (number.go:126) derives " +
		"from netplan.DefaultBase (number.go:85), an IPv4 /8",
	"pkg/sdn/netplan/environment_test.go": "asserts netplan.DefaultBase (number.go:85), an IPv4 /8, refused " +
		"non-/8 bases and fd00::/8 ULAs, and overrides inside the plan Subnet4 (number.go:126) derives",
	"pkg/sdn/netplan/number_test.go": "asserts the base.E.n.0/24 numbering Subnet4 (number.go:126) computes " +
		"on netplan.DefaultBase (number.go:85), an IPv4 /8, and the ULA subnets Subnet6 computes",
	"pkg/sdn/netplan/plan_test.go": "asserts the zone subnets and gateways Subnet4 (number.go:126) derives " +
		"from netplan.DefaultBase (number.go:85), an IPv4 /8",
	"pkg/sdn/netplan/pools_test.go": "asserts the pool ranges carved from the zone subnets Subnet4 " +
		"(number.go:126) derives from netplan.DefaultBase (number.go:85), an IPv4 /8",
	"pkg/sdn/netplan/tenant_test.go": "asserts the tenant subnets the plan derives from netplan.DefaultBase " +
		"(number.go:85), an IPv4 /8, through Subnet4 (number.go:126)",
}

// gatewayFixtureFindings walks the *_test.go files directly in dirs below root
// and returns their private address findings, keyed by file.
func gatewayFixtureFindings(t *testing.T, root string, dirs []string) map[string][]string {
	t.Helper()
	findings := map[string][]string{}
	for _, dir := range dirs {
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
			if found := privateAddressFindings(name, string(data)); len(found) > 0 {
				findings[name] = found
			}
			return nil
		})
		require.NoError(t, err, dir)
	}
	return findings
}

// TestGatewayFixturesCarryNoPrivateAddresses requires the SDN gateway,
// cluster, DHCP, IPAM and netplan test fixtures to carry no RFC 1918 address:
// the repository is public.
func TestGatewayFixturesCarryNoPrivateAddresses(t *testing.T) {
	root := repoRoot(t)
	findings := gatewayFixtureFindings(t, root, gatewayFixtureDirs)

	var stale []string
	for name, reason := range gatewayFixtureExempt {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(name))); err != nil {
			stale = append(stale, name+": exempt file is absent ("+reason+")")
			continue
		}
		if len(findings[name]) == 0 {
			stale = append(stale, name+": exempt file has no private address left; drop its entry")
		}
		delete(findings, name)
	}
	sort.Strings(stale)
	require.Empty(t, stale, "gateway fixture exemptions are stale")

	var all []string
	for _, found := range findings {
		all = append(all, found...)
	}
	sort.Strings(all)
	require.Empty(t, all, "SDN test fixtures must use RFC 5737, RFC 2544 or RFC 3849 addresses, not RFC 1918")
}
