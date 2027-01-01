package arch

import (
	"fmt"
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

// gatewayFixtureExemption exempts the listed source lines of one file, for one
// reason. A line is written without its indentation.
type gatewayFixtureExemption struct {
	reason string
	lines  []string
}

// gatewayFixtureExempt are the lines that must carry a private address. The
// reference plan numbers zones as base.E.n.0/24 from netplan.DefaultBase
// (pkg/sdn/netplan/number.go), an IPv4 /8 no documentation range can hold, so
// a test of that numbering names it. Each entry exempts one occurrence of its
// line: any other private address in the same file is a finding, and an entry
// whose line is gone is stale.
var gatewayFixtureExempt = map[string]gatewayFixtureExemption{
	"pkg/sdn/config_test.go": {
		reason: "validates pools against the ranges the reference plan derives from netplan.DefaultBase",
		lines: []string{
			`{Name: "tenant-a", CIDR: netip.MustParsePrefix("10.4.192.0/24")},`,
			`{"zone subnet", sdn.PoolConfig{Name: "x", CIDR: netip.MustParsePrefix("10.4.6.0/25")}, func(t *testing.T, err error) {`,
			`{"platform hosts range", sdn.PoolConfig{Name: "x", CIDR: netip.MustParsePrefix("10.4.144.0/24")}, func(t *testing.T, err error) {`,
		},
	},
	"pkg/sdn/gateway/commands/assembly_test.go": {
		reason: "open pull requests edit this file; a later slice fixes it",
		lines: []string{
			`base: 10.0.0.0/8`,
			`if env.Base.String() != "10.0.0.0/8" || env.Overrides[0].Subnet.String() != "198.18.100.0/22" {`,
		},
	},
	"pkg/sdn/gateway/commands/runtime_test.go": {
		reason: "asserts the control-plane subnet derived from netplan.DefaultBase",
		lines: []string{
			`if !ok || summary.VLAN != 406 || summary.Subnet != "10.4.6.0/24" {`,
			`t.Fatalf("control-plane summary = %+v (%v), want VLAN 406 10.4.6.0/24", summary, ok)`,
		},
	},
	"pkg/sdn/gateway/zone_service_test.go": {
		reason: "asserts the lab zone numbering derived from netplan.DefaultBase",
		lines: []string{
			`assert.Equal(t, "10.4.9.0/24", rec.Numbering.Subnet4.String())`,
			`assert.Equal(t, ZoneNumberingView{VLAN: 409, Subnet4: "10.4.9.0/24", Gateway: "10.4.9.1"}, *view.Numbering)`,
		},
	},
	"pkg/sdn/networks_test.go": {
		reason: "asserts the control-plane subnet derived from netplan.DefaultBase",
		lines: []string{
			`assert.Equal(t, "10.4.6.0/24", cp.Subnet)`,
		},
	},
	"pkg/sdn/netplan/environment_test.go": {
		reason: "decodes the default base, an IPv4 /8 that validateBase requires",
		lines: []string{
			`base: 10.0.0.0/8`,
		},
	},
	"pkg/sdn/netplan/number_test.go": {
		reason: "asserts the base.E.n.0/24 numbering Subnet4 computes on netplan.DefaultBase",
		lines: []string{
			`base = netip.MustParsePrefix("10.0.0.0/8")`,
			`assert.Equal(t, "10.4.6.0/24", got.String())`,
			`assert.Equal(t, "10.2.0.0/24", got.String())`,
		},
	},
	"pkg/sdn/netplan/plan_test.go": {
		reason: "asserts the zones and IPAM pool derived from netplan.DefaultBase, and overrides placed inside them",
		lines: []string{
			`{zone.ZoneTransit, 400, "10.4.0.0/24", "fd12:3456:789a:400::/64", "10.4.0.1"},`,
			`{zone.ZoneFabric, 401, "10.4.1.0/24", "fd12:3456:789a:401::/64", "10.4.1.1"},`,
			`{zone.ZoneHypervisor, 403, "10.4.3.0/24", "fd12:3456:789a:403::/64", "10.4.3.1"},`,
			`{zone.ZoneQuarantine, 404, "10.4.4.0/24", "fd12:3456:789a:404::/64", "10.4.4.1"},`,
			`{zone.ZoneControlPlane, 406, "10.4.6.0/24", "fd12:3456:789a:406::/64", "10.4.6.1"},`,
			`{zone.ZoneStorage, 407, "10.4.7.0/24", "fd12:3456:789a:407::/64", "10.4.7.1"},`,
			`{zone.ZoneBackup, 408, "10.4.8.0/24", "fd12:3456:789a:408::/64", "10.4.8.1"},`,
			`assert.Equal(t, "10.4.128.0/17", p.IPAMPool().String())`,
			`z, ok = p.ZoneForAddr(netip.MustParseAddr("10.4.7.20"))`,
			`_, ok = p.ZoneForAddr(netip.MustParseAddr("10.4.144.7"))`,
			`assert.Equal(t, "10.4.9.0/24", lab.Subnet4.String())`,
			`assert.Equal(t, "10.3.1.0/24", fabric.Subnet4.String())`,
			`{Zone: zone.ZoneFabric, Subnet: netip.MustParsePrefix("10.4.100.0/22")},`,
			`assert.Equal(t, "10.4.100.0/22", fabric.Subnet4.String())`,
			`{"fabric overlapping management", netplan.Environment{ID: 4, Overrides: []netplan.Override{{Zone: zone.ZoneFabric, Subnet: netip.MustParsePrefix("10.4.0.0/22")}}}, defaults, func(t *testing.T, err error) {`,
			`{"zone in the IPAM pool", netplan.Environment{ID: 4, Overrides: []netplan.Override{{Zone: zone.ZoneStorage, Subnet: netip.MustParsePrefix("10.4.200.0/24")}}}, defaults, func(t *testing.T, err error) {`,
			`assert.Equal(t, "10.40.95.0/24", lab.Subnet4.String())`,
		},
	},
	"pkg/sdn/netplan/pools_test.go": {
		reason: "asserts the ranges, hosts and reserved addresses derived from netplan.DefaultBase",
		lines: []string{
			`netplan.RangeTunnelP2P:     "10.4.128.0/22",`,
			`netplan.RangeLoopbacks:     "10.4.132.0/22",`,
			`netplan.RangeServiceVIPs:   "10.4.136.0/21",`,
			`netplan.RangePlatformHosts: "10.4.144.0/20",`,
			`netplan.RangeTenantDefault: "10.4.192.0/18",`,
			`assert.Equal(t, "10.4.128.0/31", p.GatewayHASync().String())`,
			`assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.4.128.0/31")}, tun.Reserved)`,
			`assert.Equal(t, "10.4.128.2", tun.RangeStart.String())`,
			`assert.Equal(t, "10.4.131.255", tun.RangeEnd.String())`,
			`assert.Equal(t, "10.4.144.0", hosts.RangeStart.String())`,
			`assert.Equal(t, "10.4.159.255", hosts.RangeEnd.String())`,
			`{"first host", 1, "10.4.144.1"},`,
			`{"second host", 2, "10.4.144.2"},`,
			`{"crosses an octet", 256, "10.4.145.0"},`,
			`{"last host", 4094, "10.4.159.254"},`,
			`assert.Equal(t, "10.4.144.0/20", hostErr.Range.String())`,
			`"10.4.144.0",        // network address`,
			`"10.4.159.255",      // broadcast address`,
			`"10.4.143.255",      // just below the range`,
			`"10.4.160.0",        // just above the range`,
			`"10.5.144.1",        // another environment`,
			`"::ffff:10.4.144.1", // IPv4-mapped IPv6`,
			`assert.Equal(t, "10.4.192.0/18", tenant.Prefix.String())`,
			`assert.Contains(t, reserved, netip.MustParsePrefix("10.4.128.0/31"))`,
			`assert.Contains(t, reserved, netip.MustParsePrefix("10.4.6.1/32"))`,
			`for _, a := range []string{"10.4.128.1", "169.254.169.253", "fd12:3456:789a:ffff::53", "10.4.1.1"} {`,
			`for _, a := range []string{"10.4.128.2", "10.4.1.10", "169.254.169.254"} {`,
		},
	},
	"pkg/sdn/netplan/tenant_test.go": {
		reason: "checks tenant subnets against the ranges derived from netplan.DefaultBase",
		lines: []string{
			`"10.4.192.0/24",`,
			`{"gateway HA sync", netip.MustParsePrefix("10.4.128.0/24"), "reserved 10.4.128.0/31"},`,
			`{"zone gateway", netip.MustParsePrefix("10.4.1.0/24"), "reserved 10.4.1.1/32"},`,
			`{"service VIPs", netip.MustParsePrefix("10.4.136.0/24"), "service-vips 10.4.136.0/21"},`,
			`{"whole environment", netip.MustParsePrefix("10.4.0.0/16"), "reserved"},`,
		},
	},
}

// gatewayUnexempted returns the findings in data that no exempt line covers,
// and the exempt lines that cover no finding. Each exempt line covers the
// findings of one source line, once.
func gatewayUnexempted(name, data string, exempt []string) (findings, stale []string) {
	left := map[string]int{}
	for _, line := range exempt {
		left[line]++
	}
	for i, line := range strings.Split(data, "\n") {
		found := privateAddressFindings(name, line)
		if len(found) == 0 {
			continue
		}
		key := strings.TrimSpace(line)
		if left[key] > 0 {
			left[key]--
			continue
		}
		for _, finding := range found {
			addr := strings.TrimPrefix(finding, name+":1: ")
			findings = append(findings, fmt.Sprintf("%s:%d: %s", name, i+1, addr))
		}
	}
	for line, n := range left {
		for range n {
			stale = append(stale, name+": "+line)
		}
	}
	sort.Strings(stale)
	return findings, stale
}

// gatewayFixtureFindings walks the *_test.go files directly in dirs below root
// and returns their private address findings outside the exempt lines, and the
// exemptions that no longer apply.
func gatewayFixtureFindings(t *testing.T, root string, dirs []string, exempt map[string]gatewayFixtureExemption) (findings, stale []string) {
	t.Helper()
	seen := map[string]bool{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
		require.NoError(t, err, dir)
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			name := dir + "/" + entry.Name()
			data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
			require.NoError(t, err)
			seen[name] = true
			found, unused := gatewayUnexempted(name, string(data), exempt[name].lines)
			findings = append(findings, found...)
			stale = append(stale, unused...)
		}
	}
	for name := range exempt {
		if !seen[name] {
			stale = append(stale, name+": exempt file is absent")
		}
	}
	sort.Strings(stale)
	return findings, stale
}

// TestGatewayFixturesCarryNoPrivateAddresses requires the SDN gateway,
// cluster, DHCP, IPAM and netplan test fixtures to carry no RFC 1918 address
// outside the exempt lines: the repository is public.
func TestGatewayFixturesCarryNoPrivateAddresses(t *testing.T) {
	t.Parallel()
	for name, exemption := range gatewayFixtureExempt {
		require.NotEmpty(t, exemption.reason, name)
		require.NotEmpty(t, exemption.lines, name)
	}
	findings, stale := gatewayFixtureFindings(t, repoRoot(t), gatewayFixtureDirs, gatewayFixtureExempt)
	require.Empty(t, findings, "SDN test fixtures must use RFC 5737, RFC 2544 or RFC 3849 addresses, not RFC 1918")
	require.Empty(t, stale, "gateway fixture exemptions are stale; drop them")
}

// TestGatewayUnexempted_ExemptsOnlyTheListedLines proves an exemption covers
// one occurrence of its line, not the file.
func TestGatewayUnexempted_ExemptsOnlyTheListedLines(t *testing.T) {
	const name = "pkg/sdn/netplan/plan_test.go"
	const line = `want("10.4.0.0/24", "10.4.0.1")`
	exempt := []string{line}

	findings, stale := gatewayUnexempted(name, "\t"+line+"\n", exempt)
	require.Empty(t, findings, "the listed line is exempt")
	require.Empty(t, stale)

	findings, stale = gatewayUnexempted(name, line+"\nother(\"172.30.50.0/24\")\n", exempt)
	require.Equal(t, []string{name + ":2: 172.30.50.0"}, findings, "an unrelated address in the file is reported")
	require.Empty(t, stale)

	findings, _ = gatewayUnexempted(name, line+"\nother(\"10.4.0.1\")\n", exempt)
	require.Equal(t, []string{name + ":2: 10.4.0.1"}, findings, "the same address on another line is reported")

	findings, _ = gatewayUnexempted(name, line+"\n"+line+"\n", exempt)
	require.Equal(t, []string{name + ":2: 10.4.0.0", name + ":2: 10.4.0.1"}, findings, "a second copy of the line is reported")

	findings, stale = gatewayUnexempted(name, "want(\"192.0.2.0/24\")\n", exempt)
	require.Empty(t, findings)
	require.Equal(t, []string{name + ": " + line}, stale, "an unused exemption is stale")
}
