//go:build integration

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package sdn

import (
	"bufio"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Does the packet mark (OVS pkt_mark, the kernel's skb->mark) carry the zone
// of a packet through the kernel's own routing (#4318)? A frame that enters
// the bridge tagged gets the VLAN of its zone as its mark, leaves the bridge
// untagged through the internal port of that zone, is routed by the kernel,
// and enters the bridge again from the internal port of the other zone. The
// flows are written with ovs-ofctl, so the answer depends on Open vSwitch and
// the kernel alone.
//
//	alpha --tagged 210-- [ bridge ] --internal, tag 210-- gateway namespace
//	beta  --tagged 220-- [        ] --internal, tag 220-- (the kernel routes)
const (
	routedMarkBridge = "tp-rmark"

	routedMarkAlphaNS   = "tprm-a"
	routedMarkBetaNS    = "tprm-b"
	routedMarkGatewayNS = "tprm-gw"

	routedMarkAlphaPort = "tprmz210"
	routedMarkBetaPort  = "tprmz220"

	routedMarkAlphaVLAN = 210
	routedMarkBetaVLAN  = 220

	routedMarkTCPPort     = 9318
	routedMarkDialTimeout = 5 * time.Second
)

// Cookies of the counting flows, one for each question a test asks.
const (
	routedMarkCookieForward      = 0x4318_01 // alpha to beta, with alpha's mark
	routedMarkCookieForwardOther = 0x4318_02 // alpha to beta, with any other mark
	routedMarkCookieReply        = 0x4318_03 // beta to alpha, with beta's mark
	routedMarkCookieReplyOther   = 0x4318_04 // beta to alpha, with any other mark
	routedMarkCookieOwn          = 0x4318_05 // from the gateway, with mark 0
	routedMarkCookieOwnOther     = 0x4318_06 // from the gateway, with any other mark
)

// routedMarkFamily is one address family of the topology. Match is the
// ovs-ofctl name of TCP in the family, Src and Dst its address fields.
type routedMarkFamily struct {
	Name, Match, Src, Dst     string
	Alpha, Beta               string
	AlphaGateway, BetaGateway string
}

var routedMarkFamilies = []routedMarkFamily{
	{
		Name: "ipv4", Match: "tcp", Src: "nw_src", Dst: "nw_dst",
		Alpha: "198.18.41.10", Beta: "198.18.42.10",
		AlphaGateway: "198.18.41.1", BetaGateway: "198.18.42.1",
	},
	{
		Name: "ipv6", Match: "tcp6", Src: "ipv6_src", Dst: "ipv6_dst",
		Alpha: "2001:db8:41::10", Beta: "2001:db8:42::10",
		AlphaGateway: "2001:db8:41::1", BetaGateway: "2001:db8:42::1",
	},
}

// routedMarkTopology is the bridge with its two zone ports, by their
// OpenFlow numbers.
type routedMarkTopology struct {
	bridge    string
	alphaPort int
	betaPort  int
}

// newRoutedMarkTopology builds the bridge, one endpoint in each zone, and the
// gateway namespace that routes between the two zone ports. Every tagged
// frame of a zone gets the zone's VLAN as its mark.
func newRoutedMarkTopology(t *testing.T) *routedMarkTopology {
	t.Helper()
	requireOVSForTest(t)
	requireOVSOfctl(t)

	bridge := setupTestBridge(t, routedMarkBridge)
	v4, v6 := routedMarkFamilies[0], routedMarkFamilies[1]

	runCmdQuiet("ip", "netns", "del", routedMarkGatewayNS)
	t.Cleanup(func() { runCmdQuiet("ip", "netns", "del", routedMarkGatewayNS) })
	runCmd(t, "ip", "netns", "add", routedMarkGatewayNS)
	runInGateway := func(args ...string) {
		t.Helper()
		runCmd(t, "ip", append([]string{"netns", "exec", routedMarkGatewayNS}, args...)...)
	}
	runInGateway("ip", "link", "set", "lo", "up")
	runInGateway("sysctl", "-qw", "net.ipv4.ip_forward=1")
	runInGateway("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")

	zonePort := func(name string, vlan int, addresses ...string) int {
		t.Helper()
		runCmd(t, "ovs-vsctl", "add-port", bridge.name, name, "tag="+strconv.Itoa(vlan),
			"--", "set", "interface", name, "type=internal")
		t.Cleanup(func() { runCmdQuiet("ovs-vsctl", "--if-exists", "del-port", bridge.name, name) })
		ofPort := lookupOFPort(t, name)
		require.Positive(t, ofPort, "Open vSwitch gave %s no OpenFlow port", name)
		runCmd(t, "ip", "link", "set", name, "netns", routedMarkGatewayNS)
		runInGateway("ip", "link", "set", name, "up")
		runInGateway("ip", "addr", "add", addresses[0]+"/24", "dev", name)
		runInGateway("ip", "-6", "addr", "add", addresses[1]+"/64", "dev", name, "nodad")
		return ofPort
	}
	topology := &routedMarkTopology{
		bridge:    bridge.name,
		alphaPort: zonePort(routedMarkAlphaPort, routedMarkAlphaVLAN, v4.AlphaGateway, v6.AlphaGateway),
		betaPort:  zonePort(routedMarkBetaPort, routedMarkBetaVLAN, v4.BetaGateway, v6.BetaGateway),
	}

	endpoint := func(ns string, vlan int, address4, gateway4, address6, gateway6 string) {
		t.Helper()
		ep := createNSEndpoint(t, bridge.name, ns, address4+"/24", vlan)
		addNSAddress(t, ep, address6+"/64")
		runCmd(t, "ip", "netns", "exec", ns, "ip", "route", "add", "default", "via", gateway4, "dev", ep.DataIf)
		runCmd(t, "ip", "netns", "exec", ns, "ip", "-6", "route", "add", "default", "via", gateway6, "dev", ep.DataIf)
	}
	endpoint(routedMarkAlphaNS, routedMarkAlphaVLAN, v4.Alpha, v4.AlphaGateway, v6.Alpha, v6.AlphaGateway)
	endpoint(routedMarkBetaNS, routedMarkBetaVLAN, v4.Beta, v4.BetaGateway, v6.Beta, v6.BetaGateway)

	for _, vlan := range []int{routedMarkAlphaVLAN, routedMarkBetaVLAN} {
		topology.addFlow(t, fmt.Sprintf(
			"table=0,priority=100,dl_vlan=%d,actions=load:%#x->NXM_NX_PKT_MARK[],NORMAL", vlan, vlan))
	}
	dumpBridgeOnFailure(t, bridge.name)
	return topology
}

// addFlow writes one flow with ovs-ofctl.
func (r *routedMarkTopology) addFlow(t *testing.T, flow string) {
	t.Helper()
	runCmd(t, "ovs-ofctl", "-O", "OpenFlow13", "add-flow", r.bridge, flow)
}

// countFrom counts the TCP packets of a family that enter the bridge from
// ofPort with the two addresses: under cookie those with the mark, under
// otherCookie those with any other mark. Both kinds go on, so that a wrong
// mark shows as a count and not as a connection that times out.
func (r *routedMarkTopology) countFrom(t *testing.T, family routedMarkFamily, ofPort int, src, dst string,
	mark, cookie, otherCookie int) {
	t.Helper()
	match := fmt.Sprintf("in_port=%d,%s,%s=%s,%s=%s", ofPort, family.Match, family.Src, src, family.Dst, dst)
	r.addFlow(t, fmt.Sprintf("cookie=%#x,table=0,priority=210,%s,pkt_mark=%#x,actions=NORMAL", cookie, match, mark))
	r.addFlow(t, fmt.Sprintf("cookie=%#x,table=0,priority=200,%s,actions=NORMAL", otherCookie, match))
}

// clearCounters removes every counting flow, whatever its family.
func (r *routedMarkTopology) clearCounters(t *testing.T) {
	t.Helper()
	runCmd(t, "ovs-ofctl", "-O", "OpenFlow13", "del-flows", r.bridge, "cookie=0x431800/0xffffffffffffff00")
}

var routedMarkPackets = regexp.MustCompile(`n_packets=(\d+)`)

// packets returns the packet count of the one flow with the cookie. The
// caller settles the datapath first: Open vSwitch adds what the kernel
// counted to a flow only when it revalidates.
func (r *routedMarkTopology) packets(t *testing.T, cookie int) int {
	t.Helper()
	dump := runCmd(t, "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", r.bridge, fmt.Sprintf("cookie=%#x/-1", cookie))
	counts := routedMarkPackets.FindAllStringSubmatch(dump, -1)
	require.Len(t, counts, 1, "exactly one flow has cookie %#x:\n%s", cookie, dump)
	count, err := strconv.Atoi(counts[0][1])
	require.NoError(t, err)
	return count
}

// requireMark requires that packets were counted under cookie and none under
// otherCookie.
func (r *routedMarkTopology) requireMark(t *testing.T, cookie, otherCookie int, what string) {
	t.Helper()
	require.Zero(t, r.packets(t, otherCookie), "%s: packets came with another mark", what)
	require.Positive(t, r.packets(t, cookie), "%s: no packet came with the mark", what)
}

// routedMarkEcho opens a connection from the namespace and has one line
// echoed, so that packets with data pass in both directions.
func routedMarkEcho(t *testing.T, ns, address string) {
	t.Helper()
	conn, err := nsDial(ns, net.JoinHostPort(address, strconv.Itoa(routedMarkTCPPort)), routedMarkDialTimeout)
	require.NoError(t, err, "connect from %s to %s", ns, address)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(routedMarkDialTimeout)))
	_, err = fmt.Fprintln(conn, "hello")
	require.NoError(t, err)
	reply, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "echo:hello\n", reply)
}

// TestRoutedMark_SurvivesTheKernelsRouting: a packet that entered from one
// zone and was routed by the kernel enters the bridge again with the mark of
// the zone it came from, in both directions of a connection.
func TestRoutedMark_SurvivesTheKernelsRouting(t *testing.T) {
	topology := newRoutedMarkTopology(t)

	for _, family := range routedMarkFamilies {
		t.Run(family.Name, func(t *testing.T) {
			topology.clearCounters(t)
			topology.countFrom(t, family, topology.betaPort, family.Alpha, family.Beta,
				routedMarkAlphaVLAN, routedMarkCookieForward, routedMarkCookieForwardOther)
			topology.countFrom(t, family, topology.alphaPort, family.Beta, family.Alpha,
				routedMarkBetaVLAN, routedMarkCookieReply, routedMarkCookieReplyOther)
			startEchoServer(t, routedMarkBetaNS, net.JoinHostPort(family.Beta, strconv.Itoa(routedMarkTCPPort)))
			settleDatapath(t)

			routedMarkEcho(t, routedMarkAlphaNS, family.Beta)

			settleDatapath(t)
			topology.requireMark(t, routedMarkCookieForward, routedMarkCookieForwardOther, "alpha to beta")
			topology.requireMark(t, routedMarkCookieReply, routedMarkCookieReplyOther, "beta to alpha")
		})
	}
}

// TestRoutedMark_OwnPacketsHaveNone: a packet the gateway itself sends has
// mark 0, whether the gateway opened the connection or answers one that came
// in with a mark.
func TestRoutedMark_OwnPacketsHaveNone(t *testing.T) {
	topology := newRoutedMarkTopology(t)

	for _, family := range routedMarkFamilies {
		t.Run(family.Name+"/opened", func(t *testing.T) {
			topology.clearCounters(t)
			topology.countFrom(t, family, topology.betaPort, family.BetaGateway, family.Beta,
				0, routedMarkCookieOwn, routedMarkCookieOwnOther)
			startEchoServer(t, routedMarkBetaNS, net.JoinHostPort(family.Beta, strconv.Itoa(routedMarkTCPPort)))
			settleDatapath(t)

			routedMarkEcho(t, routedMarkGatewayNS, family.Beta)

			settleDatapath(t)
			topology.requireMark(t, routedMarkCookieOwn, routedMarkCookieOwnOther, "the gateway's own connection")
		})
		t.Run(family.Name+"/answered", func(t *testing.T) {
			topology.clearCounters(t)
			topology.countFrom(t, family, topology.alphaPort, family.AlphaGateway, family.Alpha,
				0, routedMarkCookieOwn, routedMarkCookieOwnOther)
			startEchoServer(t, routedMarkGatewayNS, net.JoinHostPort(family.AlphaGateway, strconv.Itoa(routedMarkTCPPort)))
			settleDatapath(t)

			routedMarkEcho(t, routedMarkAlphaNS, family.AlphaGateway)

			settleDatapath(t)
			topology.requireMark(t, routedMarkCookieOwn, routedMarkCookieOwnOther, "the gateway's answer")
		})
	}
}
