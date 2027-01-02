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
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ct"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/loadbalancer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testenv"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers/boundedexec"
)

const (
	lbBridge = "tp-grouplb"

	// lbHostPort is the OVS internal port the root namespace attaches
	// through.
	lbHostPort = "tplb-host"

	lbBackend1  = "198.18.40.11"
	lbBackend2  = "198.18.40.12"
	lbVIPAddr   = "198.18.40.100"
	lbVIPPort   = 8080
	lbBackPort  = 9001
	lbBackend1N = "tplb-b1"
	lbBackend2N = "tplb-b2"

	// lbVIPMAC is the locally-administered MAC the client resolves the
	// VIP to (static neighbor entry; no host owns the VIP address). The
	// harness forwarding table also uses it as the gateway's source MAC.
	lbVIPMAC = "0e:1b:00:00:00:aa"

	// The hairpin segment: a client and a backend on one Linux bridge,
	// reaching the OVS bridge through a single port, as hosts on a LAN
	// behind one gateway interface do. The backend answers an on-link
	// client directly, so only source NAT to the VIP brings its reply
	// back through the gateway.
	lbSegmentNS  = "tplb-seg"
	lbHairpinCNS = "tplb-hc"
	lbHairpinBNS = "tplb-hb"
)

// lbFamily is one address family of the datapath test: the addresses of the
// topology and the match names of the harness flows.
type lbFamily struct {
	name string

	// match selects the packets to one address in a flow.
	match string

	// netBits and hostBits are the prefix lengths of a subnet and of a
	// single address.
	netBits, hostBits string

	// The prober dials the backends from the root namespace's primary
	// address, hostIP; the test dials the VIP from a second address,
	// clientIP. Sharing one address would let a probe and a VIP connection
	// meet the backend with the same 4-tuple: the reply divert then
	// reverse-translates the probe's replies as the VIP connection's, the
	// probe fails and the prober demotes a healthy backend.
	hostIP, clientIP string

	subnet, backend1, backend2, vip string

	// The hairpin segment's network. hairpinVIP2 is the VIP of the subtest
	// with two of them.
	hairpinNet, hairpinClient, hairpinBackend, hairpinVIP, hairpinVIP2 string
}

// lbFamilies are the families the load balancer serves, each with the whole
// datapath test.
var lbFamilies = []lbFamily{
	{
		name:           "ipv4",
		match:          "dl_type=0x0800,nw_dst=",
		netBits:        "/24",
		hostBits:       "/32",
		hostIP:         "198.18.40.1",
		clientIP:       "198.18.40.2",
		subnet:         "198.18.40.0/24",
		backend1:       lbBackend1,
		backend2:       lbBackend2,
		vip:            lbVIPAddr,
		hairpinNet:     "198.18.41.0/24",
		hairpinClient:  "198.18.41.2",
		hairpinBackend: "198.18.41.12",
		hairpinVIP:     "198.18.41.101",
		hairpinVIP2:    "198.18.41.102",
	},
	{
		name:           "ipv6",
		match:          "dl_type=0x86dd,ipv6_dst=",
		netBits:        "/64",
		hostBits:       "/128",
		hostIP:         "2001:db8:40::1",
		clientIP:       "2001:db8:40::2",
		subnet:         "2001:db8:40::/64",
		backend1:       "2001:db8:40::11",
		backend2:       "2001:db8:40::12",
		vip:            "2001:db8:40::100",
		hairpinNet:     "2001:db8:41::/64",
		hairpinClient:  "2001:db8:41::2",
		hairpinBackend: "2001:db8:41::12",
		hairpinVIP:     "2001:db8:41::101",
		hairpinVIP2:    "2001:db8:41::102",
	},
}

// ipv6 reports whether the row is the IPv6 one.
func (f lbFamily) ipv6() bool {
	return netip.MustParseAddr(f.vip).Is6()
}

// hostPort joins an address of either family and a port.
func hostPort(addr string, port int) string {
	return net.JoinHostPort(addr, strconv.Itoa(port))
}

// lbBackendServer is a TCP server that identifies itself on every line.
//
// The load balancer's prober connects to every backend and closes without
// sending anything, so the server counts a connection, and records its
// source, only when the connection's first request line arrives. Counting
// accepts would count the probes as client connections.
type lbBackendServer struct {
	id       string
	listener net.Listener
	wg       sync.WaitGroup

	mu         sync.Mutex
	served     int
	lastRemote string
}

// startLBBackend starts an identifying echo server inside the namespace. It
// stops when t ends: a server that a subtest starts does not outlive it.
func startLBBackend(t *testing.T, ns, addr, id string) *lbBackendServer {
	t.Helper()

	srv, err := serveLBBackend(ns, addr, id)
	require.NoError(t, err, "listen in %s on %s", ns, addr)
	t.Cleanup(srv.Stop)
	return srv
}

// serveLBBackend starts an identifying echo server inside the namespace. The
// caller stops it.
func serveLBBackend(ns, addr, id string) (*lbBackendServer, error) {
	listener, err := nsListen(ns, addr)
	if err != nil {
		return nil, err
	}

	srv := &lbBackendServer{id: id, listener: listener}
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				defer c.Close()
				scanner := bufio.NewScanner(c)
				first := true
				for scanner.Scan() {
					if first {
						srv.recordRequest(c)
						first = false
					}
					fmt.Fprintf(c, "%s\n", srv.id)
				}
			}(conn)
		}
	}()
	return srv, nil
}

// Stop closes the listener and waits for connection goroutines.
func (s *lbBackendServer) Stop() {
	s.listener.Close()
	s.wg.Wait()
}

// recordRequest counts a connection that sent a request and records its
// source address.
func (s *lbBackendServer) recordRequest(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.served++
	s.lastRemote = c.RemoteAddr().(*net.TCPAddr).IP.String()
}

// Served returns the number of connections that sent a request.
func (s *lbBackendServer) Served() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.served
}

// LastRemote returns the source address of the last connection that sent
// a request.
func (s *lbBackendServer) LastRemote() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastRemote
}

// setupLBHostPort attaches the root namespace to the bridge via an OVS
// internal port carrying hostIP and clientIP, and a static neighbor entry for
// the VIP.
func setupLBHostPort(t *testing.T, bridge string, fam lbFamily) {
	t.Helper()

	runCmd(t, "ovs-vsctl", "add-port", bridge, lbHostPort,
		"--", "set", "Interface", lbHostPort, "type=internal")
	t.Cleanup(func() {
		runCmdQuiet("ovs-vsctl", "--if-exists", "del-port", bridge, lbHostPort)
	})
	clientArgs := addrAddArgs(fam.clientIP+fam.hostBits, lbHostPort)
	if fam.ipv6() {
		enableIPv6(t, lbHostPort)
		// Between two addresses the kernel takes the one that shares the
		// longer prefix with the destination, and a /128 shares more than a
		// /64 can. A deprecated address is never taken while another one
		// fits, so the prober dials from hostIP; a socket can still bind to
		// it.
		clientArgs = append(clientArgs, "preferred_lft", "0")
	}
	runCmd(t, "ip", "link", "set", lbHostPort, "up")
	runCmd(t, "ip", addrAddArgs(fam.hostIP+fam.netBits, lbHostPort)...)
	// The single address adds no route to the subnet, so the subnet route
	// keeps hostIP as its source and the prober never dials from clientIP.
	runCmd(t, "ip", clientArgs...)
	// The VIP is virtual: nothing answers ARP or neighbor solicitation for
	// it, so pin a locally-administered MAC. The table 30 harness rules
	// rewrite it to the selected backend's MAC after DNAT.
	runCmd(t, "ip", "neigh", "replace", fam.vip, "lladdr", lbVIPMAC, "dev", lbHostPort)
}

// segmentHost is a namespace on the hairpin segment.
type segmentHost struct {
	ns  string
	mac string
}

// setupHairpinSegment builds the hairpin segment: a Linux bridge inside its
// own namespace, uplinked to one OVS port, with a client and a backend
// namespace attached to it. It returns the uplink's OpenFlow port.
func setupHairpinSegment(t *testing.T, bridge string, fam lbFamily) (int, segmentHost, segmentHost) {
	t.Helper()

	uplink, inside := "tplb-sego", "tplb-segu"
	runCmdQuiet("ip", "netns", "del", lbSegmentNS)
	runCmdQuiet("ip", "link", "del", uplink)
	t.Cleanup(func() {
		runCmdQuiet("ovs-vsctl", "--if-exists", "del-port", bridge, uplink)
		runCmdQuiet("ip", "link", "del", uplink)
		runCmdQuiet("ip", "netns", "del", lbSegmentNS)
	})
	runCmd(t, "ip", "netns", "add", lbSegmentNS)
	runCmd(t, "ip", "-n", lbSegmentNS, "link", "add", "sbr", "type", "bridge")
	runCmd(t, "ip", "-n", lbSegmentNS, "link", "set", "sbr", "up")
	runCmd(t, "ip", testenv.VethArgs(uplink, inside)...)
	runCmd(t, "ip", "link", "set", inside, "netns", lbSegmentNS)
	runCmd(t, "ip", "-n", lbSegmentNS, "link", "set", inside, "master", "sbr")
	runCmd(t, "ip", "-n", lbSegmentNS, "link", "set", inside, "up")
	runCmd(t, "ovs-vsctl", "add-port", bridge, uplink)
	runCmd(t, "ip", "link", "set", uplink, "up")

	attach := func(ns, cidr, peer string) segmentHost {
		hostIf, segIf := ns+"-i", ns+"-s"
		runCmdQuiet("ip", "netns", "del", ns)
		t.Cleanup(func() { runCmdQuiet("ip", "netns", "del", ns) })
		runCmd(t, "ip", "netns", "add", ns)
		runCmd(t, "ip", testenv.VethArgs(hostIf, segIf)...)
		runCmd(t, "ip", "link", "set", hostIf, "netns", ns)
		runCmd(t, "ip", "link", "set", segIf, "netns", lbSegmentNS)
		runCmd(t, "ip", "-n", lbSegmentNS, "link", "set", segIf, "master", "sbr")
		runCmd(t, "ip", "-n", lbSegmentNS, "link", "set", segIf, "up")
		runCmd(t, "ip", "-n", ns, "link", "set", "lo", "up")
		runCmd(t, "ip", "-n", ns, "link", "set", hostIf, "up")
		runCmd(t, "ip", append([]string{"-n", ns}, addrAddArgs(cidr, hostIf)...)...)
		// The VIP resolves to the gateway's MAC, as on a LAN where the
		// gateway answers for it.
		runCmd(t, "ip", "-n", ns, "neigh", "replace", fam.hairpinVIP, "lladdr", lbVIPMAC, "dev", hostIf)
		if peer != "" {
			runCmd(t, "ip", "-n", ns, "route", "add", peer, "dev", hostIf)
		}
		mac := strings.TrimSpace(runCmd(t, "ip", "netns", "exec", ns, "cat", "/sys/class/net/"+hostIf+"/address"))
		return segmentHost{ns: ns, mac: mac}
	}
	client := attach(lbHairpinCNS, fam.hairpinClient+fam.netBits, "")
	// The backend also answers the prober in the root namespace, on-link
	// through the gateway bridge.
	backend := attach(lbHairpinBNS, fam.hairpinBackend+fam.netBits, fam.subnet)
	return lookupOFPort(t, uplink), client, backend
}

// installLBHarnessFlows provides the pipeline context the full gateway
// normally supplies around the LB service on a standalone bridge, and
// nothing of the load balancer's own:
//   - table 0 diverts into the table 10 gate;
//   - table 30 plays the forwarding role: a DNATed packet gets the
//     backend's MAC and port, a packet routed back onto the hairpin segment
//     leaves through the port it came in on with the gateway's source MAC,
//     everything else goes NORMAL.
//
// It installs no reply flow. Reverse translation of a backend's reply is
// the load balancer's job (#718); this harness used to supply it, which is
// how a load balancer that never un-NATed replies passed this test.
func installLBHarnessFlows(t *testing.T, client *ovs.Client, bridge string, fam lbFamily, backends map[string]*nsEndpoint, segmentPort int, hairpinClient, hairpinBackend segmentHost) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	flows := []*ovs.FlowMod{
		{Table: 0, Priority: 1, Actions: "goto_table:10"},
		// Table 20's miss is the gateway pipeline's (#614); the load
		// balancer no longer installs one.
		{Table: 20, Priority: 0, Actions: "goto_table:30"},
		{Table: 30, Priority: 0, Actions: "normal"},
	}
	for ip, endpoint := range backends {
		flows = append(flows, &ovs.FlowMod{
			Table:    30,
			Priority: 10,
			Match:    fam.match + ip,
			Actions:  fmt.Sprintf("mod_dl_dst:%s,output:%d", endpoint.MAC, endpoint.OFPort),
		})
	}
	for ip, host := range map[string]segmentHost{fam.hairpinBackend: hairpinBackend, fam.hairpinClient: hairpinClient} {
		flows = append(flows, &ovs.FlowMod{
			Table:    30,
			Priority: 11,
			Match:    fmt.Sprintf("in_port=%d,%s%s", segmentPort, fam.match, ip),
			Actions:  fmt.Sprintf("mod_dl_src:%s,mod_dl_dst:%s,in_port", lbVIPMAC, host.mac),
		})
	}
	require.NoError(t, client.AddFlows(ctx, bridge, flows), "install LB harness flows")
}

// requireOVSRunning fails the test when Open vSwitch is not usable. This
// suite runs in the devcontainer, where OVS is part of the environment; a
// missing OVS is a broken environment, not a reason to pass silently.
func requireOVSRunning(t *testing.T) {
	t.Helper()
	require.Zero(t, os.Geteuid(), "the load balancer datapath test needs root (run it in the devcontainer)")
	out, err := boundedexec.Command("ovs-vsctl", "list-br").CombinedOutput()
	require.NoError(t, err, "Open vSwitch must be running: %s", out)
}

// dialVIP connects to the VIP from clientIP, never from the prober's
// address.
func dialVIP(fam lbFamily, timeout time.Duration) (net.Conn, error) {
	dialer := net.Dialer{
		Timeout:   timeout,
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(fam.clientIP)},
	}
	return dialer.Dial("tcp", hostPort(fam.vip, lbVIPPort))
}

// dialVIPAndIdentify connects to the VIP from clientIP and returns the
// backend ID that answered, closing the connection.
func dialVIPAndIdentify(t *testing.T, fam lbFamily, timeout time.Duration) (string, error) {
	t.Helper()

	conn, err := dialVIP(fam, timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	fmt.Fprintln(conn, "who")
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	id, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(id), nil
}

// TestGroupLoadBalancer drives real TCP traffic through the OVS select
// group + conntrack DNAT datapath: distribution across backends,
// per-connection stickiness, prober-driven group rebuilds on backend
// failure, and fail-closed behavior with zero healthy backends. Every family
// runs all of it: a container without IPv6 fails the test.
func TestGroupLoadBalancer(t *testing.T) {
	requireOVSRunning(t)

	for _, fam := range lbFamilies {
		t.Run(fam.name, func(t *testing.T) { testGroupLoadBalancer(t, fam) })
	}
}

// testGroupLoadBalancer is the datapath test of one address family.
func testGroupLoadBalancer(t *testing.T, fam lbFamily) {
	bridge := setupTestBridge(t, lbBridge)
	client := newOVSDBClient(t)

	setupLBHostPort(t, bridge.name, fam)
	b1 := createNSEndpoint(t, bridge.name, lbBackend1N, fam.backend1+fam.netBits, 0)
	b2 := createNSEndpoint(t, bridge.name, lbBackend2N, fam.backend2+fam.netBits, 0)

	segmentPort, hairpinClient, hairpinBackend := setupHairpinSegment(t, bridge.name, fam)
	runCmd(t, "ip", "route", "add", fam.hairpinNet, "dev", lbHostPort)

	srv1 := startLBBackend(t, lbBackend1N, hostPort(fam.backend1, lbBackPort), "backend-1")
	srv2 := startLBBackend(t, lbBackend2N, hostPort(fam.backend2, lbBackPort), "backend-2")
	srvHairpin := startLBBackend(t, lbHairpinBNS, hostPort(fam.hairpinBackend, lbBackPort), "backend-hairpin")

	controller, err := policy.NewOVSFlowController(client)
	require.NoError(t, err, "create flow controller")

	// Short prober cycle so failure-driven group rebuilds are fast.
	lbService, err := loadbalancer.New(loadbalancer.Deps{
		Controller: controller,
		OVS:        client,
		Groups:     client,
		Conntrack:  loadbalancer.NewKernelConntrack(),
		Config: loadbalancer.Config{
			Bridge:              bridge.name,
			HealthCheckInterval: 300 * time.Millisecond,
			HealthCheckTimeout:  150 * time.Millisecond,
			Rise:                1,
			Fall:                1,
			HairpinPrefixes:     []netip.Prefix{netip.MustParsePrefix(fam.hairpinNet)},
		},
		Allocator: ct.NewZoneAllocator(nil),
	})
	require.NoError(t, err, "create load balancer service")

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	require.NoError(t, lbService.Start(ctx), "start load balancer service")
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer stopCancel()
		if stopErr := lbService.Stop(stopCtx); stopErr != nil {
			t.Logf("load balancer stop: %v", stopErr)
		}
	})

	vip := loadbalancer.VIP{
		Address:  netip.MustParseAddr(fam.vip),
		Port:     lbVIPPort,
		Protocol: "tcp",
		Backends: []loadbalancer.Backend{
			{Address: netip.MustParseAddr(fam.backend1), Port: lbBackPort},
			{Address: netip.MustParseAddr(fam.backend2), Port: lbBackPort},
		},
	}
	require.NoError(t, lbService.AddVIP(ctx, vip), "add VIP")

	target := netip.AddrPortFrom(netip.MustParseAddr(fam.vip), lbVIPPort)
	status, err := lbService.GetVIP("tcp", target)
	require.NoError(t, err, "get VIP status")
	require.NotZero(t, status.CTZone, "VIP conntrack zone")

	hairpinVIP := loadbalancer.VIP{
		Address:  netip.MustParseAddr(fam.hairpinVIP),
		Port:     lbVIPPort,
		Protocol: "tcp",
		Backends: []loadbalancer.Backend{{Address: netip.MustParseAddr(fam.hairpinBackend), Port: lbBackPort}},
	}
	require.NoError(t, lbService.AddVIP(ctx, hairpinVIP), "add hairpin VIP")

	// On failure, record what the datapath held: the flow tables with
	// their packet counters, the groups and the conntrack entries. A
	// timeout alone says nothing about which stage dropped the packet.
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, args := range [][]string{
			{"ovs-ofctl", "-O", "OpenFlow13", "dump-flows", bridge.name},
			{"ovs-ofctl", "-O", "OpenFlow13", "dump-groups", bridge.name},
			{"ovs-appctl", "dpctl/dump-conntrack"},
			{"ovs-appctl", "dpctl/dump-flows"},
		} {
			out, err := boundedexec.Command(args[0], args[1:]...).CombinedOutput()
			t.Logf("%s (err=%v):\n%s", strings.Join(args, " "), err, out)
		}
	})

	installLBHarnessFlows(t, client, bridge.name, fam, map[string]*nsEndpoint{
		fam.backend1: b1,
		fam.backend2: b2,
	}, segmentPort, hairpinClient, hairpinBackend)

	// Both backends must probe healthy before traffic assertions.
	waitFor(ctx, t, "both backends healthy", 200*time.Millisecond, 20*time.Second, func() bool {
		current, getErr := lbService.GetVIP("tcp", target)
		if getErr != nil {
			return false
		}
		healthy := 0
		for _, backend := range current.Backends {
			if backend.Healthy {
				healthy++
			}
		}
		return healthy == 2
	})

	// #718: the harness supplies no reply flow, so a completed handshake
	// and an answer through the VIP mean the load balancer reversed the
	// backend's reply itself. Before the fix the client's SYN reached the
	// backend and its SYN-ACK came back from 198.18.40.1x:9001, which the
	// client answers with a reset.
	t.Run("RepliesAreReverseTranslated", func(t *testing.T) {
		id, dialErr := dialVIPAndIdentify(t, fam, 5*time.Second)
		require.NoError(t, dialErr, "TCP handshake and exchange through the VIP")
		require.Contains(t, []string{"backend-1", "backend-2"}, id)
	})

	// The reply divert matches a backend's source address:port, so the
	// backend's own traffic from that port passes through it too. It must
	// leave untouched: a client that talks to the backend directly still
	// gets its answers.
	t.Run("BackendStillReachableDirectly", func(t *testing.T) {
		conn, dialErr := net.DialTimeout("tcp", hostPort(fam.backend1, lbBackPort), 5*time.Second)
		require.NoError(t, dialErr, "direct connection to a backend")
		defer conn.Close()
		fmt.Fprintln(conn, "who")
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		id, readErr := bufio.NewReader(conn).ReadString('\n')
		require.NoError(t, readErr)
		require.Equal(t, "backend-1", strings.TrimSpace(id))
	})

	// Neighbor discovery is ICMPv6 and crosses the load balancer's tables as
	// any other IPv6 packet of the bridge does. The backends have no traffic
	// with each other, so nothing but this exchange resolves the address.
	if fam.ipv6() {
		t.Run("NeighbourDiscoveryPasses", func(t *testing.T) {
			neighbour := func() string {
				return runCmd(t, "ip", "-n", b1.NS, "-6", "neigh", "show", "to", fam.backend2, "dev", b1.DataIf)
			}
			runCmd(t, "ip", "-n", b1.NS, "-6", "neigh", "flush", "dev", b1.DataIf)
			require.NotContains(t, neighbour(), b2.MAC, "the flushed neighbor is not known")

			conn, dialErr := nsDial(b1.NS, hostPort(fam.backend2, lbBackPort), 5*time.Second)
			require.NoError(t, dialErr, "connect to a neighbor that has to be resolved first")
			defer conn.Close()
			require.Contains(t, neighbour(), b2.MAC, "the solicitation was answered with the neighbor's MAC")
		})
	}

	// #718 hairpin: the client and the backend share a segment behind one
	// gateway port. Without source NAT the backend answers the client
	// directly from its own address and the handshake fails; with it the
	// backend sees the VIP and answers through the gateway.
	t.Run("HairpinThroughTheVIP", func(t *testing.T) {
		waitFor(ctx, t, "hairpin backend healthy", 200*time.Millisecond, 20*time.Second, func() bool {
			current, getErr := lbService.GetVIP("tcp", netip.AddrPortFrom(hairpinVIP.Address, hairpinVIP.Port))
			return getErr == nil && len(current.Backends) == 1 && current.Backends[0].Healthy
		})
		for i := 0; i < 3; i++ {
			conn, dialErr := nsDial(lbHairpinCNS, hostPort(fam.hairpinVIP, lbVIPPort), 5*time.Second)
			require.NoError(t, dialErr, "hairpin TCP handshake %d through the VIP", i)
			fmt.Fprintln(conn, "who")
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
			id, readErr := bufio.NewReader(conn).ReadString('\n')
			conn.Close()
			require.NoError(t, readErr, "hairpin exchange %d", i)
			require.Equal(t, "backend-hairpin", strings.TrimSpace(id))
			require.Equal(t, fam.hairpinVIP, srvHairpin.LastRemote(),
				"the hairpin backend must see the VIP as the client, so it answers through the gateway")
		}
	})

	// addSecondVIP installs one more VIP for one subtest.
	addSecondVIP := func(t *testing.T, vip loadbalancer.VIP) {
		t.Helper()
		require.NoError(t, lbService.AddVIP(ctx, vip), "add the second VIP")
		t.Cleanup(func() {
			removeCtx, removeCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer removeCancel()
			require.NoError(t, lbService.RemoveVIP(removeCtx, vip.Protocol, netip.AddrPortFrom(vip.Address, vip.Port)),
				"remove the second VIP")
		})
		second, getErr := lbService.GetVIP(vip.Protocol, netip.AddrPortFrom(vip.Address, vip.Port))
		require.NoError(t, getErr, "get the second VIP's status")
		require.Equal(t, status.CTZone, second.CTZone, "every VIP's connections are in one zone")
	}
	// ask sends one request on an open connection and returns the ID of the
	// backend that answered.
	ask := func(t *testing.T, conn net.Conn) string {
		t.Helper()
		_, writeErr := fmt.Fprintln(conn, "who")
		require.NoError(t, writeErr, "send a request to %s", conn.RemoteAddr())
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		// One request is outstanding, so the reader takes no byte of a
		// later answer.
		id, readErr := bufio.NewReader(conn).ReadString('\n')
		require.NoError(t, readErr, "read the answer of %s", conn.RemoteAddr())
		return strings.TrimSpace(id)
	}

	// Two services on one address share a zone, so the ports alone keep
	// their connections apart. The client uses one source port for both: the
	// two connections differ in nothing but the service's port and the
	// backend's.
	t.Run("TwoServicesOnOneAddress", func(t *testing.T) {
		const secondPort, secondBackPort = lbVIPPort + 1, lbBackPort + 1
		startLBBackend(t, lbBackend1N, hostPort(fam.backend1, secondBackPort), "second-service")
		addSecondVIP(t, loadbalancer.VIP{
			Address:  netip.MustParseAddr(fam.vip),
			Port:     secondPort,
			Protocol: "tcp",
			Backends: []loadbalancer.Backend{{Address: netip.MustParseAddr(fam.backend1), Port: secondBackPort}},
		})

		dialFrom := func(sourcePort, vipPort int) net.Conn {
			dialer := net.Dialer{
				Timeout:   5 * time.Second,
				LocalAddr: &net.TCPAddr{IP: net.ParseIP(fam.clientIP), Port: sourcePort},
				Control: func(_, _ string, raw syscall.RawConn) error {
					var optErr error
					if ctlErr := raw.Control(func(fd uintptr) {
						optErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
					}); ctlErr != nil {
						return ctlErr
					}
					return optErr
				},
			}
			conn, dialErr := dialer.Dial("tcp", net.JoinHostPort(fam.vip, strconv.Itoa(vipPort)))
			require.NoError(t, dialErr, "connect to port %d of the VIP", vipPort)
			return conn
		}
		first := dialFrom(0, lbVIPPort)
		defer first.Close()
		firstID := ask(t, first)
		require.Contains(t, []string{"backend-1", "backend-2"}, firstID)

		second := dialFrom(first.LocalAddr().(*net.TCPAddr).Port, secondPort)
		defer second.Close()
		for i := 0; i < 3; i++ {
			require.Equal(t, "second-service", ask(t, second), "exchange %d with the second service", i)
			require.Equal(t, firstID, ask(t, first), "exchange %d with the first service", i)
		}
	})

	// Two VIPs with hairpin clients: the zone no longer says which VIP a
	// connection is for, so each backend must still see its own VIP as the
	// client, on the first packet and on the later ones.
	t.Run("HairpinToEachOfTwoVIPs", func(t *testing.T) {
		const secondBackPort = lbBackPort + 1
		secondVIP := fam.hairpinVIP2
		srvSecond := startLBBackend(t, lbHairpinBNS, hostPort(fam.hairpinBackend, secondBackPort), "second-hairpin")
		for _, ns := range []string{lbHairpinCNS, lbHairpinBNS} {
			runCmd(t, "ip", "-n", ns, "neigh", "replace", secondVIP, "lladdr", lbVIPMAC, "dev", ns+"-i")
		}
		addSecondVIP(t, loadbalancer.VIP{
			Address:  netip.MustParseAddr(secondVIP),
			Port:     lbVIPPort,
			Protocol: "tcp",
			Backends: []loadbalancer.Backend{{Address: netip.MustParseAddr(fam.hairpinBackend), Port: secondBackPort}},
		})

		dial := func(address string) net.Conn {
			conn, dialErr := nsDial(lbHairpinCNS, hostPort(address, lbVIPPort), 5*time.Second)
			require.NoError(t, dialErr, "hairpin TCP handshake through %s", address)
			return conn
		}
		first := dial(fam.hairpinVIP)
		defer first.Close()
		second := dial(secondVIP)
		defer second.Close()
		for i := 0; i < 3; i++ {
			require.Equal(t, "backend-hairpin", ask(t, first), "exchange %d through the first VIP", i)
			require.Equal(t, "second-hairpin", ask(t, second), "exchange %d through the second VIP", i)
		}
		require.Equal(t, fam.hairpinVIP, srvHairpin.LastRemote(), "the first VIP's backend sees the first VIP")
		require.Equal(t, secondVIP, srvSecond.LastRemote(), "the second VIP's backend sees the second VIP")
	})

	t.Run("DistributionAcrossBackends", func(t *testing.T) {
		hits := map[string]int{}
		before := srv1.Served() + srv2.Served()
		for i := 0; i < 24; i++ {
			id, dialErr := dialVIPAndIdentify(t, fam, 5*time.Second)
			require.NoError(t, dialErr, "VIP connection %d", i)
			hits[id]++
		}
		require.Greater(t, hits["backend-1"], 0, "backend-1 must receive connections: %v", hits)
		require.Greater(t, hits["backend-2"], 0, "backend-2 must receive connections: %v", hits)
		require.Equal(t, 24, srv1.Served()+srv2.Served()-before, "every connection lands on a real backend")
	})

	t.Run("PerConnectionStickiness", func(t *testing.T) {
		conn, dialErr := dialVIP(fam, 5*time.Second)
		require.NoError(t, dialErr, "VIP connection")
		defer conn.Close()

		reader := bufio.NewReader(conn)
		var first string
		for i := 0; i < 5; i++ {
			fmt.Fprintln(conn, "who")
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
			id, readErr := reader.ReadString('\n')
			require.NoError(t, readErr, "read %d", i)
			id = strings.TrimSpace(id)
			if first == "" {
				first = id
				continue
			}
			require.Equal(t, first, id, "connection must stay on one backend")
		}
	})

	t.Run("ProberRebuildsGroupOnBackendFailure", func(t *testing.T) {
		srv1.Stop()

		waitFor(ctx, t, "backend-1 marked unhealthy", 200*time.Millisecond, 20*time.Second, func() bool {
			current, getErr := lbService.GetVIP("tcp", target)
			if getErr != nil {
				return false
			}
			healthy := 0
			for _, backend := range current.Backends {
				if backend.Healthy {
					healthy++
				}
			}
			return healthy == 1
		})
		// The rebuilt group is installed, but the kernel still caches the
		// megaflows that selected backend-1 until they are purged; an
		// OpenFlow barrier does not wait for that.
		settleDatapath(t)

		for i := 0; i < 8; i++ {
			id, dialErr := dialVIPAndIdentify(t, fam, 5*time.Second)
			require.NoError(t, dialErr, "VIP connection %d after failover", i)
			require.Equal(t, "backend-2", id, "all new connections must land on the survivor")
		}
	})

	t.Run("ZeroBackendsFailClosed", func(t *testing.T) {
		srv2.Stop()

		waitFor(ctx, t, "all backends unhealthy", 200*time.Millisecond, 20*time.Second, func() bool {
			current, getErr := lbService.GetVIP("tcp", target)
			if getErr != nil {
				return false
			}
			for _, backend := range current.Backends {
				if backend.Healthy {
					return false
				}
			}
			return true
		})
		// As above: drop the cached megaflows that still select backend-2.
		settleDatapath(t)

		_, dialErr := dialVIPAndIdentify(t, fam, 2*time.Second)
		require.Error(t, dialErr, "new connections must fail with zero healthy backends")
	})
}
