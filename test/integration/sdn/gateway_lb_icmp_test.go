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
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ct"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/loadbalancer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers/boundedexec"
)

// The gateway's segment, lbSubnet, has two backends on it and two routers:
//
//	client -- router 1 --+-- gateway bridge --+-- backend 1, backend 2
//	                     |                    +-- router 2 -- far backend
//	  hairpin segment ---+                    +-- the host -- host backend
//
// Router 1's link to the client and the links of router 2 and of the host to
// their backends carry packets of icmpSmallMTU bytes at most.
const (
	icmpBridge = "tp-lbicmp"

	icmpClientRouterNS = "tplb-r1"
	icmpClientRouterIP = "198.18.40.3"
	icmpFarRouterNS    = "tplb-r2"
	icmpFarRouterIP    = "198.18.40.4"

	icmpClientNS  = "tplb-ic"
	icmpClientNet = "198.18.43.0/24"
	icmpClientGW  = "198.18.43.1"
	icmpClientIP  = "198.18.43.2"

	icmpFarNS  = "tplb-if"
	icmpFarNet = "198.18.44.0/24"
	icmpFarGW  = "198.18.44.1"
	icmpFarIP  = "198.18.44.2"

	icmpHostBackNS = "tplb-ih"
	icmpHostBackGW = "198.18.45.1"
	icmpHostBackIP = "198.18.45.2"

	// The client learns a path's MTU for each address, so each upload has
	// an address of its own.
	icmpFarVIP  = "198.18.40.110"
	icmpHostVIP = "198.18.40.111"

	icmpSmallMTU = 1280

	icmpSecondPort = lbVIPPort + 1
	icmpUDPPort    = lbVIPPort + 2
	icmpNoService  = lbVIPPort + 100
	icmpClosedPort = 7

	icmpTransferSize = 256 * 1024
	icmpWait         = 10 * time.Second
)

// icmpFamily is the address family of the test's network. The load balancer
// translates ICMP errors for IPv4.
var icmpFamily = lbFamilies[0]

// icmpTestTypes are the errors the test sends itself: one of each type the
// load balancer translates, none of which ends a TCP connection.
var icmpTestTypes = []struct {
	name           string
	icmpType, code uint8
}{
	{"destination unreachable", icmpUnreachable, icmpHostUnreachable},
	{"time exceeded", icmpTimeExceeded, 0},
	{"parameter problem", icmpParameterError, 0},
}

// icmpBackend is a TCP server with a line protocol: "who" answers its ID,
// "get" sends icmpTransferSize bytes, and "put" takes as many and answers
// "ok".
type icmpBackend struct {
	id       string
	listener net.Listener
	wg       sync.WaitGroup

	mu     sync.Mutex
	conns  map[net.Conn]bool
	remote netip.AddrPort
}

func startICMPBackend(t *testing.T, ns, ip string, port int, id string) *icmpBackend {
	t.Helper()
	listener, err := nsListen(ns, fmt.Sprintf("%s:%d", ip, port))
	require.NoError(t, err, "listen in %s", ns)
	srv := &icmpBackend{id: id, listener: listener, conns: map[net.Conn]bool{}}
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			srv.mu.Lock()
			srv.conns[conn] = true
			srv.mu.Unlock()
			srv.wg.Add(1)
			go func() {
				defer srv.wg.Done()
				srv.serve(conn)
			}()
		}
	}()
	t.Cleanup(srv.stop)
	return srv
}

// stop closes the listener and every connection and waits for them.
func (b *icmpBackend) stop() {
	b.listener.Close()
	b.mu.Lock()
	for conn := range b.conns {
		conn.Close()
	}
	b.mu.Unlock()
	b.wg.Wait()
}

func (b *icmpBackend) serve(conn net.Conn) {
	defer func() {
		conn.Close()
		b.mu.Lock()
		delete(b.conns, conn)
		b.mu.Unlock()
	}()
	reader := bufio.NewReader(conn)
	for {
		request, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		switch strings.TrimSpace(request) {
		case "who":
			b.mu.Lock()
			b.remote = conn.RemoteAddr().(*net.TCPAddr).AddrPort()
			b.mu.Unlock()
			_, err = fmt.Fprintln(conn, b.id)
		case "get":
			_, err = conn.Write(make([]byte, icmpTransferSize))
		case "put":
			if _, err = io.CopyN(io.Discard, reader, icmpTransferSize); err == nil {
				_, err = fmt.Fprintln(conn, "ok")
			}
		}
		if err != nil {
			return
		}
	}
}

// lastRemote is the client of the last "who", as the backend sees it.
func (b *icmpBackend) lastRemote() netip.AddrPort {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.remote
}

// icmpLab is the network of the test.
type icmpLab struct {
	bridge string
	nextID uint16

	service *loadbalancer.Service

	// zones are the two conntrack zones of the load balancer: the one of
	// the connections and the one of their hairpin half.
	zones []uint16

	hairpinBackend *icmpBackend
}

// id returns an identification no other packet of the test quotes.
func (l *icmpLab) id() uint16 {
	l.nextID++
	return l.nextID
}

func addrPort(ip string, port int) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(ip), uint16(port))
}

// setupICMPLab builds the network and starts the load balancer.
func setupICMPLab(ctx context.Context, t *testing.T) *icmpLab {
	t.Helper()
	bridge := setupTestBridge(t, icmpBridge)
	client := newOVSDBClient(t)
	lab := &icmpLab{bridge: bridge.name, nextID: 100}

	setupLBHostPort(t, bridge.name, icmpFamily)
	const hostIf = "tplb-host"
	b1 := createNSEndpoint(t, bridge.name, lbBackend1N, lbBackend1+"/24", 0)
	b2 := createNSEndpoint(t, bridge.name, lbBackend2N, lbBackend2+"/24", 0)
	r1 := createNSEndpoint(t, bridge.name, icmpClientRouterNS, icmpClientRouterIP+"/24", 0)
	r2 := createNSEndpoint(t, bridge.name, icmpFarRouterNS, icmpFarRouterIP+"/24", 0)
	segmentPort, hairpinClient, hairpinBackend := setupHairpinSegment(t, bridge.name, icmpFamily)

	attachBehindRouter(t, icmpClientRouterNS, icmpClientNS, icmpClientGW, icmpClientIP, icmpSmallMTU)
	attachBehindRouter(t, icmpFarRouterNS, icmpFarNS, icmpFarGW, icmpFarIP, icmpSmallMTU)
	attachBehindRouter(t, "", icmpHostBackNS, icmpHostBackGW, icmpHostBackIP, icmpSmallMTU)

	runCmd(t, "ip", "route", "add", icmpFamily.hairpinNet, "dev", hostIf)
	runCmd(t, "ip", "route", "add", icmpFarNet, "via", icmpFarRouterIP, "dev", hostIf)
	for _, ns := range []string{"", lbBackend1N, lbBackend2N, icmpFarRouterNS} {
		ipIn(t, ns, "route", "add", icmpClientNet, "via", icmpClientRouterIP)
	}
	for _, vip := range []string{lbVIPAddr, icmpFarVIP, icmpHostVIP} {
		ipIn(t, icmpClientRouterNS, "neigh", "replace", vip, "lladdr", lbVIPMAC, "dev", r1.DataIf)
	}

	startICMPBackend(t, lbBackend1N, lbBackend1, lbBackPort, "backend-1")
	startICMPBackend(t, lbBackend2N, lbBackend2, lbBackPort, "backend-2")
	startICMPBackend(t, icmpFarNS, icmpFarIP, lbBackPort, "backend-far")
	startICMPBackend(t, icmpHostBackNS, icmpHostBackIP, lbBackPort, "backend-host")
	lab.hairpinBackend = startICMPBackend(t, lbHairpinBNS, icmpFamily.hairpinBackend, lbBackPort, "backend-hairpin")

	controller, err := policy.NewOVSFlowController(client)
	require.NoError(t, err, "create flow controller")
	allocator := ct.NewZoneAllocator(nil)
	service, err := loadbalancer.New(loadbalancer.Deps{
		Controller: controller,
		OVS:        client,
		Groups:     client,
		Conntrack:  loadbalancer.NewKernelConntrack(),
		Config: loadbalancer.Config{
			Bridge:              bridge.name,
			HealthCheckInterval: 300 * time.Millisecond,
			HealthCheckTimeout:  150 * time.Millisecond,
			Rise:                1,
			Fall:                3,
			HairpinPrefixes:     []netip.Prefix{netip.MustParsePrefix(icmpFamily.hairpinNet)},
		},
		Allocator: allocator,
	})
	require.NoError(t, err, "create load balancer service")
	require.NoError(t, service.Start(ctx), "start load balancer service")
	lab.service = service
	for name, zone := range allocator.Snapshot() {
		if strings.HasPrefix(name, loadbalancer.AllocatorOwnerLB+"/") {
			lab.zones = append(lab.zones, zone)
		}
	}
	require.Len(t, lab.zones, 2, "the load balancer's conntrack zones")
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if stopErr := service.Stop(stopCtx); stopErr != nil {
			t.Errorf("load balancer stop: %v", stopErr)
		}
	})
	dumpBridgeOnFailure(t, bridge.name)
	t.Cleanup(func() {
		if t.Failed() {
			out, dumpErr := boundedexec.Command("ovs-appctl", "dpctl/dump-conntrack").CombinedOutput()
			t.Logf("conntrack (err=%v):\n%s", dumpErr, out)
		}
	})

	hostMAC := strings.TrimSpace(runCmd(t, "cat", "/sys/class/net/"+hostIf+"/address"))
	installLBHarnessFlows(t, client, bridge.name, icmpFamily, map[string]*nsEndpoint{
		lbBackend1:     b1,
		lbBackend2:     b2,
		icmpFarIP:      r2,
		icmpHostBackIP: {MAC: hostMAC, OFPort: lookupOFPort(t, hostIf)},
	}, segmentPort, hairpinClient, hairpinBackend)

	for _, vip := range []struct {
		address  string
		port     int
		protocol string
		backend  string
	}{
		{lbVIPAddr, lbVIPPort, loadbalancer.ProtocolTCP, lbBackend1},
		{lbVIPAddr, icmpSecondPort, loadbalancer.ProtocolTCP, lbBackend2},
		{lbVIPAddr, icmpUDPPort, loadbalancer.ProtocolUDP, lbBackend1},
		{icmpFarVIP, lbVIPPort, loadbalancer.ProtocolTCP, icmpFarIP},
		{icmpHostVIP, lbVIPPort, loadbalancer.ProtocolTCP, icmpHostBackIP},
		{icmpFamily.hairpinVIP, lbVIPPort, loadbalancer.ProtocolTCP, icmpFamily.hairpinBackend},
	} {
		target := addrPort(vip.address, vip.port)
		require.NoError(t, service.AddVIP(ctx, loadbalancer.VIP{
			Address:  target.Addr(),
			Port:     target.Port(),
			Protocol: vip.protocol,
			Backends: []loadbalancer.Backend{{Address: netip.MustParseAddr(vip.backend), Port: lbBackPort}},
		}), "add VIP %s/%s", vip.protocol, target)
		waitFor(ctx, t, fmt.Sprintf("backend of %s/%s healthy", vip.protocol, target), 100*time.Millisecond, 20*time.Second, func() bool {
			status, getErr := service.GetVIP(vip.protocol, target)
			return getErr == nil && len(status.Backends) == 1 && status.Backends[0].Healthy
		})
	}
	return lab
}

// dial opens a TCP connection from the namespace; sourcePort 0 is any.
func (l *icmpLab) dial(t *testing.T, ns string, sourcePort int, to netip.AddrPort) net.Conn {
	t.Helper()
	dialer := net.Dialer{
		Timeout:   icmpWait,
		LocalAddr: &net.TCPAddr{Port: sourcePort},
		// Two connections from one port need it.
		Control: func(_, _ string, raw syscall.RawConn) error {
			var optErr error
			if err := raw.Control(func(fd uintptr) {
				optErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}); err != nil {
				return err
			}
			return optErr
		},
	}
	var conn net.Conn
	require.NoError(t, inNetns(ns, func() error {
		var err error
		conn, err = dialer.Dial("tcp4", to.String())
		return err
	}), "connect from %s to %s", ns, to)
	t.Cleanup(func() { conn.Close() })
	return conn
}

// ask requires that the backend with the given ID answers on conn.
func (l *icmpLab) ask(t *testing.T, conn net.Conn, id string) {
	t.Helper()
	require.NoError(t, conn.SetDeadline(time.Now().Add(icmpWait)))
	_, err := fmt.Fprintln(conn, "who")
	require.NoError(t, err, "send a request to %s", conn.RemoteAddr())
	answer, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err, "read the answer of %s", conn.RemoteAddr())
	require.Equal(t, id, strings.TrimSpace(answer))
}

// upload sends icmpTransferSize bytes and waits until the backend has them.
func (l *icmpLab) upload(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.SetDeadline(time.Now().Add(icmpWait)))
	_, err := conn.Write(append([]byte("put\n"), make([]byte, icmpTransferSize)...))
	require.NoError(t, err, "upload to %s", conn.RemoteAddr())
	answer, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err, "wait until %s has the upload", conn.RemoteAddr())
	require.Equal(t, "ok", strings.TrimSpace(answer))
}

// requireLearnedMTU requires that the namespace learned the small link's MTU
// for an address, which only an ICMP error can have told it.
func (l *icmpLab) requireLearnedMTU(t *testing.T, ns, address string) {
	t.Helper()
	require.Contains(t, ipIn(t, ns, "route", "get", address), fmt.Sprintf("mtu %d", icmpSmallMTU),
		"path MTU from %s to %s", ns, address)
}

// localPort returns the connection's own address and port.
func localPort(conn net.Conn) netip.AddrPort {
	addr := conn.LocalAddr().(*net.TCPAddr).AddrPort()
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

// entries returns the conntrack entries of the load balancer's two zones.
func (l *icmpLab) entries(t *testing.T) []conntrackEntry {
	t.Helper()
	entries, err := zoneEntries(runCmd(t, "ovs-appctl", "dpctl/dump-conntrack"), l.zones)
	require.NoError(t, err)
	return entries
}

// snapshot returns what an error must leave as it is: every ICMP entry of the
// load balancer's two zones, whatever its addresses, and the entries of the
// client's connections from its given port. Those connections are open, and
// so must their entries be.
func (l *icmpLab) snapshot(t *testing.T, client netip.AddrPort) []string {
	t.Helper()
	entries := icmpAndClientEntries(l.entries(t), client)
	var identities []string
	for _, entry := range entries {
		if !entry.isICMP() {
			require.Equal(t, "ESTABLISHED", entry.State, "state of %s", entry.identity())
		}
		identities = append(identities, entry.identity())
	}
	return identities
}

// icmpAndClientEntries keeps every ICMP entry and the entries whose original
// source is the client's address and port.
func icmpAndClientEntries(entries []conntrackEntry, client netip.AddrPort) []conntrackEntry {
	var kept []conntrackEntry
	for _, entry := range entries {
		if entry.isICMP() || hasField(entry.Orig, "src="+client.Addr().String()) &&
			hasField(entry.Orig, fmt.Sprintf("sport=%d", client.Port())) {
			kept = append(kept, entry)
		}
	}
	return kept
}

// connectionEntries keeps the entries of the connections the load balancer
// sent from vip to backend: the one of the connection zone, and its hairpin
// half, whose request goes to the backend and whose answer goes to the VIP.
func connectionEntries(entries []conntrackEntry, vip, backend netip.AddrPort) []conntrackEntry {
	to := func(entry conntrackEntry, end netip.AddrPort) bool {
		return hasField(entry.Orig, "dst="+end.Addr().String()) && hasField(entry.Orig, fmt.Sprintf("dport=%d", end.Port()))
	}
	var kept []conntrackEntry
	for _, entry := range entries {
		if !hasField(entry.Reply, "src="+backend.Addr().String()) || !hasField(entry.Reply, fmt.Sprintf("sport=%d", backend.Port())) {
			continue
		}
		if to(entry, vip) || to(entry, backend) && hasField(entry.Reply, "dst="+vip.Addr().String()) {
			kept = append(kept, entry)
		}
	}
	return kept
}

// identities returns the identity of each entry.
func identities(entries []conntrackEntry) []string {
	var ids []string
	for _, entry := range entries {
		ids = append(ids, entry.identity())
	}
	return ids
}

// TestConnectionEntries shows which entries the removal subtests look for.
func TestConnectionEntries(t *testing.T) {
	const (
		direct = "tcp,orig=(src=198.18.43.2,dst=198.18.40.100,sport=40000,dport=8080)," +
			"reply=(src=198.18.40.11,dst=198.18.43.2,sport=9001,dport=40000),zone=7"
		hairpinHalf = "tcp,orig=(src=198.18.40.12,dst=198.18.40.11,sport=40000,dport=9001)," +
			"reply=(src=198.18.40.11,dst=198.18.40.100,sport=9001,dport=40000),zone=8"
	)
	vip, backend := addrPort("198.18.40.100", 8080), addrPort("198.18.40.11", 9001)
	entries, err := zoneEntries(direct+"\n"+hairpinHalf+"\n", []uint16{7, 8})
	require.NoError(t, err)

	require.Equal(t, identities(entries), identities(connectionEntries(entries, vip, backend)), "both halves")
	require.Empty(t, connectionEntries(entries, vip, addrPort("198.18.40.11", 9002)), "another port of the backend")
	require.Empty(t, connectionEntries(entries, vip, addrPort("198.18.40.1", 9001)), "another backend")
	require.Empty(t, connectionEntries(entries, addrPort("198.18.40.10", 8080), backend), "another VIP address")
	require.Len(t, connectionEntries(entries, addrPort("198.18.40.100", 8081), backend), 1,
		"the hairpin half names no port of the VIP")
}

// quiet stops the keepalives of conn, so that nothing but the test sends a
// packet of it.
func quiet(t *testing.T, conn net.Conn) net.Conn {
	t.Helper()
	require.NoError(t, conn.(*net.TCPConn).SetKeepAlive(false))
	return conn
}

// TestICMPAndClientEntries shows that the snapshot would see an entry that an
// error created, between any two addresses and in either zone, and that only
// what moves with a connection's packets is left out of the comparison.
func TestICMPAndClientEntries(t *testing.T) {
	const (
		first = "tcp,orig=(src=198.18.43.2,dst=198.18.40.100,sport=40000,dport=8080)," +
			"reply=(src=198.18.40.11,dst=198.18.43.2,sport=9001,dport=40000),zone=7,protoinfo=(state=ESTABLISHED)"
		firstLater = "tcp,orig=(src=198.18.43.2,dst=198.18.40.100,sport=40000,dport=8080,packets=9,bytes=900)," +
			"reply=(src=198.18.40.11,dst=198.18.43.2,sport=9001,dport=40000,packets=8,bytes=800),zone=7," +
			"status=SEEN_REPLY|ASSURED|CONFIRMED,timeout=431999,protoinfo=(state=CLOSE_WAIT)"
		otherPort = "tcp,orig=(src=198.18.43.2,dst=198.18.40.100,sport=4000,dport=8080)," +
			"reply=(src=198.18.40.11,dst=198.18.43.2,sport=9001,dport=4000),zone=7,protoinfo=(state=TIME_WAIT)"
		routerToVIP = "icmp,orig=(src=198.18.40.3,dst=198.18.40.100,id=0,type=3,code=1)," +
			"reply=(src=198.18.40.100,dst=198.18.40.3,id=0,type=0,code=0),zone=7"
		routerToBackend = "icmp,orig=(src=198.18.40.3,dst=198.18.40.11,id=0,type=11,code=0)," +
			"reply=(src=198.18.40.11,dst=198.18.40.3,id=0,type=0,code=0),zone=8"
		elsewhere = "icmp,orig=(src=198.18.40.3,dst=198.18.40.100,id=1,type=8,code=0)," +
			"reply=(src=198.18.40.100,dst=198.18.40.3,id=1,type=0,code=0),zone=70"
		noZone = "udp,orig=(src=198.18.43.2,dst=198.18.40.1,sport=40000,dport=53)," +
			"reply=(src=198.18.40.1,dst=198.18.43.2,sport=53,dport=40000)"
	)
	client := addrPort(icmpClientIP, 40000)
	kept := func(t *testing.T, lines ...string) []string {
		t.Helper()
		entries, err := zoneEntries(strings.Join(lines, "\n")+"\n", []uint16{7, 8})
		require.NoError(t, err)
		var identities []string
		for _, entry := range icmpAndClientEntries(entries, client) {
			identities = append(identities, entry.identity())
		}
		return identities
	}

	before := kept(t, first, otherPort, elsewhere, noZone)
	require.Len(t, before, 1, "only the client's connection is the test's")
	require.Equal(t, before, kept(t, firstLater), "the same entry, later")

	for name, created := range map[string]string{
		"between the router and the VIP":     routerToVIP,
		"between the router and the backend": routerToBackend,
	} {
		after := kept(t, first, otherPort, elsewhere, noZone, created)
		require.Len(t, after, 2, "an ICMP entry %s", name)
		require.Subset(t, after, before, "an ICMP entry %s", name)
	}

	for name, changed := range map[string]string{
		"backend": strings.Replace(first, "src=198.18.40.11", "src=198.18.40.12", 1),
		"zone":    strings.Replace(first, "zone=7", "zone=8", 1),
		"mark":    strings.Replace(first, "zone=7", "zone=7,mark=1", 1),
	} {
		require.NotEqual(t, before, kept(t, changed), "the entry has another %s", name)
	}

	for name, line := range map[string]string{
		"an unknown field": first + ",surprise=1",
		"no reply tuple":   "icmp,orig=(src=198.18.40.3,dst=198.18.40.100,id=0,type=3,code=1),zone=7",
		"a wrong zone":     strings.Replace(first, "zone=7", "zone=x", 1),
	} {
		_, err := zoneEntries(line, []uint16{7})
		require.Error(t, err, "%s", name)
	}
}

// icmpFlowUse sums, over the load balancer's ICMP flows, the packets that
// were looked up in a conntrack zone and those that were dropped.
func (l *icmpLab) icmpFlowUse(t *testing.T) (lookups, drops int) {
	t.Helper()
	// The switch adds a cached flow's packets to its rules in a
	// revalidator pass.
	runCmd(t, "ovs-appctl", "revalidator/wait")
	matched := 0
	for _, line := range strings.Split(runCmd(t, "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", l.bridge), "\n") {
		match, actions, found := strings.Cut(line, "actions=")
		if !found || !strings.Contains(match, "icmp") {
			continue
		}
		matched++
		_, counter, found := strings.Cut(match, "n_packets=")
		require.True(t, found, "flow without a counter: %s", line)
		var packets int
		_, err := fmt.Sscanf(counter, "%d", &packets)
		require.NoError(t, err, "counter of flow %s", line)
		lookups += packets * strings.Count(actions, "ct(")
		if strings.HasPrefix(actions, "drop") {
			drops += packets
		}
	}
	require.NotZero(t, matched, "the bridge has no ICMP flow")
	return lookups, drops
}

// requireICMPFlowUse waits until the ICMP flows were used as often as given
// since before, and requires that it is no more.
func (l *icmpLab) requireICMPFlowUse(ctx context.Context, t *testing.T, lookupsBefore, dropsBefore, lookups, drops int) {
	t.Helper()
	var gotLookups, gotDrops int
	waitFor(ctx, t, fmt.Sprintf("%d lookups and %d drops", lookups, drops), 100*time.Millisecond, icmpWait, func() bool {
		gotLookups, gotDrops = l.icmpFlowUse(t)
		return gotLookups-lookupsBefore >= lookups && gotDrops-dropsBefore >= drops
	})
	require.Equal(t, lookups, gotLookups-lookupsBefore, "conntrack lookups")
	require.Equal(t, drops, gotDrops-dropsBefore, "dropped errors")
}

// requireHairpinErrors connects from a namespace of the hairpin segment to
// the hairpin VIP and requires that each end receives the other's errors with
// its own connection quoted, and nothing else.
func (l *icmpLab) requireHairpinErrors(t *testing.T, clientNS, clientIP string) {
	t.Helper()
	hairpinVIP := addrPort(icmpFamily.hairpinVIP, lbVIPPort)
	backendAddr := addrPort(icmpFamily.hairpinBackend, lbBackPort)
	hairpin := l.dial(t, clientNS, 0, hairpinVIP)
	l.ask(t, hairpin, "backend-hairpin")
	clientAddr := localPort(hairpin)
	require.Equal(t, netip.MustParseAddr(clientIP), clientAddr.Addr(), "the client's address")
	asSeen := l.hairpinBackend.lastRemote()
	require.Equal(t, hairpinVIP.Addr(), asSeen.Addr().Unmap(), "the backend sees the VIP as the client")
	asSeen = netip.AddrPortFrom(asSeen.Addr().Unmap(), asSeen.Port())

	// A socket gets every error of its namespace, so the two ends share one
	// when they share the namespace.
	backendICMP := openICMP(t, lbHairpinBNS)
	clientICMP := backendICMP
	if clientNS != lbHairpinBNS {
		clientICMP = openICMP(t, clientNS)
	}
	for _, tc := range icmpTestTypes {
		id := l.id()
		clientICMP.sendError(t, hairpinVIP.Addr(), tc.icmpType, tc.code,
			quotedPacket{ID: id, Proto: syscall.IPPROTO_TCP, Src: hairpinVIP, Dst: clientAddr})
		require.Equal(t, []icmpError{{
			From: hairpinVIP.Addr(), Type: tc.icmpType, Code: tc.code,
			Quoted: quotedPacket{ID: id, Proto: syscall.IPPROTO_TCP, Src: backendAddr, Dst: asSeen},
		}}, backendICMP.errorsUntil(t, id, icmpWait), "%s from the client", tc.name)

		id = l.id()
		backendICMP.sendError(t, hairpinVIP.Addr(), tc.icmpType, tc.code,
			quotedPacket{ID: id, Proto: syscall.IPPROTO_TCP, Src: asSeen, Dst: backendAddr})
		require.Equal(t, []icmpError{{
			From: hairpinVIP.Addr(), Type: tc.icmpType, Code: tc.code,
			Quoted: quotedPacket{ID: id, Proto: syscall.IPPROTO_TCP, Src: clientAddr, Dst: hairpinVIP},
		}}, clientICMP.errorsUntil(t, id, icmpWait), "%s from the backend", tc.name)
	}
	l.ask(t, hairpin, "backend-hairpin")
}

// TestLoadBalancerICMP drives ICMP errors about load-balanced connections
// through the datapath: the ones routers with a small link send, and ones the
// test makes itself to see exactly what each end receives.
func TestLoadBalancerICMP(t *testing.T) {
	requireOVSRunning(t)
	t.Run("ipv4", testLoadBalancerICMPv4)
}

func testLoadBalancerICMPv4(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	lab := setupICMPLab(ctx, t)

	vip := addrPort(lbVIPAddr, lbVIPPort)
	backend1 := addrPort(lbBackend1, lbBackPort)
	routerIP := netip.MustParseAddr(icmpClientRouterIP)
	clientIP := netip.MustParseAddr(icmpClientIP)

	// Before the load balancer translated errors, each transfer stopped at
	// its first full-size packet.
	t.Run("LargeDownloadThroughASmallerMTU", func(t *testing.T) {
		conn := lab.dial(t, icmpClientNS, 0, vip)
		require.NoError(t, conn.SetDeadline(time.Now().Add(icmpWait)))
		_, err := fmt.Fprintln(conn, "get")
		require.NoError(t, err)
		n, err := io.CopyN(io.Discard, conn, icmpTransferSize)
		require.NoError(t, err, "download stopped after %d bytes", n)
		lab.requireLearnedMTU(t, lbBackend1N, icmpClientIP)
	})

	t.Run("LargeUploadThroughASmallerMTU", func(t *testing.T) {
		for _, tc := range []struct{ name, vip string }{
			{"BehindARouter", icmpFarVIP},
			{"BehindTheHost", icmpHostVIP},
		} {
			t.Run(tc.name, func(t *testing.T) {
				lab.upload(t, lab.dial(t, icmpClientNS, 0, addrPort(tc.vip, lbVIPPort)))
				lab.requireLearnedMTU(t, icmpClientNS, tc.vip)
			})
		}
	})

	conn := lab.dial(t, icmpClientNS, 0, vip)
	lab.ask(t, conn, "backend-1")
	client := localPort(conn)

	// What each end of conn sent and received, as an error quotes it.
	replyAtClient := func(id uint16) quotedPacket {
		return quotedPacket{ID: id, Proto: syscall.IPPROTO_TCP, Src: vip, Dst: client}
	}
	requestAtBackend := func(id uint16) quotedPacket {
		return quotedPacket{ID: id, Proto: syscall.IPPROTO_TCP, Src: client, Dst: backend1}
	}

	t.Run("BackendSeesItsOwnConnectionQuoted", func(t *testing.T) {
		router, backend := openICMP(t, icmpClientRouterNS), openICMP(t, lbBackend1N)
		for _, tc := range icmpTestTypes {
			id := lab.id()
			router.sendError(t, vip.Addr(), tc.icmpType, tc.code, replyAtClient(id))
			require.Equal(t, []icmpError{{
				From: routerIP, Type: tc.icmpType, Code: tc.code,
				Quoted: quotedPacket{ID: id, Proto: syscall.IPPROTO_TCP, Src: backend1, Dst: client},
			}}, backend.errorsUntil(t, id, icmpWait), tc.name)
		}
		lab.ask(t, conn, "backend-1")
	})

	t.Run("ClientSeesItsOwnConnectionQuoted", func(t *testing.T) {
		receiver := openICMP(t, icmpClientNS)
		// The backend itself, and a router on its side.
		for _, ns := range []string{lbBackend1N, icmpFarRouterNS} {
			sender := openICMP(t, ns)
			for _, tc := range icmpTestTypes {
				id := lab.id()
				sender.sendError(t, clientIP, tc.icmpType, tc.code, requestAtBackend(id))
				require.Equal(t, []icmpError{{
					From: vip.Addr(), Type: tc.icmpType, Code: tc.code,
					Quoted: quotedPacket{ID: id, Proto: syscall.IPPROTO_TCP, Src: client, Dst: vip},
				}}, receiver.errorsUntil(t, id, icmpWait), "%s from %s", tc.name, ns)
			}
		}
		lab.ask(t, conn, "backend-1")
	})

	// Nothing listens on the backend's UDP port, so its kernel answers with
	// port unreachable. The client's kernel gives that to the socket only if
	// it quotes the socket's own connection.
	t.Run("UDPPortUnreachableReachesTheClient", func(t *testing.T) {
		var udp net.Conn
		require.NoError(t, inNetns(icmpClientNS, func() error {
			var err error
			udp, err = net.Dial("udp4", addrPort(lbVIPAddr, icmpUDPPort).String())
			return err
		}))
		defer udp.Close()
		_, err := udp.Write([]byte("anyone there"))
		require.NoError(t, err)
		require.NoError(t, udp.SetReadDeadline(time.Now().Add(icmpWait)))
		_, err = udp.Read(make([]byte, 1))
		require.ErrorIs(t, err, syscall.ECONNREFUSED)
	})

	// The client and the backend are on one segment behind one gateway port.
	t.Run("HairpinConnection", func(t *testing.T) {
		lab.requireHairpinErrors(t, lbHairpinCNS, icmpFamily.hairpinClient)
	})

	// The backend dials the VIP that is balanced to itself: the client and
	// the backend have one address, and only the ports tell them apart.
	t.Run("BackendReachesItselfThroughTheVIP", func(t *testing.T) {
		lab.requireHairpinErrors(t, lbHairpinBNS, icmpFamily.hairpinBackend)
	})

	// Two services on one address: the client uses one source port for both,
	// so only the quoted service port tells the connections apart.
	second := addrPort(lbVIPAddr, icmpSecondPort)
	secondConn := lab.dial(t, icmpClientNS, int(client.Port()), second)
	lab.ask(t, secondConn, "backend-2")
	replyOfSecond := func(id uint16) quotedPacket {
		return quotedPacket{ID: id, Proto: syscall.IPPROTO_TCP, Src: second, Dst: client}
	}

	// quotedIDs lists which errors arrived.
	quotedIDs := func(received []icmpError) []uint16 {
		var ids []uint16
		for _, e := range received {
			ids = append(ids, e.Quoted.ID)
		}
		return ids
	}

	t.Run("TwoServicesOnOneAddress", func(t *testing.T) {
		router := openICMP(t, icmpClientRouterNS)
		firstICMP, secondICMP := openICMP(t, lbBackend1N), openICMP(t, lbBackend2N)
		for round := range 2 {
			first, other := lab.id(), lab.id()
			router.sendError(t, vip.Addr(), icmpTimeExceeded, 0, replyAtClient(first))
			atFirst := firstICMP.errorsUntil(t, first, icmpWait)
			require.Equal(t, []uint16{first}, quotedIDs(atFirst), "round %d: errors at the first service's backend", round)
			require.Equal(t, backend1, atFirst[0].Quoted.Src)

			router.sendError(t, vip.Addr(), icmpTimeExceeded, 0, replyOfSecond(other))
			atSecond := secondICMP.errorsUntil(t, other, icmpWait)
			require.Equal(t, []uint16{other}, quotedIDs(atSecond), "round %d: errors at the second service's backend", round)
			require.Equal(t, addrPort(lbBackend2, lbBackPort), atSecond[0].Quoted.Src)
		}
	})

	// Once the switch has dropped the unknown errors, each backend gets one
	// about its own connection: what arrives before that is all there was.
	t.Run("UnknownConnectionReachesNoBackend", func(t *testing.T) {
		router := openICMP(t, icmpClientRouterNS)
		firstICMP, secondICMP := openICMP(t, lbBackend1N), openICMP(t, lbBackend2N)
		lookupsBefore, dropsBefore := lab.icmpFlowUse(t)

		noConnection := replyAtClient(lab.id())
		noConnection.Dst = netip.AddrPortFrom(clientIP, 1)
		noService := replyAtClient(lab.id())
		noService.Src = addrPort(lbVIPAddr, icmpNoService)
		router.sendError(t, vip.Addr(), icmpUnreachable, icmpHostUnreachable, noConnection)
		router.sendError(t, vip.Addr(), icmpUnreachable, icmpHostUnreachable, noService)
		lab.requireICMPFlowUse(ctx, t, lookupsBefore, dropsBefore, 2*2, 2)

		firstLast, otherLast := lab.id(), lab.id()
		router.sendError(t, vip.Addr(), icmpUnreachable, icmpHostUnreachable, replyAtClient(firstLast))
		router.sendError(t, vip.Addr(), icmpUnreachable, icmpHostUnreachable, replyOfSecond(otherLast))

		require.Equal(t, []uint16{firstLast}, quotedIDs(firstICMP.errorsUntil(t, firstLast, icmpWait)))
		require.Equal(t, []uint16{otherLast}, quotedIDs(secondICMP.errorsUntil(t, otherLast, icmpWait)))
	})

	t.Run("ConnectionsAreUnchangedByErrors", func(t *testing.T) {
		router, backend, receiver := openICMP(t, icmpClientRouterNS), openICMP(t, lbBackend1N), openICMP(t, icmpClientNS)
		before := lab.snapshot(t, client)
		require.Len(t, before, 2, "conntrack entries of the client's two connections")
		for _, tc := range icmpTestTypes {
			unknown := replyAtClient(lab.id())
			unknown.Dst = netip.AddrPortFrom(clientIP, 1)
			router.sendError(t, vip.Addr(), tc.icmpType, tc.code, unknown)
			id := lab.id()
			router.sendError(t, vip.Addr(), tc.icmpType, tc.code, replyAtClient(id))
			backend.errorsUntil(t, id, icmpWait)
			id = lab.id()
			backend.sendError(t, clientIP, tc.icmpType, tc.code, requestAtBackend(id))
			receiver.errorsUntil(t, id, icmpWait)
		}
		require.ElementsMatch(t, before, lab.snapshot(t, client),
			"an error created, moved or ended a connection")
		lab.ask(t, conn, "backend-1")
		lab.ask(t, secondConn, "backend-2")
	})

	// An error that is about no balanced connection passes as it was sent.
	t.Run("HostsOwnErrorsPass", func(t *testing.T) {
		backend, receiver, host := openICMP(t, lbBackend1N), openICMP(t, icmpClientNS), openICMP(t, "")
		backendIP, hostIP := netip.MustParseAddr(lbBackend1), netip.MustParseAddr(icmpFamily.hostIP)
		for _, tc := range []struct {
			name string
			to   netip.Addr
			at   *icmpSocket
		}{
			{"to the client", clientIP, receiver},
			{"to the host", hostIP, host},
		} {
			quoted := quotedPacket{
				ID: lab.id(), Proto: syscall.IPPROTO_UDP,
				Src: netip.AddrPortFrom(tc.to, 40000), Dst: addrPort(lbBackend1, icmpClosedPort),
			}
			backend.sendError(t, tc.to, icmpTimeExceeded, 0, quoted)
			require.Equal(t, []icmpError{{From: backendIP, Type: icmpTimeExceeded, Quoted: quoted}},
				tc.at.errorsUntil(t, quoted.ID, icmpWait), tc.name)
		}

		udp, err := net.Dial("udp4", addrPort(lbBackend1, icmpClosedPort).String())
		require.NoError(t, err)
		defer udp.Close()
		_, err = udp.Write([]byte("anyone there"))
		require.NoError(t, err)
		require.NoError(t, udp.SetReadDeadline(time.Now().Add(icmpWait)))
		_, err = udp.Read(make([]byte, 1))
		require.ErrorIs(t, err, syscall.ECONNREFUSED, "the backend's own port unreachable")
	})

	t.Run("EchoIsUnchanged", func(t *testing.T) {
		lookupsBefore, dropsBefore := lab.icmpFlowUse(t)
		before := lab.snapshot(t, client)
		for _, ns := range []string{"", icmpClientNS} {
			openICMP(t, ns).echo(t, netip.MustParseAddr(lbBackend1), lab.id(), icmpWait)
		}
		lab.requireICMPFlowUse(ctx, t, lookupsBefore, dropsBefore, 0, 0)
		require.ElementsMatch(t, before, lab.snapshot(t, client), "an echo has a conntrack entry")
	})

	t.Run("LookupsOfOneError", func(t *testing.T) {
		router, backend, receiver := openICMP(t, icmpClientRouterNS), openICMP(t, lbBackend1N), openICMP(t, icmpClientNS)

		lookupsBefore, dropsBefore := lab.icmpFlowUse(t)
		id := lab.id()
		router.sendError(t, vip.Addr(), icmpTimeExceeded, 0, replyAtClient(id))
		backend.errorsUntil(t, id, icmpWait)
		lab.requireICMPFlowUse(ctx, t, lookupsBefore, dropsBefore, 3, 0)

		lookupsBefore, dropsBefore = lab.icmpFlowUse(t)
		id = lab.id()
		backend.sendError(t, clientIP, icmpTimeExceeded, 0, requestAtBackend(id))
		receiver.errorsUntil(t, id, icmpWait)
		lab.requireICMPFlowUse(ctx, t, lookupsBefore, dropsBefore, 2, 0)
	})

	// The subtests below retire what the ones above use, so they come last.
	// vip gets a second backend, loses its first and is then removed, while
	// secondConn stays open.
	backend2 := addrPort(lbBackend2, lbBackPort)
	remaining := addrPort(lbBackend2, lbBackPort+1)
	startICMPBackend(t, lbBackend2N, lbBackend2, lbBackPort+1, "backend-remaining")
	quiet(t, conn)
	quiet(t, secondConn)
	require.NoError(t, lab.service.SetBackends(ctx, loadbalancer.ProtocolTCP, vip, []loadbalancer.Backend{
		{Address: backend1.Addr(), Port: backend1.Port()},
		{Address: remaining.Addr(), Port: remaining.Port()},
	}), "add a second backend")
	runCmd(t, "ovs-appctl", "revalidator/wait")
	lab.ask(t, conn, "backend-1")

	// The switch chooses by a hash of the connection: one of so many goes to
	// the second backend.
	var remainingConn net.Conn
	for range 64 {
		candidate := lab.dial(t, icmpClientNS, 0, vip)
		require.NoError(t, candidate.SetDeadline(time.Now().Add(icmpWait)))
		_, err := fmt.Fprintln(candidate, "who")
		require.NoError(t, err)
		reader := bufio.NewReader(candidate)
		answer, err := reader.ReadString('\n')
		require.NoError(t, err)
		if strings.TrimSpace(answer) == "backend-remaining" {
			remainingConn = quiet(t, candidate)
			break
		}
		// Both directions are closed before the backend goes, so that no
		// late packet opens an entry.
		require.NoError(t, candidate.(*net.TCPConn).CloseWrite())
		_, err = io.Copy(io.Discard, reader)
		require.NoError(t, err)
	}
	require.NotNil(t, remainingConn, "no connection reached the second backend")

	// requireLateErrors sends, from both sides, errors about a connection
	// that client had to backend through vip. The switch finds the connection
	// in neither zone. It drops the error sent to the VIP. The one sent to
	// the client is the backend host's own packet then: it arrives as it was
	// sent, names an address the client never used and not the VIP, and so
	// belongs to no connection of the client. Errors about the connection to
	// the second service still reach its two ends, and what an end got before
	// them is all there was.
	requireLateErrors := func(t *testing.T, client netip.AddrPort, backendNS string, backend netip.AddrPort) {
		t.Helper()
		router, receiver := openICMP(t, icmpClientRouterNS), openICMP(t, icmpClientNS)
		backendICMP, secondICMP := openICMP(t, backendNS), openICMP(t, lbBackend2N)
		for _, tc := range icmpTestTypes {
			lookupsBefore, dropsBefore := lab.icmpFlowUse(t)
			router.sendError(t, vip.Addr(), tc.icmpType, tc.code,
				quotedPacket{ID: lab.id(), Proto: syscall.IPPROTO_TCP, Src: vip, Dst: client})
			lab.requireICMPFlowUse(ctx, t, lookupsBefore, dropsBefore, 2, 1)

			lookupsBefore, dropsBefore = lab.icmpFlowUse(t)
			untranslated := quotedPacket{ID: lab.id(), Proto: syscall.IPPROTO_TCP, Src: client, Dst: backend}
			backendICMP.sendError(t, clientIP, tc.icmpType, tc.code, untranslated)
			lab.requireICMPFlowUse(ctx, t, lookupsBefore, dropsBefore, 2, 0)

			if backendNS != lbBackend2N {
				id := lab.id()
				secondICMP.sendError(t, backend.Addr(), tc.icmpType, tc.code,
					quotedPacket{ID: id, Proto: syscall.IPPROTO_UDP, Src: backend, Dst: addrPort(lbBackend2, icmpClosedPort)})
				require.Equal(t, []uint16{id}, quotedIDs(backendICMP.errorsUntil(t, id, icmpWait)),
					"%s at the backend", tc.name)
			}
			id := lab.id()
			router.sendError(t, second.Addr(), tc.icmpType, tc.code, replyOfSecond(id))
			require.Equal(t, []uint16{id}, quotedIDs(secondICMP.errorsUntil(t, id, icmpWait)),
				"%s at the second service's backend", tc.name)

			id = lab.id()
			own := localPort(secondConn)
			secondICMP.sendError(t, clientIP, tc.icmpType, tc.code,
				quotedPacket{ID: id, Proto: syscall.IPPROTO_TCP, Src: own, Dst: backend2})
			require.Equal(t, []icmpError{
				{From: backend.Addr(), Type: tc.icmpType, Code: tc.code, Quoted: untranslated},
				{From: second.Addr(), Type: tc.icmpType, Code: tc.code,
					Quoted: quotedPacket{ID: id, Proto: syscall.IPPROTO_TCP, Src: own, Dst: second}},
			}, receiver.errorsUntil(t, id, icmpWait), "%s at the client", tc.name)
		}
	}

	t.Run("RemovedBackend", func(t *testing.T) {
		staying := func() []string {
			entries := lab.entries(t)
			return append(identities(connectionEntries(entries, vip, remaining)),
				identities(connectionEntries(entries, second, backend2))...)
		}
		before := staying()
		require.Len(t, before, 2, "entries of the connections that stay")
		require.NotEmpty(t, connectionEntries(lab.entries(t), vip, backend1), "entries of the backend that goes")

		require.NoError(t, lab.service.SetBackends(ctx, loadbalancer.ProtocolTCP, vip, []loadbalancer.Backend{
			{Address: remaining.Addr(), Port: remaining.Port()},
		}))
		require.Empty(t, connectionEntries(lab.entries(t), vip, backend1), "entries of the removed backend")
		requireLateErrors(t, client, lbBackend1N, backend1)
		require.Empty(t, connectionEntries(lab.entries(t), vip, backend1), "entries after the late errors")
		require.ElementsMatch(t, before, staying(), "entries of the connections that stay")
		lab.ask(t, remainingConn, "backend-remaining")
		lab.ask(t, secondConn, "backend-2")
	})

	t.Run("RemovedVIP", func(t *testing.T) {
		toVIP := func() []string {
			var found []string
			for _, entry := range lab.entries(t) {
				if entry.Proto == "tcp" && hasField(entry.Orig, "dst="+vip.Addr().String()) &&
					hasField(entry.Orig, fmt.Sprintf("dport=%d", vip.Port())) {
					found = append(found, entry.identity())
				}
			}
			return found
		}
		before := identities(connectionEntries(lab.entries(t), second, backend2))
		require.Len(t, before, 1, "entry of the connection that stays")
		require.NotEmpty(t, toVIP(), "entries of the VIP that goes")

		require.NoError(t, lab.service.RemoveVIP(ctx, loadbalancer.ProtocolTCP, vip))
		require.Empty(t, toVIP(), "entries of the removed VIP")
		requireLateErrors(t, localPort(remainingConn), lbBackend2N, remaining)
		require.Empty(t, toVIP(), "entries after the late errors")
		require.Equal(t, before, identities(connectionEntries(lab.entries(t), second, backend2)),
			"entry of the connection that stays")
		lab.ask(t, secondConn, "backend-2")
	})

	// A hairpin connection has an entry in each zone. No other VIP has its
	// address, so the address no longer drops: a late error to it stays
	// untranslated and belongs to no host.
	t.Run("RemovedHairpinVIP", func(t *testing.T) {
		hairpinVIP := addrPort(icmpFamily.hairpinVIP, lbVIPPort)
		backend := addrPort(icmpFamily.hairpinBackend, lbBackPort)
		hairpin := quiet(t, lab.dial(t, lbHairpinCNS, 0, hairpinVIP))
		lab.ask(t, hairpin, "backend-hairpin")
		clientAddr, asSeen := localPort(hairpin), lab.hairpinBackend.lastRemote()
		asSeen = netip.AddrPortFrom(asSeen.Addr().Unmap(), asSeen.Port())

		zones := map[uint16]bool{}
		for _, entry := range connectionEntries(lab.entries(t), hairpinVIP, backend) {
			zones[entry.Zone] = true
		}
		require.Len(t, zones, 2, "the connection has an entry in each zone")

		require.NoError(t, lab.service.RemoveVIP(ctx, loadbalancer.ProtocolTCP, hairpinVIP))
		require.Empty(t, connectionEntries(lab.entries(t), hairpinVIP, backend), "entries of the removed VIP")

		clientICMP, backendICMP := openICMP(t, lbHairpinCNS), openICMP(t, lbHairpinBNS)
		for _, tc := range icmpTestTypes {
			lookupsBefore, dropsBefore := lab.icmpFlowUse(t)
			clientICMP.sendError(t, hairpinVIP.Addr(), tc.icmpType, tc.code,
				quotedPacket{ID: lab.id(), Proto: syscall.IPPROTO_TCP, Src: hairpinVIP, Dst: clientAddr})
			backendICMP.sendError(t, hairpinVIP.Addr(), tc.icmpType, tc.code,
				quotedPacket{ID: lab.id(), Proto: syscall.IPPROTO_TCP, Src: asSeen, Dst: backend})
			lab.requireICMPFlowUse(ctx, t, lookupsBefore, dropsBefore, 2*2, 0)

			// The two hosts reach each other on their segment.
			for _, pair := range []struct {
				from, at *icmpSocket
				to       netip.Addr
			}{
				{clientICMP, backendICMP, backend.Addr()},
				{backendICMP, clientICMP, clientAddr.Addr()},
			} {
				id := lab.id()
				pair.from.sendError(t, pair.to, tc.icmpType, tc.code, quotedPacket{
					ID: id, Proto: syscall.IPPROTO_UDP,
					Src: netip.AddrPortFrom(pair.to, 40000), Dst: addrPort(icmpFamily.hairpinVIP, icmpClosedPort),
				})
				require.Equal(t, []uint16{id}, quotedIDs(pair.at.errorsUntil(t, id, icmpWait)), "%s at %s", tc.name, pair.to)
			}
		}
		require.Empty(t, connectionEntries(lab.entries(t), hairpinVIP, backend), "entries after the late errors")
		lab.ask(t, secondConn, "backend-2")
	})
}
