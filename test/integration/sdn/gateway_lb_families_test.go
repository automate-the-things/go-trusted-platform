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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers/boundedexec"
)

// The load balancer of a real gateway.Gateway, with nothing of the test in
// its flow tables. The client and the backends are on networks of their own,
// and the kernel of the gateway host routes between them, as it does for a
// VIP that is routed to the gateway.
//
//	gwlb-c --veth-- [ bridge, VLAN 110 ] --internal-- gwlb-rc \
//	                                                           host kernel
//	gwlb-b1 --veth-- [ bridge, VLAN 120 ] --internal-- gwlb-rb /
//	gwlb-b2 --veth-- [                  ]
//
// The client's packet to the VIP carries the MAC of gwlb-rc. The load
// balancer translates it on the bridge, the kernel forwards it to the backend
// through gwlb-rb, and the backend's reply is translated back on the bridge
// before the kernel forwards it to the client. No interface has the VIP's
// address.
const (
	gwLBBridge      = "tp-gwlbfam"
	gwLBClientNS    = "gwlb-c"
	gwLBClientPort  = "gwlb-rc"
	gwLBBackendPort = "gwlb-rb"

	// Each side is a VLAN of its own, so neither router port answers ARP
	// for the other's address.
	gwLBClientVLAN  = 110
	gwLBBackendVLAN = 120

	// The two services, each on the VIP of both families.
	gwLBTCPPort     = 8443
	gwLBTCPBackPort = 9001
	gwLBUDPPort     = 5353
	gwLBUDPBackPort = 9002
)

// gwLBBackendNS are the namespaces of the backends; the name is what a
// backend answers with.
var gwLBBackendNS = []string{"gwlb-b1", "gwlb-b2"}

// gwLBFamily is the addressing of one family.
type gwLBFamily struct {
	name string
	bits string

	vip string

	client, clientRouter string

	// backends are the addresses of gwLBBackendNS, in its order.
	backends      []string
	backendRouter string
}

var gwLBFamilies = []gwLBFamily{
	{
		name:          "ipv4",
		bits:          "/24",
		vip:           "198.18.44.100",
		client:        "198.18.42.10",
		clientRouter:  "198.18.42.1",
		backends:      []string{"198.18.43.11", "198.18.43.12"},
		backendRouter: "198.18.43.1",
	},
	{
		name:          "ipv6",
		bits:          "/64",
		vip:           "2001:db8:44::100",
		client:        "2001:db8:42::10",
		clientRouter:  "2001:db8:42::1",
		backends:      []string{"2001:db8:43::11", "2001:db8:43::12"},
		backendRouter: "2001:db8:43::1",
	},
}

// gwLBServer is a backend's server for one service in one family.
type gwLBServer interface {
	Stop()
	LastRemote() string
}

// gwLBUDPServer answers every datagram with its ID.
type gwLBUDPServer struct {
	conn net.PacketConn
	done chan struct{}

	mu         sync.Mutex
	lastRemote string
}

// serveGWLBUDP starts an identifying UDP server inside the namespace. The
// caller stops it.
func serveGWLBUDP(ns, addr, id string) (*gwLBUDPServer, error) {
	srv := &gwLBUDPServer{done: make(chan struct{})}
	if err := inNetns(ns, func() error {
		var listenErr error
		srv.conn, listenErr = net.ListenPacket("udp", addr)
		return listenErr
	}); err != nil {
		return nil, err
	}

	go func() {
		defer close(srv.done)
		buf := make([]byte, 64)
		for {
			_, remote, readErr := srv.conn.ReadFrom(buf)
			if readErr != nil {
				return
			}
			srv.mu.Lock()
			srv.lastRemote = remote.(*net.UDPAddr).IP.String()
			srv.mu.Unlock()
			if _, writeErr := srv.conn.WriteTo([]byte(id+"\n"), remote); writeErr != nil {
				return
			}
		}
	}()
	return srv, nil
}

// Stop closes the socket and waits for the server to end.
func (s *gwLBUDPServer) Stop() {
	s.conn.Close()
	<-s.done
}

// LastRemote returns the source address of the last datagram.
func (s *gwLBUDPServer) LastRemote() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastRemote
}

// setSysctl sets a kernel setting for the length of the test.
func setSysctl(t *testing.T, key, value string) {
	t.Helper()
	before := strings.TrimSpace(runCmd(t, "sysctl", "-n", key))
	runCmd(t, "sysctl", "-qw", key+"="+value)
	t.Cleanup(func() { runCmdQuiet("sysctl", "-qw", key+"="+before) })
}

// setupGWLBTopology builds the bridge, the client, the backends and the host's
// two router ports, and turns on forwarding in the host's kernel.
func setupGWLBTopology(t *testing.T) string {
	t.Helper()
	bridge := setupTestBridge(t, gwLBBridge).name

	setSysctl(t, "net.ipv4.conf.all.forwarding", "1")
	setSysctl(t, "net.ipv6.conf.all.forwarding", "1")
	// A reply reaches the kernel through the backends' port with the VIP as
	// its source, and the kernel has no route to the VIP there. The kernel
	// takes the stricter of the two settings.
	setSysctl(t, "net.ipv4.conf.all.rp_filter", "0")

	routerPort := func(name string, vlan int) {
		runCmd(t, "ovs-vsctl", "add-port", bridge, name, fmt.Sprintf("tag=%d", vlan),
			"--", "set", "Interface", name, "type=internal")
		t.Cleanup(func() { runCmdQuiet("ovs-vsctl", "--if-exists", "del-port", bridge, name) })
		enableIPv6(t, name)
		setSysctl(t, "net.ipv4.conf."+name+".rp_filter", "0")
		runCmd(t, "ip", "link", "set", name, "up")
	}
	routerPort(gwLBClientPort, gwLBClientVLAN)
	routerPort(gwLBBackendPort, gwLBBackendVLAN)

	v4, v6 := gwLBFamilies[0], gwLBFamilies[1]
	attach := func(ns string, vlan int, addr4, router4, addr6, router6 string) {
		ep := createNSEndpoint(t, bridge, ns, addr4+v4.bits, 0)
		runCmd(t, "ovs-vsctl", "set", "port", ep.HostIf, fmt.Sprintf("tag=%d", vlan))
		addNSAddress(t, ep, addr6+v6.bits)
		for _, router := range []string{router4, router6} {
			runCmd(t, "ip", "-n", ns, "route", "add", "default", "via", router, "dev", ep.DataIf)
		}
	}
	for _, fam := range gwLBFamilies {
		runCmd(t, "ip", addrAddArgs(fam.clientRouter+fam.bits, gwLBClientPort)...)
		runCmd(t, "ip", addrAddArgs(fam.backendRouter+fam.bits, gwLBBackendPort)...)
	}
	attach(gwLBClientNS, gwLBClientVLAN, v4.client, v4.clientRouter, v6.client, v6.clientRouter)
	for i, ns := range gwLBBackendNS {
		attach(ns, gwLBBackendVLAN, v4.backends[i], v4.backendRouter, v6.backends[i], v6.backendRouter)
	}
	return bridge
}

// gwLBExchange sends one request from the client to a VIP and returns the ID
// of the backend that answered.
func gwLBExchange(protocol, addr string, timeout time.Duration) (string, error) {
	var conn net.Conn
	if err := inNetns(gwLBClientNS, func() error {
		var dialErr error
		conn, dialErr = net.DialTimeout(protocol, addr, timeout)
		return dialErr
	}); err != nil {
		return "", err
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	if _, err := fmt.Fprintln(conn, "who"); err != nil {
		return "", err
	}
	id, err := bufio.NewReader(conn).ReadString('\n')
	return strings.TrimSpace(id), err
}

// TestGatewayLoadBalancer_AnswersOnBothFamilies proves the load balancer of a
// running gateway for a TCP and a UDP service with an address of each family:
// four VIPs, their packets forwarded by the host's kernel. The backends of one
// family stop, and the service goes on in the other.
func TestGatewayLoadBalancer_AnswersOnBothFamilies(t *testing.T) {
	requireOVSForTest(t)

	bridge := setupGWLBTopology(t)
	client := newOVSDBClient(t)

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	services := []struct {
		protocol       string
		port, backPort uint16
		serve          func(ns, addr string) (gwLBServer, error)
	}{
		{"tcp", gwLBTCPPort, gwLBTCPBackPort, func(ns, addr string) (gwLBServer, error) {
			return serveLBBackend(ns, addr, ns)
		}},
		{"udp", gwLBUDPPort, gwLBUDPBackPort, func(ns, addr string) (gwLBServer, error) {
			return serveGWLBUDP(ns, addr, ns)
		}},
	}

	// servers holds the running servers by family, protocol and backend.
	servers := map[string]gwLBServer{}
	serverKey := func(fam gwLBFamily, protocol, ns string) string {
		return fam.name + "/" + protocol + "/" + ns
	}
	// startFamily starts the family's servers. They run until stopFamily or
	// the end of the whole test, also when a subtest starts them: the next
	// subtest needs them.
	stopAtTestEnd := t.Cleanup
	startFamily := func(t *testing.T, fam gwLBFamily) {
		t.Helper()
		for _, service := range services {
			for i, ns := range gwLBBackendNS {
				addr := hostPort(fam.backends[i], int(service.backPort))
				srv, err := service.serve(ns, addr)
				require.NoError(t, err, "serve %s in %s on %s", service.protocol, ns, addr)
				stopAtTestEnd(srv.Stop)
				servers[serverKey(fam, service.protocol, ns)] = srv
			}
		}
	}
	stopFamily := func(fam gwLBFamily) {
		for _, service := range services {
			for _, ns := range gwLBBackendNS {
				servers[serverKey(fam, service.protocol, ns)].Stop()
			}
		}
	}

	var vips []gateway.VIPConfig
	for _, fam := range gwLBFamilies {
		startFamily(t, fam)
		for _, service := range services {
			vip := gateway.VIPConfig{Address: fam.vip, Port: service.port, Protocol: service.protocol}
			for _, addr := range fam.backends {
				vip.Backends = append(vip.Backends, gateway.BackendConfig{Address: addr, Port: service.backPort})
			}
			vips = append(vips, vip)
		}
	}

	cfg := baseGatewayConfig("gwlb-families", newGatewayRuntime(t, client, bridge, nil, nil))
	cfg.LoadBalancer = &gateway.LoadBalancerConfig{
		Enabled:             true,
		Algorithm:           "hash",
		HealthCheckInterval: 300 * time.Millisecond,
		HealthCheckTimeout:  200 * time.Millisecond,
		HealthCheckRise:     1,
		HealthCheckFall:     2,
		MaxBackends:         8,
		VIPs:                vips,
	}
	gw := startGatewayForTest(t, ctx, cfg)
	require.True(t, gw.HasService(gateway.ServiceLoadBalancer))
	dumpBridgeOnFailure(t, bridge)
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, args := range [][]string{
			{"ovs-appctl", "dpctl/dump-conntrack"},
			{"ip", "neigh"},
			{"ip", "-6", "route"},
		} {
			out, err := boundedexec.Command(args[0], args[1:]...).CombinedOutput()
			t.Logf("%s (err=%v):\n%s", strings.Join(args, " "), err, out)
		}
	})
	// The bridge forwarded with NORMAL until now; drop what it cached.
	settleDatapath(t)

	// waitHealthy waits until the probes find count healthy backends behind
	// the family's TCP VIP, and drops the megaflows that select a backend the
	// rebuilt group no longer has. A UDP backend is not probed.
	waitHealthy := func(t *testing.T, fam gwLBFamily, count int) {
		t.Helper()
		target := netip.AddrPortFrom(netip.MustParseAddr(fam.vip), gwLBTCPPort)
		waitFor(ctx, t, fmt.Sprintf("%d healthy backends of %s", count, target), 200*time.Millisecond, 20*time.Second, func() bool {
			status, err := gw.GetVIP(ctx, "tcp", target)
			if err != nil {
				return false
			}
			healthy := 0
			for _, backend := range status.Backends {
				if backend.Healthy {
					healthy++
				}
			}
			return healthy == count
		})
		settleDatapath(t)
	}
	// answers requires every service to answer on the family's address, and
	// the backend to see the client's own address.
	answers := func(t *testing.T, fam gwLBFamily) {
		t.Helper()
		for _, service := range services {
			target := hostPort(fam.vip, int(service.port))
			for i := 0; i < 4; i++ {
				id, err := gwLBExchange(service.protocol, target, 5*time.Second)
				require.NoError(t, err, "%s exchange %d with %s", service.protocol, i, target)
				require.Contains(t, gwLBBackendNS, id, "%s exchange %d with %s", service.protocol, i, target)
				require.Equal(t, fam.client, servers[serverKey(fam, service.protocol, id)].LastRemote(),
					"the backend of %s sees the client", target)
			}
		}
	}

	for _, fam := range gwLBFamilies {
		t.Run("Answers/"+fam.name, func(t *testing.T) {
			waitHealthy(t, fam, len(fam.backends))
			answers(t, fam)
		})
	}

	for i, stopped := range gwLBFamilies {
		other := gwLBFamilies[1-i]
		t.Run("BackendsStop/"+stopped.name, func(t *testing.T) {
			stopFamily(stopped)
			waitHealthy(t, stopped, 0)
			for _, service := range services {
				target := hostPort(stopped.vip, int(service.port))
				_, err := gwLBExchange(service.protocol, target, time.Second)
				require.Error(t, err, "%s to %s must fail: its backends are stopped", service.protocol, target)
			}
			answers(t, other)

			startFamily(t, stopped)
			waitHealthy(t, stopped, len(stopped.backends))
			answers(t, stopped)
		})
	}
}
