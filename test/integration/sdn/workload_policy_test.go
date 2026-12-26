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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ct"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/workloadpolicy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

const (
	wpSubnet  = "198.18.60.0/24"
	wpIPA     = "198.18.60.5"
	wpIPB     = "198.18.60.6"
	wpSpoofIP = "198.18.60.66"
	wpIP6A    = "2001:db8:60::5"
	wpIP6B    = "2001:db8:60::6"
	wpSpoof   = "02:00:5e:00:00:66"

	wpPort      = 9443
	wpOtherPort = 9444

	wpTenantNetwork = 100001
)

// wpBridge is a live bridge with two instance ports, a and b, that have no
// policy yet. A port with no rule drops ARP, so each end has a permanent
// neighbour entry for the other.
type wpBridge struct {
	t        *testing.T
	name     string
	client   *ovs.Client
	enforcer *workloadpolicy.Enforcer
	a, b     *nsEndpoint
}

func newWPBridge(t *testing.T, name string) *wpBridge {
	t.Helper()
	requireOVSForTest(t)

	bridge := setupTestBridge(t, "tp-wp-"+name)
	client := newOVSDBClient(t)
	controller, err := policy.NewOVSFlowController(client)
	require.NoError(t, err, "create flow controller")

	w := &wpBridge{
		t:        t,
		name:     bridge.name,
		client:   client,
		enforcer: workloadpolicy.NewEnforcer(controller, ct.NewZoneAllocator(nil), client),
		a:        createNSEndpoint(t, bridge.name, "wp"+name+"a", wpIPA+"/24", 0),
		b:        createNSEndpoint(t, bridge.name, "wp"+name+"b", wpIPB+"/24", 0),
	}
	dumpBridgeOnFailure(t, bridge.name)
	wpNeighbour(t, w.a, wpIPB, w.b.MAC)
	wpNeighbour(t, w.b, wpIPA, w.a.MAC)
	return w
}

// wpNeighbour gives the endpoint a permanent neighbour entry.
func wpNeighbour(t *testing.T, ep *nsEndpoint, ip, mac string) {
	t.Helper()
	runCmd(t, "ip", "-n", ep.NS, "neigh", "replace", ip, "lladdr", mac, "dev", ep.DataIf, "nud", "permanent")
}

func (w *wpBridge) port(ep *nsEndpoint, ip string) workloadpolicy.PortRef {
	w.t.Helper()
	mac, err := net.ParseMAC(ep.MAC)
	require.NoError(w.t, err)
	require.Positive(w.t, ep.OFPort)
	return workloadpolicy.PortRef{
		Bridge:        w.name,
		OFPort:        uint32(ep.OFPort),
		MAC:           [6]byte(mac),
		IPv4:          netip.MustParseAddr(ip),
		TenantNetwork: wpTenantNetwork,
	}
}

func (w *wpBridge) portA() workloadpolicy.PortRef { return w.port(w.a, wpIPA) }
func (w *wpBridge) portB() workloadpolicy.PortRef { return w.port(w.b, wpIPB) }

// wpAllow allows TCP to wpPort in direction d.
func wpAllow(d workloadpolicy.Direction, peer string) workloadpolicy.Rule {
	return workloadpolicy.Rule{
		Direction: d,
		Peers:     []workloadpolicy.Peer{{Prefix: netip.MustParsePrefix(peer)}},
		Protocol:  workloadpolicy.ProtocolTCP,
		Ports:     workloadpolicy.PortRange{First: wpPort, Last: wpPort},
	}
}

func (w *wpBridge) admit(ctx context.Context, port workloadpolicy.PortRef, rules ...workloadpolicy.Rule) {
	w.t.Helper()
	require.NoError(w.t, w.enforcer.Admit(ctx, workloadpolicy.PortPolicy{Port: port, Rules: rules}, zoneflows.TerminalNormal))
	w.settle()
}

// settle waits until no datapath flow of an earlier flow table is left: an
// OpenFlow barrier does not wait for that.
func (w *wpBridge) settle() {
	w.t.Helper()
	runCmd(w.t, "ovs-appctl", "revalidator/wait")
}

// dump returns the bridge's flows without counters, sorted: the ones of the
// workload policy, and the ones of every other owner.
func (w *wpBridge) dump() (own, others []string) {
	w.t.Helper()
	cookie := fmt.Sprintf("cookie=0x%x", workloadpolicy.CookieOwner>>48)
	for line := range strings.Lines(runCmd(w.t, "ovs-ofctl", "-O", "OpenFlow13", "--no-stats", "dump-flows", w.name)) {
		line = strings.TrimSpace(line)
		switch {
		case strings.Contains(line, cookie):
			own = append(own, line)
		case strings.Contains(line, "actions="):
			others = append(others, line)
		}
	}
	slices.Sort(own)
	slices.Sort(others)
	return own, others
}

// wpDial connects from src in the endpoint's namespace.
func wpDial(ep *nsEndpoint, src, dst string, port int, timeout time.Duration) (net.Conn, error) {
	var conn net.Conn
	err := inNetns(ep.NS, func() error {
		dialer := net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
		var dialErr error
		conn, dialErr = dialer.Dial("tcp", net.JoinHostPort(dst, fmt.Sprint(port)))
		return dialErr
	})
	return conn, err
}

// requirePasses proves a round trip: the request and its reply.
func requirePasses(t *testing.T, ep *nsEndpoint, src, dst string, port int) {
	t.Helper()
	conn, err := wpDial(ep, src, dst, port, 5*time.Second)
	require.NoError(t, err, "%s to %s:%d must connect", src, dst, port)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = fmt.Fprintln(conn, "hello")
	require.NoError(t, err)
	reply, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err, "echo round trip")
	require.Equal(t, "echo:hello\n", reply)
}

// requireDropped proves that the connection gets no answer. Any other error,
// a refused connection for example, is an answer or a fault of the test.
func requireDropped(t *testing.T, ep *nsEndpoint, src, dst string, port int) {
	t.Helper()
	conn, err := wpDial(ep, src, dst, port, 2*time.Second)
	if err == nil {
		conn.Close()
	}
	require.Error(t, err, "%s to %s:%d must not connect", src, dst, port)
	var netErr net.Error
	require.ErrorAs(t, err, &netErr)
	require.True(t, netErr.Timeout(), "%s to %s:%d must time out: %v", src, dst, port, err)
}

func wpAddr(ip string, port int) string {
	return net.JoinHostPort(ip, fmt.Sprint(port))
}

// TestWorkloadPolicy_DefaultDenyAtPort: two admitted ports with no allowing
// rule exchange no packet, on a bridge that forwards between them otherwise.
func TestWorkloadPolicy_DefaultDenyAtPort(t *testing.T) {
	w := newWPBridge(t, "deny")
	startEchoServer(t, w.a.NS, wpAddr(wpIPA, wpPort))
	startEchoServer(t, w.b.NS, wpAddr(wpIPB, wpPort))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	requirePasses(t, w.a, wpIPA, wpIPB, wpPort)
	requirePasses(t, w.b, wpIPB, wpIPA, wpPort)

	// One policed end is enough: b's port drops what a sends to it, and what
	// b sends.
	w.admit(ctx, w.portB())
	requireDropped(t, w.a, wpIPA, wpIPB, wpPort)
	requireDropped(t, w.b, wpIPB, wpIPA, wpPort)

	w.admit(ctx, w.portA())
	requireDropped(t, w.a, wpIPA, wpIPB, wpPort)
	requireDropped(t, w.b, wpIPB, wpIPA, wpPort)
	own, _ := w.dump()
	require.Len(t, own, 8, "two steers and two drops for each port")
}

// TestWorkloadPolicy_AllowedPeerPasses: the allowed peer, protocol and port
// pass and the reply returns; another port of the same peer does not, nor
// does a connection the other way.
func TestWorkloadPolicy_AllowedPeerPasses(t *testing.T) {
	w := newWPBridge(t, "allow")
	startEchoServer(t, w.a.NS, wpAddr(wpIPA, wpPort))
	startEchoServer(t, w.b.NS, wpAddr(wpIPB, wpPort))
	startEchoServer(t, w.b.NS, wpAddr(wpIPB, wpOtherPort))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	w.admit(ctx, w.portA(), wpAllow(workloadpolicy.Egress, wpIPB+"/32"))
	w.admit(ctx, w.portB(), wpAllow(workloadpolicy.Ingress, wpIPA+"/32"))
	requirePasses(t, w.a, wpIPA, wpIPB, wpPort)
	requireDropped(t, w.a, wpIPA, wpIPB, wpOtherPort)
	requireDropped(t, w.b, wpIPB, wpIPA, wpPort)

	// The receiver's policy holds on its own: the sender may still send.
	require.NoError(t, w.enforcer.Replace(ctx, workloadpolicy.PortPolicy{
		Port: w.portB(), Rules: []workloadpolicy.Rule{wpAllow(workloadpolicy.Ingress, wpSpoofIP+"/32")},
	}, zoneflows.TerminalNormal))
	w.settle()
	requireDropped(t, w.a, wpIPA, wpIPB, wpPort)
}

// TestWorkloadPolicy_ResolvesNeighbours: ports with an allow rule find each
// other's MAC through the bridge, which every allowed connection needs first.
func TestWorkloadPolicy_ResolvesNeighbours(t *testing.T) {
	w := newWPBridge(t, "neigh")
	startEchoServer(t, w.b.NS, wpAddr(wpIPB, wpPort))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	w.admit(ctx, w.portA(), wpAllow(workloadpolicy.Egress, wpIPB+"/32"))
	w.admit(ctx, w.portB(), wpAllow(workloadpolicy.Ingress, wpIPA+"/32"))
	runCmd(t, "ip", "-n", w.a.NS, "neigh", "del", wpIPB, "dev", w.a.DataIf)
	runCmd(t, "ip", "-n", w.b.NS, "neigh", "del", wpIPA, "dev", w.b.DataIf)
	requirePasses(t, w.a, wpIPA, wpIPB, wpPort)
}

// TestWorkloadPolicy_ResolvesNeighboursIPv6: the same over IPv6, with neighbour
// discovery. The switch refuses a whole batch for one flow it does not take, so
// this also proves that it takes the flows of a port with an IPv6 address.
func TestWorkloadPolicy_ResolvesNeighboursIPv6(t *testing.T) {
	w := newWPBridge(t, "neigh6")
	portA, portB := w.portA(), w.portB()
	portA.IPv6, portB.IPv6 = netip.MustParseAddr(wpIP6A), netip.MustParseAddr(wpIP6B)
	addNSAddress(t, w.a, wpIP6A+"/64")
	addNSAddress(t, w.b, wpIP6B+"/64")
	startEchoServer(t, w.b.NS, wpAddr(wpIP6B, wpPort))
	startEchoServer(t, w.b.NS, wpAddr(wpIP6B, wpOtherPort))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	w.admit(ctx, portA, wpAllow(workloadpolicy.Egress, wpIP6B+"/128"))
	w.admit(ctx, portB, wpAllow(workloadpolicy.Ingress, wpIP6A+"/128"))
	requirePasses(t, w.a, wpIP6A, wpIP6B, wpPort)
	requireDropped(t, w.a, wpIP6A, wpIP6B, wpOtherPort)
}

// TestWorkloadPolicy_RemovedRuleEndsReplies: what the peer sends on an open
// connection no longer reaches the port once the rule of the connection is
// gone. The peer has no policy, so only the port's own flows decide.
func TestWorkloadPolicy_RemovedRuleEndsReplies(t *testing.T) {
	w := newWPBridge(t, "reply")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	listener, err := nsListen(w.b.NS, wpAddr(wpIPB, wpPort))
	require.NoError(t, err)
	defer listener.Close()

	w.admit(ctx, w.portA(), wpAllow(workloadpolicy.Egress, wpIPB+"/32"))
	client, err := wpDial(w.a, wpIPA, wpIPB, wpPort, 5*time.Second)
	require.NoError(t, err)
	defer client.Close()
	server, err := listener.Accept()
	require.NoError(t, err)
	defer server.Close()

	buf := make([]byte, 16)
	receive := func(wait time.Duration) (string, error) {
		require.NoError(t, client.SetReadDeadline(time.Now().Add(wait)))
		n, readErr := client.Read(buf)
		return string(buf[:n]), readErr
	}
	_, err = fmt.Fprint(server, "before")
	require.NoError(t, err)
	got, err := receive(5 * time.Second)
	require.NoError(t, err)
	require.Equal(t, "before", got)

	require.NoError(t, w.enforcer.Replace(ctx, workloadpolicy.PortPolicy{
		Port: w.portA(), Rules: []workloadpolicy.Rule{wpAllow(workloadpolicy.Egress, wpSpoofIP+"/32")},
	}, zoneflows.TerminalNormal))
	w.settle()
	_, err = fmt.Fprint(server, "after")
	require.NoError(t, err)
	got, err = receive(2 * time.Second)
	var netErr net.Error
	require.ErrorAs(t, err, &netErr, "received %q", got)
	require.True(t, netErr.Timeout(), "the read must time out: %v", err)
}

// TestWorkloadPolicy_OtherOwnersDenyHolds: a sender that another owner of the
// bridge drops, a quarantined port for example, does not reach a port whose
// policy allows it.
func TestWorkloadPolicy_OtherOwnersDenyHolds(t *testing.T) {
	w := newWPBridge(t, "quar")
	startEchoServer(t, w.b.NS, wpAddr(wpIPB, wpPort))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	w.admit(ctx, w.portB(), wpAllow(workloadpolicy.Ingress, wpIPA+"/32"))
	requirePasses(t, w.a, wpIPA, wpIPB, wpPort)

	runCmd(t, "ovs-ofctl", "-O", "OpenFlow13", "add-flow", w.name,
		fmt.Sprintf("cookie=0x1,table=0,priority=1100,in_port=%d,actions=drop", w.a.OFPort))
	w.settle()
	requireDropped(t, w.a, wpIPA, wpIPB, wpPort)
}

// TestWorkloadPolicy_SpoofedSourceDropped: the rules of both ports allow the
// whole subnet, so only the sender's own addresses decide.
func TestWorkloadPolicy_SpoofedSourceDropped(t *testing.T) {
	w := newWPBridge(t, "spoof")
	startEchoServer(t, w.b.NS, wpAddr(wpIPB, wpPort))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	portA, ownMAC := w.portA(), w.a.MAC
	runCmd(t, "ip", "-n", w.a.NS, "addr", "add", wpSpoofIP+"/24", "dev", w.a.DataIf)
	// A change of the address flushes the interface's neighbour entries.
	setMAC := func(mac string) {
		runCmd(t, "ip", "-n", w.a.NS, "link", "set", "dev", w.a.DataIf, "address", mac)
		wpNeighbour(t, w.a, wpIPB, w.b.MAC)
		wpNeighbour(t, w.b, wpIPA, mac)
		wpNeighbour(t, w.b, wpSpoofIP, mac)
	}

	// Without the policy the bridge carries both spoofed sources.
	setMAC(wpSpoof)
	requirePasses(t, w.a, wpIPA, wpIPB, wpPort)
	setMAC(ownMAC)
	requirePasses(t, w.a, wpSpoofIP, wpIPB, wpPort)

	w.admit(ctx, portA, wpAllow(workloadpolicy.Egress, wpSubnet))
	w.admit(ctx, w.portB(), wpAllow(workloadpolicy.Ingress, wpSubnet))
	requirePasses(t, w.a, wpIPA, wpIPB, wpPort)
	requireDropped(t, w.a, wpSpoofIP, wpIPB, wpPort)
	setMAC(wpSpoof)
	requireDropped(t, w.a, wpIPA, wpIPB, wpPort)
}

// TestWorkloadPolicy_FlowInstallFailureFailsAttach: OVS refuses the flows
// that name a group the bridge does not have, and takes the rest of the
// batch. The enforcer reports it and leaves no flow of the port.
func TestWorkloadPolicy_FlowInstallFailureFailsAttach(t *testing.T) {
	w := newWPBridge(t, "fail")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	w.admit(ctx, w.portB(), wpAllow(workloadpolicy.Ingress, wpIPA+"/32"))
	own, others := w.dump()
	require.NotEmpty(t, own)

	p := workloadpolicy.PortPolicy{Port: w.portA(), Rules: []workloadpolicy.Rule{wpAllow(workloadpolicy.Ingress, wpSubnet)}}
	err := w.enforcer.Admit(ctx, p, zoneflows.Terminal("group:195890093"))
	var install workloadpolicy.ErrFlowInstall
	require.ErrorAs(t, err, &install)
	require.Equal(t, p.Port, install.Port)
	var partial *openflow.ErrBatchPartialFailure
	require.ErrorAs(t, err, &partial, "the switch refused it, not the client")

	ownAfter, othersAfter := w.dump()
	require.Equal(t, own, ownAfter, "only the flows of the admitted port are left")
	require.Equal(t, others, othersAfter)
}

// TestWorkloadPolicy_OtherOwnersUntouched: on a bridge that carries zone
// flows and the gateway pipeline, a port comes and goes without a change to
// any flow of theirs.
func TestWorkloadPolicy_OtherOwnersUntouched(t *testing.T) {
	w := newWPBridge(t, "owner")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	zones, networks := ctFWZones(), ctFWNetworks()
	cfg := baseGatewayConfig("wp-owner", newGatewayRuntime(t, w.client, w.name, zones, networks))
	cfg.Firewall = &gateway.FirewallConfig{Enabled: true, DefaultPolicy: "deny"}
	startGatewayForTest(t, ctx, cfg)

	ids, err := w.client.GetBridgeExternalIDs(ctx, w.name)
	require.NoError(t, err)
	terminal, owner := zoneflows.TerminalForBridge(ids)
	require.NotEmpty(t, owner, "the gateway pipeline owns the bridge")

	zoneRules := zoneflows.CompileMatrixRules(zoneflows.MatrixRuleConfig{
		Matrix: zone.CompileMatrix(zones), Terminal: terminal, Zones: zones, NetworksByZone: networks,
	})
	require.NotEmpty(t, zoneRules)
	controller, err := policy.NewOVSFlowController(w.client)
	require.NoError(t, err)
	require.NoError(t, controller.InstallFlows(w.name, zoneRules))

	own, before := w.dump()
	require.Empty(t, own)
	require.Greater(t, len(before), len(zoneRules), "zone flows and the pipeline")

	requireOthers := func(step string) {
		t.Helper()
		_, after := w.dump()
		require.Equal(t, before, after, step)
	}
	p := workloadpolicy.PortPolicy{Port: w.portA(), Rules: []workloadpolicy.Rule{
		wpAllow(workloadpolicy.Ingress, wpSubnet), wpAllow(workloadpolicy.Egress, wpSubnet),
	}}
	require.NoError(t, w.enforcer.Admit(ctx, p, terminal))
	requireOthers("admit")
	require.NoError(t, w.enforcer.Replace(ctx, p, terminal))
	requireOthers("replace")
	require.NoError(t, w.enforcer.Close(ctx, p.Port))
	requireOthers("close")
	own, _ = w.dump()
	require.Len(t, own, 4, "the closed port keeps its default deny")
}
