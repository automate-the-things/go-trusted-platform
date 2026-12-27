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
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ct"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/servicevip"
)

const (
	svipBridge  = "tpsvip"
	svipVRF     = 7
	svipClient  = "192.0.2.10"
	svipFirst   = "192.0.2.11"
	svipSecond  = "192.0.2.12"
	svipAddress = "192.0.2.100"
	svipOther   = "192.0.2.101"
	svipMAC     = "02:00:5e:00:29:58"
	svipPort    = 80
	svipTarget  = 8080

	// svipSample is how many connections stand for "every new one". With
	// two endpoints, chance alone passes the test once in 2^40 runs.
	svipSample = 40
)

// svipHarness is a VRF of a client and two endpoints on one bridge, with the
// pipeline around the service tables that the VPC gives in production.
type svipHarness struct {
	bridge     string
	ovs        *ovs.Client
	allocator  *ct.ZoneAllocator
	programmer *servicevip.Programmer
}

func newSVIPHarness(t *testing.T) *svipHarness {
	t.Helper()
	requireOVSRunning(t)

	bridge := setupTestBridge(t, svipBridge)
	client := newOVSDBClient(t)
	h := &svipHarness{bridge: bridge.name, ovs: client}

	flows := []*ovs.FlowMod{
		{Table: 0, Priority: 1, Actions: fmt.Sprintf("load:%d->NXM_NX_REG5[],goto_table:40", svipVRF)},
		{Table: 40, Priority: 0, Actions: "goto_table:50"},
		{Table: 50, Priority: 0, Actions: "normal"},
	}
	for ns, ip := range map[string]string{"svip-c": svipClient, "svip-1": svipFirst, "svip-2": svipSecond} {
		ep := createNSEndpoint(t, h.bridge, ns, ip+"/24", 0)
		// Nothing answers ARP for a service address: its MAC is pinned,
		// and table 50 rewrites it to the MAC of the host chosen.
		for _, address := range []string{svipAddress, svipOther} {
			runCmd(t, "ip", "netns", "exec", ns, "ip", "neigh", "replace", address, "lladdr", svipMAC, "dev", ep.DataIf)
		}
		flows = append(flows,
			&ovs.FlowMod{
				Table: 50, Priority: 10, Match: "dl_type=0x0800,nw_dst=" + ip,
				Actions: fmt.Sprintf("mod_dl_dst:%s,output:%d", ep.MAC, ep.OFPort),
			},
			// A switch does not send a packet out of the port it came
			// in by unless told to.
			&ovs.FlowMod{
				Table: 50, Priority: 11, Match: fmt.Sprintf("in_port=%d,dl_type=0x0800,nw_dst=%s", ep.OFPort, ip),
				Actions: fmt.Sprintf("mod_dl_src:%s,mod_dl_dst:%s,in_port", svipMAC, ep.MAC),
			})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, client.AddFlows(ctx, h.bridge, flows), "install the pipeline around the service tables")

	startLBBackend(t, "svip-1", net.JoinHostPort(svipFirst, fmt.Sprint(svipTarget)), svipFirst)
	startLBBackend(t, "svip-2", net.JoinHostPort(svipSecond, fmt.Sprint(svipTarget)), svipSecond)

	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		t.Log(runCmd(t, "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", h.bridge))
		t.Log(runCmd(t, "ovs-ofctl", "-O", "OpenFlow13", "dump-groups", h.bridge))
	})
	h.restart(t)
	return h
}

// restart replaces the programmer with one that knows nothing of the last,
// as a new process has it.
func (h *svipHarness) restart(t *testing.T) {
	t.Helper()
	controller, err := policy.NewOVSFlowController(h.ovs)
	require.NoError(t, err)
	h.allocator = ct.NewZoneAllocator(nil)
	programmer, err := servicevip.NewProgrammer(servicevip.Deps{
		Controller: controller,
		Groups:     h.ovs,
		Conntrack:  h.ovs,
		Allocator:  h.allocator,
		Config: servicevip.Config{
			Bridge:   h.bridge,
			Tables:   servicevip.Tables{Dispatch: 40, Hairpin: 41, Reply: 42, Next: 50},
			VRFMatch: func(vrf uint32) string { return fmt.Sprintf("reg5=%d", vrf) },
		},
	})
	require.NoError(t, err)
	h.programmer = programmer
}

func (h *svipHarness) sync(t *testing.T, services ...servicevip.Bound) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, h.programmer.Sync(ctx, services))
	// Cached datapath flows outlive the change until a revalidator pass.
	runCmd(t, "ovs-appctl", "revalidator/wait")
}

// owned returns the number of flows with the cookie of the package, how often
// those name the address, and the IDs of the groups in its range.
func (h *svipHarness) owned(t *testing.T, address string) (flows, naming int, groups []uint32) {
	t.Helper()
	const cookie = "cookie=0xf1be000700000000/0xffffffff00000000"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	stats, err := h.ovs.GetFlowStats(ctx, h.bridge, cookie)
	require.NoError(t, err)
	named := runCmd(t, "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", h.bridge, cookie)
	descs, err := h.ovs.GetGroupDesc(ctx, h.bridge)
	require.NoError(t, err)
	for _, desc := range descs {
		if desc.GroupID&0xffff0000 == servicevip.GroupIDBase {
			groups = append(groups, desc.GroupID)
		}
	}
	// The word boundary keeps 192.0.2.10 from being found in 192.0.2.100.
	naming = len(regexp.MustCompile(regexp.QuoteMeta(address)+`\b`).FindAllString(named, -1))
	return len(stats), naming, groups
}

// svipService is a service of the test VRF over the endpoints.
func svipService(name, address string, endpoints ...string) servicevip.Bound {
	svc := servicevip.Service{
		Key:     servicevip.Key{Tenant: "acme", Namespace: "shop", Name: name},
		Kind:    servicevip.KindCluster,
		Address: netip.MustParseAddr(address),
		Ports: []servicevip.Port{{
			Name: "http", Protocol: servicevip.ProtocolTCP, Port: svipPort, TargetPort: svipTarget,
		}},
	}
	for _, endpoint := range endpoints {
		svc.Endpoints = append(svc.Endpoints, servicevip.Endpoint{
			Instance: endpoint, Node: "node-1", Address: netip.MustParseAddr(endpoint),
		})
	}
	return servicevip.Bound{VRF: svipVRF, Service: svc}
}

// askSVIP opens a new connection from the namespace to a service address and
// returns the endpoint that answered.
func askSVIP(ns, address string, timeout time.Duration) (string, error) {
	conn, err := nsDial(ns, net.JoinHostPort(address, fmt.Sprint(svipPort)), timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	if _, err := fmt.Fprintln(conn, "who"); err != nil {
		return "", err
	}
	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		return "", fmt.Errorf("no answer from %s: %w", address, scanner.Err())
	}
	return scanner.Text(), nil
}

// sampleSVIP opens svipSample connections, all of which must be answered,
// and counts the answers by endpoint.
func sampleSVIP(t *testing.T, ns, address string) map[string]int {
	t.Helper()
	answers := make(map[string]int)
	for i := range svipSample {
		id, err := askSVIP(ns, address, 5*time.Second)
		require.NoError(t, err, "connection %d from %s to %s", i, ns, address)
		answers[id]++
	}
	return answers
}

// TestServiceVIP_BalancesOverEndpoints reaches both endpoints of a service
// through its address.
func TestServiceVIP_BalancesOverEndpoints(t *testing.T) {
	h := newSVIPHarness(t)
	h.sync(t, svipService("web", svipAddress, svipFirst, svipSecond))

	answers := sampleSVIP(t, "svip-c", svipAddress)
	require.Positive(t, answers[svipFirst], "%v", answers)
	require.Positive(t, answers[svipSecond], "%v", answers)
	require.Len(t, answers, 2)
}

// TestServiceVIP_EndpointRemovedStopsReceiving takes one endpoint out of the
// set: every new connection reaches the other.
func TestServiceVIP_EndpointRemovedStopsReceiving(t *testing.T) {
	h := newSVIPHarness(t)
	h.sync(t, svipService("web", svipAddress, svipFirst, svipSecond))
	require.Len(t, sampleSVIP(t, "svip-c", svipAddress), 2, "both endpoints receive before the change")

	h.sync(t, svipService("web", svipAddress, svipSecond))
	require.Equal(t, map[string]int{svipSecond: svipSample}, sampleSVIP(t, "svip-c", svipAddress))
	_, naming, groups := h.owned(t, svipFirst)
	require.Zero(t, naming, "flows that name the removed endpoint")
	require.Len(t, groups, 1)
}

// TestServiceVIP_ServiceRemovedLeavesNoFlowOrGroup empties the desired set.
func TestServiceVIP_ServiceRemovedLeavesNoFlowOrGroup(t *testing.T) {
	h := newSVIPHarness(t)
	h.sync(t, svipService("web", svipAddress, svipFirst, svipSecond))
	flows, naming, groups := h.owned(t, svipAddress)
	require.Positive(t, flows)
	require.Positive(t, naming)
	require.Len(t, groups, 1)

	h.sync(t)
	flows, _, groups = h.owned(t, svipAddress)
	require.Zero(t, flows)
	require.Empty(t, groups)
	_, err := askSVIP("svip-c", svipAddress, 500*time.Millisecond)
	require.Error(t, err, "the address still answers")
}

// TestServiceVIP_SharedEndpointKeepsServiceAddress has two services share
// their endpoints: a client and an endpoint each reach both services, and
// every connection is answered from the address it was opened to.
func TestServiceVIP_SharedEndpointKeepsServiceAddress(t *testing.T) {
	h := newSVIPHarness(t)
	h.sync(t,
		svipService("web", svipAddress, svipFirst, svipSecond),
		svipService("api", svipOther, svipFirst, svipSecond))

	for _, ns := range []string{"svip-c", "svip-1"} {
		for _, address := range []string{svipAddress, svipOther} {
			answers := sampleSVIP(t, ns, address)
			require.Positive(t, answers[svipFirst], "%s to %s: %v", ns, address, answers)
			require.Positive(t, answers[svipSecond], "%s to %s: %v", ns, address, answers)
		}
	}
}

// TestServiceVIP_ReleasedZoneIsEmpty removes the last service of a VRF: the
// translations of its connections go before another VRF can get its zones.
func TestServiceVIP_ReleasedZoneIsEmpty(t *testing.T) {
	h := newSVIPHarness(t)
	h.sync(t, svipService("web", svipAddress, svipFirst))
	zones := h.allocator.Snapshot()
	require.Len(t, zones, 2)
	_, err := askSVIP("svip-c", svipAddress, 5*time.Second)
	require.NoError(t, err)
	entries := func() string {
		var out string
		for _, zone := range zones {
			out += runCmd(t, "ovs-appctl", "dpctl/dump-conntrack", fmt.Sprintf("zone=%d", zone))
		}
		return out
	}
	require.Contains(t, entries(), svipAddress)

	h.sync(t)
	require.Empty(t, h.allocator.Snapshot())
	require.NotContains(t, entries(), svipAddress)
}

// TestServiceVIP_RestartLeavesNoStaleFlow starts a second programmer on the
// bridge of the first after one of two services was deleted in between.
func TestServiceVIP_RestartLeavesNoStaleFlow(t *testing.T) {
	h := newSVIPHarness(t)
	kept := svipService("web", svipAddress, svipFirst)
	h.sync(t, kept)
	want, _, _ := h.owned(t, svipOther)
	h.sync(t, kept, svipService("gone", svipOther, svipSecond))
	flows, naming, before := h.owned(t, svipOther)
	require.Greater(t, flows, want)
	require.Positive(t, naming)
	require.Len(t, before, 2)

	h.restart(t)
	h.sync(t, kept)
	flows, naming, after := h.owned(t, svipOther)
	require.Equal(t, want, flows)
	require.Zero(t, naming, "flows that name the address of the deleted service")
	require.Len(t, after, 1)
	require.NotContains(t, before, after[0], "a group of the previous process is still used")

	require.Equal(t, map[string]int{svipFirst: svipSample}, sampleSVIP(t, "svip-c", svipAddress))
	_, err := askSVIP("svip-c", svipOther, 500*time.Millisecond)
	require.Error(t, err, "the deleted service still answers")
}

// svipWorld is what a Reconciler has around the programmer: a source the test
// feeds, one VRF, one address and names that go nowhere. It reports the calls
// that begin and end the life of a service.
type svipWorld struct {
	snapshots chan servicevip.Snapshot
	calls     chan string
}

func (w *svipWorld) Watch(context.Context) (<-chan servicevip.Snapshot, error) {
	return w.snapshots, nil
}

func (w *svipWorld) Number(string) (uint32, error) { return svipVRF, nil }

func (w *svipWorld) Ensure(context.Context, servicevip.Key) (netip.Addr, error) {
	return netip.MustParseAddr(svipAddress), nil
}

func (w *svipWorld) Release(_ context.Context, key servicevip.Key) error {
	w.calls <- "release " + key.Name
	return nil
}

func (w *svipWorld) Set(_ context.Context, key servicevip.Key, addresses []netip.Addr) error {
	w.calls <- fmt.Sprintf("set %s %v", key.Name, addresses)
	return nil
}

func (w *svipWorld) Delete(_ context.Context, key servicevip.Key) error {
	w.calls <- "delete " + key.Name
	return nil
}

// send gives the reconciler a snapshot of the service web over the endpoints,
// or without endpoints an empty one.
func (w *svipWorld) send(t *testing.T, endpoints ...string) {
	t.Helper()
	var snapshot servicevip.Snapshot
	if len(endpoints) > 0 {
		web := svipService("web", svipAddress, endpoints...).Service
		web.Address = netip.Addr{} // Ensure gives it
		snapshot.Services = append(snapshot.Services, web)
	}
	select {
	case w.snapshots <- snapshot:
	case <-time.After(30 * time.Second):
		t.Fatal("the reconciler does not take the snapshot")
	}
}

func (w *svipWorld) expect(t *testing.T, want string) {
	t.Helper()
	select {
	case call := <-w.calls:
		require.Equal(t, want, call)
	case <-time.After(30 * time.Second):
		t.Fatalf("no call %q", want)
	}
}

// TestServiceVIP_ReconcilerFollowsSnapshots runs a Reconciler on the real
// Programmer: a service appears, loses an endpoint and is removed.
func TestServiceVIP_ReconcilerFollowsSnapshots(t *testing.T) {
	h := newSVIPHarness(t)
	w := &svipWorld{snapshots: make(chan servicevip.Snapshot), calls: make(chan string, 16)}
	reconciler, err := servicevip.NewReconciler(servicevip.ReconcilerDeps{
		Source: w, Programmer: h.programmer, Addresses: w, Names: w, VRFs: w,
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- reconciler.Run(ctx) }()
	defer func() {
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
	}()

	// The name is written after the flows.
	w.send(t, svipFirst, svipSecond)
	w.expect(t, "set web ["+svipAddress+"]")
	runCmd(t, "ovs-appctl", "revalidator/wait")
	require.Len(t, sampleSVIP(t, "svip-c", svipAddress), 2, "both endpoints receive")

	// The name stays as it is, so only the bridge shows the change.
	w.send(t, svipSecond)
	deadline := time.Now().Add(30 * time.Second)
	for {
		_, naming, groups := h.owned(t, svipFirst)
		if naming == 0 && len(groups) == 1 {
			break
		}
		require.True(t, time.Now().Before(deadline), "%d flows name the removed endpoint, groups %v", naming, groups)
		time.Sleep(50 * time.Millisecond)
	}
	runCmd(t, "ovs-appctl", "revalidator/wait")
	require.Equal(t, map[string]int{svipSecond: svipSample}, sampleSVIP(t, "svip-c", svipAddress))

	// The address is released after the flows are gone.
	w.send(t)
	w.expect(t, "delete web")
	w.expect(t, "release web")
	flows, _, groups := h.owned(t, svipAddress)
	require.Zero(t, flows)
	require.Empty(t, groups)
	runCmd(t, "ovs-appctl", "revalidator/wait")
	_, err = askSVIP("svip-c", svipAddress, 500*time.Millisecond)
	require.Error(t, err, "the address still answers")
}

// TestServiceVIP_HairpinReachesOwnService connects from an endpoint to its
// own service: the connections balanced back to it work like the others.
func TestServiceVIP_HairpinReachesOwnService(t *testing.T) {
	h := newSVIPHarness(t)
	h.sync(t, svipService("web", svipAddress, svipFirst, svipSecond))

	answers := sampleSVIP(t, "svip-1", svipAddress)
	require.Positive(t, answers[svipFirst], "no connection came back to the endpoint: %v", answers)
	require.Positive(t, answers[svipSecond], "%v", answers)
}
