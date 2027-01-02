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

package gateway

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/loadbalancer"
	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
)

// reconcileGatewayConfig runs the load balancer and NAT together on the
// fake runtime so Apply has both sections' services to drive.
func reconcileGatewayConfig() *GatewayConfig {
	cfg := lbGatewayConfig()
	cfg.ID = "reconcile-gw"
	cfg.Uplinks = []UplinkConfig{{Name: "eth0", MTU: 1500}}
	cfg.NAT = &NATConfig{
		Enabled:        true,
		ExternalIP:     "203.0.113.10",
		PortRangeStart: 1024,
		PortRangeEnd:   65535,
		MaxSessions:    1000,
		InternalCIDR:   "192.0.2.0/24",
	}
	return cfg
}

func desiredDoc(version string) *gwstate.DesiredConfig {
	return &gwstate.DesiredConfig{
		GatewayID: "reconcile-gw",
		Version:   version,
		LoadBalancer: &gwstate.DesiredLoadBalancer{VIPs: []gwstate.DesiredVIP{
			{Address: "198.51.100.10", Port: 443, Protocol: "tcp",
				Backends: []gwstate.DesiredBackend{{Address: "198.51.100.105", Port: 8443, Weight: 2}, {Address: "198.51.100.106", Port: 8443}}},
			{Address: "198.51.100.20", Port: 80, Protocol: "tcp",
				Backends: []gwstate.DesiredBackend{{Address: "198.51.100.107", Port: 8080}}},
		}},
		NAT: &gwstate.DesiredNAT{
			SNATInternalCIDR: "192.0.2.0/24",
			DNAT:             []gwstate.DesiredDNAT{{Protocol: "tcp", External: "203.0.113.10:2222", Internal: "192.0.2.5:22"}},
		},
	}
}

func vipAddrs(gw *Gateway) map[string]int {
	out := map[string]int{}
	svc, ok := gw.LBService()
	if !ok {
		return out
	}
	for _, s := range svc.ListVIPs() {
		out[netip.AddrPortFrom(s.VIP.Address, s.VIP.Port).String()] = len(s.VIP.Backends)
	}
	return out
}

func TestApply_BringsServicesToTheDesiredState(t *testing.T) {
	gw := startGateway(t, reconcileGatewayConfig())
	defer gw.Stop(context.Background())
	now := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	gw.desired.now = func() time.Time { return now }

	require.NoError(t, gw.Apply(context.Background(), desiredDoc("rev-1")))

	state := gw.DesiredConfigState()
	assert.Equal(t, "rev-1", state.Version)
	assert.Equal(t, now, state.AppliedAt)
	assert.Empty(t, state.LastError)
	assert.Equal(t, map[string]int{"198.51.100.10:443": 2, "198.51.100.20:80": 1}, vipAddrs(gw))

	nat, ok := gw.NATService()
	require.True(t, ok)
	prefix, enabled := nat.SNATPrefix()
	assert.True(t, enabled)
	assert.Equal(t, "192.0.2.0/24", prefix.String())
	rules := nat.DNATRules()
	require.Len(t, rules, 1)
	assert.Equal(t, "192.0.2.5:22", rules[0].Internal.String())

	// The snapshot carries the state.
	assert.Equal(t, "rev-1", gw.Snapshot().DesiredConfig.Version)
}

// TestApply_VIPsOfBothFamilies: a service with both IP versions is two VIPs of
// the document. The next revision writes the IPv6 addresses another way, which
// is the same configuration, so nothing on the bridge is touched.
func TestApply_VIPsOfBothFamilies(t *testing.T) {
	cfg := reconcileGatewayConfig()
	gw := startGateway(t, cfg)
	defer gw.Stop(context.Background())
	doc := func(version, vip, backend string) *gwstate.DesiredConfig {
		return &gwstate.DesiredConfig{
			GatewayID: "reconcile-gw",
			Version:   version,
			LoadBalancer: &gwstate.DesiredLoadBalancer{VIPs: []gwstate.DesiredVIP{
				{Address: "198.51.100.10", Port: 443, Protocol: "tcp", Algorithm: "hash",
					Backends: []gwstate.DesiredBackend{{Address: "198.51.100.105", Port: 8443}}},
				{Address: vip, Port: 443, Protocol: "tcp", Algorithm: "hash",
					Backends: []gwstate.DesiredBackend{{Address: backend, Port: 8443}}},
			}},
		}
	}
	want := map[string]int{"198.51.100.10:443": 1, "[2001:db8::10]:443": 1}

	require.NoError(t, gw.Apply(context.Background(), doc("rev-1", "2001:db8::10", "2001:db8:1::5")))
	assert.Equal(t, want, vipAddrs(gw))

	controller := cfg.Runtime.Controller.(*fakeFlowController)
	bridge := cfg.Runtime.OVS.(*fakeOVSClient)
	groups := cfg.Runtime.Groups.(*fakeGroupClient)
	installs, deletes, programmed := len(controller.installs), len(bridge.strictDeletes), maps.Clone(groups.groups)

	require.NoError(t, gw.Apply(context.Background(), doc("rev-2", "2001:0DB8:0:0::0010", "2001:db8:1:0:0:0:0:5")))
	assert.Equal(t, "rev-2", gw.DesiredConfigState().Version, "the second document is applied, not skipped")
	assert.Equal(t, want, vipAddrs(gw))
	assert.Len(t, controller.installs, installs, "no flow is installed again")
	assert.Len(t, bridge.strictDeletes, deletes, "no flow is deleted")
	assert.True(t, maps.Equal(programmed, groups.groups), "no group is programmed again")
}

// markBackendsDown reports the first backend of every VIP of doc as down. A
// VIP that is removed and added again loses the mark.
func markBackendsDown(t *testing.T, gw *Gateway, doc *gwstate.DesiredConfig) *loadbalancer.Service {
	t.Helper()
	svc, ok := gw.LBService()
	require.True(t, ok)
	for _, vip := range doc.LoadBalancer.VIPs {
		backend := vip.Backends[0]
		require.NoError(t, svc.SetBackendHealth(context.Background(), vip.Protocol,
			netip.AddrPortFrom(netip.MustParseAddr(vip.Address), vip.Port),
			netip.AddrPortFrom(netip.MustParseAddr(backend.Address), backend.Port), false))
	}
	return svc
}

// TestApply_VIPsOfBothFamiliesWithoutAnAlgorithm: a service gets an address of
// each family and names no algorithm. A later document that writes the same
// IPv6 addresses another way changes neither VIP.
func TestApply_VIPsOfBothFamiliesWithoutAnAlgorithm(t *testing.T) {
	gw := startGateway(t, reconcileGatewayConfig())
	defer gw.Stop(context.Background())
	doc := func(version, vip, backend string) *gwstate.DesiredConfig {
		d := desiredDoc(version)
		d.LoadBalancer.VIPs = append(d.LoadBalancer.VIPs[:1], gwstate.DesiredVIP{
			Address: vip, Port: 443, Protocol: "tcp",
			Backends: []gwstate.DesiredBackend{{Address: backend, Port: 8443}},
		})
		return d
	}
	first := doc("rev-1", "2001:db8::10", "2001:db8:1::5")
	require.NoError(t, gw.Apply(context.Background(), first))
	require.Equal(t, map[string]int{"198.51.100.10:443": 2, "[2001:db8::10]:443": 1}, vipAddrs(gw))
	svc := markBackendsDown(t, gw, first)
	before := svc.ListVIPs()

	require.NoError(t, gw.Apply(context.Background(), doc("rev-2", "2001:DB8:0:0::10", "2001:0db8:0001::0005")))
	assert.Equal(t, "rev-2", gw.DesiredConfigState().Version)
	assert.ElementsMatch(t, before, svc.ListVIPs())
}

// TestApply_AVIPWithoutAnAlgorithmFollowsTheConfiguredDefault: with
// round-robin as the configured default, a VIP that names no algorithm stays
// as it is under a new document version, also when that version names the
// default.
func TestApply_AVIPWithoutAnAlgorithmFollowsTheConfiguredDefault(t *testing.T) {
	cfg := reconcileGatewayConfig()
	cfg.LoadBalancer.Algorithm = loadbalancer.AlgorithmRoundRobin
	gw := startGateway(t, cfg)
	defer gw.Stop(context.Background())
	first := desiredDoc("rev-1")
	require.NoError(t, gw.Apply(context.Background(), first))
	svc := markBackendsDown(t, gw, first)
	before := svc.ListVIPs()
	require.Len(t, before, 2)
	for _, status := range before {
		require.Equal(t, loadbalancer.AlgorithmRoundRobin, status.VIP.Algorithm)
	}
	bridge := cfg.Runtime.OVS.(*fakeOVSClient)
	deletes := len(bridge.strictDeletes)

	require.NoError(t, gw.Apply(context.Background(), desiredDoc("rev-2")))
	assert.Equal(t, "rev-2", gw.DesiredConfigState().Version)
	assert.ElementsMatch(t, before, svc.ListVIPs())

	named := desiredDoc("rev-3")
	named.LoadBalancer.VIPs[0].Algorithm = loadbalancer.AlgorithmRoundRobin
	require.NoError(t, gw.Apply(context.Background(), named))
	assert.Equal(t, "rev-3", gw.DesiredConfigState().Version)
	assert.ElementsMatch(t, before, svc.ListVIPs())
	assert.Len(t, bridge.strictDeletes, deletes, "no flow is deleted")
}

// TestApply_AChangedAlgorithmReplacesTheVIP: a document that names another
// algorithm than the one a VIP runs with replaces that VIP and no other, and
// one that names none again brings the default back.
func TestApply_AChangedAlgorithmReplacesTheVIP(t *testing.T) {
	cfg := reconcileGatewayConfig()
	cfg.LoadBalancer.Algorithm = loadbalancer.AlgorithmRoundRobin
	gw := startGateway(t, cfg)
	defer gw.Stop(context.Background())
	first := desiredDoc("rev-1")
	require.NoError(t, gw.Apply(context.Background(), first))
	svc := markBackendsDown(t, gw, first)
	changed, other := netip.MustParseAddrPort("198.51.100.10:443"), netip.MustParseAddrPort("198.51.100.20:80")
	untouched, err := svc.GetVIP(loadbalancer.ProtocolTCP, other)
	require.NoError(t, err)

	for _, step := range []struct{ version, named, want string }{
		{"rev-2", loadbalancer.AlgorithmHash, loadbalancer.AlgorithmHash},
		{"rev-3", "", loadbalancer.AlgorithmRoundRobin},
	} {
		next := desiredDoc(step.version)
		next.LoadBalancer.VIPs[0].Algorithm = step.named
		require.NoError(t, gw.Apply(context.Background(), next))
		status, err := svc.GetVIP(loadbalancer.ProtocolTCP, changed)
		require.NoError(t, err)
		assert.Equal(t, step.want, status.VIP.Algorithm, step.version)
		got, err := svc.GetVIP(loadbalancer.ProtocolTCP, other)
		require.NoError(t, err)
		assert.Equal(t, untouched, got, step.version)
	}
}

func TestApply_SameVersionIsANoOp(t *testing.T) {
	gw := startGateway(t, reconcileGatewayConfig())
	defer gw.Stop(context.Background())
	require.NoError(t, gw.Apply(context.Background(), desiredDoc("rev-1")))
	applied := gw.DesiredConfigState().AppliedAt

	// A document with the same version but different content is not
	// re-applied: the version is the control plane's contract.
	changed := desiredDoc("rev-1")
	changed.LoadBalancer.VIPs = changed.LoadBalancer.VIPs[:1]
	require.NoError(t, gw.Apply(context.Background(), changed))
	assert.Equal(t, applied, gw.DesiredConfigState().AppliedAt)
	assert.Len(t, vipAddrs(gw), 2, "the same version must not be re-applied")
}

func TestApply_ContentVersionDrivesReapplyWhenUnset(t *testing.T) {
	gw := startGateway(t, reconcileGatewayConfig())
	defer gw.Stop(context.Background())
	first := desiredDoc("")
	require.NoError(t, gw.Apply(context.Background(), first))
	assert.Equal(t, first.ContentVersion(), gw.DesiredConfigState().Version)

	second := desiredDoc("")
	second.LoadBalancer.VIPs = second.LoadBalancer.VIPs[:1]
	require.NoError(t, gw.Apply(context.Background(), second))
	assert.Equal(t, second.ContentVersion(), gw.DesiredConfigState().Version)
	assert.Equal(t, map[string]int{"198.51.100.10:443": 2}, vipAddrs(gw), "the removed VIP is gone")
}

func TestApply_ChangesBackendsAlgorithmAndNAT(t *testing.T) {
	gw := startGateway(t, reconcileGatewayConfig())
	defer gw.Stop(context.Background())
	require.NoError(t, gw.Apply(context.Background(), desiredDoc("rev-1")))

	next := desiredDoc("rev-2")
	next.LoadBalancer.VIPs[0].Backends = []gwstate.DesiredBackend{{Address: "198.51.100.109", Port: 8443}}
	next.LoadBalancer.VIPs[1].Algorithm = "round-robin"
	next.NAT.SNATInternalCIDR = "192.0.2.128/25"
	next.NAT.DNAT = []gwstate.DesiredDNAT{
		{Protocol: "tcp", External: "203.0.113.10:2222", Internal: "192.0.2.6:22"}, // retargeted
		{Protocol: "udp", External: "203.0.113.10:5353", Internal: "192.0.2.7:53"}, // new
	}
	require.NoError(t, gw.Apply(context.Background(), next))

	assert.Equal(t, map[string]int{"198.51.100.10:443": 1, "198.51.100.20:80": 1}, vipAddrs(gw))
	svc, _ := gw.LBService()
	status, err := svc.GetVIP("tcp", netip.MustParseAddrPort("198.51.100.20:80"))
	require.NoError(t, err)
	assert.Equal(t, "round-robin", status.VIP.Algorithm)

	nat, _ := gw.NATService()
	prefix, enabled := nat.SNATPrefix()
	assert.True(t, enabled)
	assert.Equal(t, "192.0.2.128/25", prefix.String())
	targets := map[string]string{}
	for _, r := range nat.DNATRules() {
		targets[r.Protocol+"/"+r.External.String()] = r.Internal.String()
	}
	assert.Equal(t, map[string]string{"tcp/203.0.113.10:2222": "192.0.2.6:22", "udp/203.0.113.10:5353": "192.0.2.7:53"}, targets)

	// Disabling SNAT and clearing DNAT is a state too.
	off := desiredDoc("rev-3")
	off.NAT = &gwstate.DesiredNAT{}
	require.NoError(t, gw.Apply(context.Background(), off))
	_, enabled = nat.SNATPrefix()
	assert.False(t, enabled)
	assert.Empty(t, nat.DNATRules())
}

func TestApply_SectionForAnInactiveServiceIsATypedError(t *testing.T) {
	cfg := reconcileGatewayConfig()
	cfg.NAT = nil
	gw := startGateway(t, cfg)
	defer gw.Stop(context.Background())

	err := gw.Apply(context.Background(), desiredDoc("rev-1"))
	var failed *ErrDesiredApplyFailed
	require.True(t, errors.As(err, &failed), "got %v", err)
	assert.Equal(t, gwstate.SectionNAT, failed.Section)
	var inactive *ErrServiceNotActive
	assert.True(t, errors.As(err, &inactive))

	state := gw.DesiredConfigState()
	assert.Empty(t, state.Version, "a partially applied version is not recorded as applied")
	assert.Contains(t, state.LastError, "nat")
	assert.False(t, state.AttemptedAt.IsZero())
	// The section that could be applied was applied.
	assert.Len(t, vipAddrs(gw), 2)
}

// TestApply_AChildAppliesOnlyTheSectionsOfItsServices: the supervisor sends
// the vpn child the whole document (#557); the load-balancer and NAT sections
// belong to the datapath child, so the vpn child leaves them alone rather than
// failing them as inactive services.
func TestApply_AChildAppliesOnlyTheSectionsOfItsServices(t *testing.T) {
	cfg := reconcileGatewayConfig()
	cfg.HostedServices = []string{ServiceManagementVPN}
	gw := startGateway(t, cfg)
	defer gw.Stop(context.Background())

	require.NoError(t, gw.Apply(context.Background(), desiredDoc("rev-1")))
	state := gw.DesiredConfigState()
	assert.Equal(t, "rev-1", state.Version)
	assert.Empty(t, state.LastError)
	assert.Empty(t, vipAddrs(gw), "no load balancer runs in this child")
	_, natActive := gw.NATService()
	assert.False(t, natActive, "no NAT runs in this child")
}

func TestApply_RejectsAnInvalidDocument(t *testing.T) {
	gw := startGateway(t, reconcileGatewayConfig())
	defer gw.Stop(context.Background())
	bad := desiredDoc("rev-1")
	bad.NAT.DNAT[0].External = "nope"
	err := gw.Apply(context.Background(), bad)
	require.True(t, gwstate.IsDesiredConfigRejection(err), "got %v", err)
	assert.Contains(t, gw.DesiredConfigState().LastError, "nat.dnat[0].external")
	assert.Empty(t, gw.DesiredConfigState().Version)
}

func TestApply_EmptyDocumentTouchesNothing(t *testing.T) {
	gw := startGateway(t, reconcileGatewayConfig())
	defer gw.Stop(context.Background())
	before := vipAddrs(gw)
	require.NoError(t, gw.Apply(context.Background(), &gwstate.DesiredConfig{GatewayID: "reconcile-gw", Version: "empty"}))
	assert.Equal(t, before, vipAddrs(gw))
	assert.Equal(t, "empty", gw.DesiredConfigState().Version)
}
