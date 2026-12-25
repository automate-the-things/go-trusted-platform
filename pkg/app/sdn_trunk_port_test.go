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

package app

import (
	"context"
	"errors"
	"net"
	"sort"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeTrunkOVSClient is an in-memory OVSDB for bond, trunk and zone port
// bring-up: port names are global and each port sits on one bridge, as in
// OVS. Any other method panics on the nil embedded interface.
type fakeTrunkOVSClient struct {
	ovs.ClientInterface
	portBridge    map[string]string            // port name -> bridge holding it
	bridges       map[string]bool              // bridges that exist
	created       []string                     // bridges created
	createOpts    map[string]ovs.BridgeOptions // options each bridge was created with
	ports         []string                     // "<bridge> <port>" added
	bonds         []string
	types         map[string]string
	tags          map[string]int64
	addPortErr    error
	createErr     error
	getBridgeErr  error // GetBridge fails with this (a failed OVSDB read)
	getPortMisses int   // GetPort reports not-found this many times first
}

func newFakeTrunkOVS(bridges ...string) *fakeTrunkOVSClient {
	f := &fakeTrunkOVSClient{
		portBridge: map[string]string{},
		createOpts: map[string]ovs.BridgeOptions{},
		bridges:    map[string]bool{},
		types:      map[string]string{},
		tags:       map[string]int64{},
	}
	for _, b := range bridges {
		f.bridges[b] = true
	}
	return f
}

func (f *fakeTrunkOVSClient) GetPort(_ context.Context, name string) (*ovs.Port, error) {
	if f.getPortMisses > 0 {
		f.getPortMisses--
		return nil, ovs.ErrPortNotFound
	}
	if _, ok := f.portBridge[name]; ok {
		return &ovs.Port{Name: name, UUID: "uuid-" + name}, nil
	}
	return nil, ovs.ErrPortNotFound
}

func (f *fakeTrunkOVSClient) AddPort(_ context.Context, bridge, name string) (*ovs.Port, error) {
	if f.addPortErr != nil {
		return nil, f.addPortErr
	}
	if !f.bridges[bridge] {
		return nil, ovs.ErrBridgeNotFound
	}
	if _, ok := f.portBridge[name]; ok {
		return nil, ovs.ErrPortExists
	}
	f.portBridge[name] = bridge
	f.ports = append(f.ports, bridge+" "+name)
	return &ovs.Port{Name: name, UUID: "uuid-" + name}, nil
}

func (f *fakeTrunkOVSClient) AddBond(_ context.Context, bridge, bondName string, _ []string, _, _ string) (*ovs.Port, error) {
	f.portBridge[bondName] = bridge
	f.bonds = append(f.bonds, bondName)
	return &ovs.Port{Name: bondName}, nil
}

func (f *fakeTrunkOVSClient) GetBridge(_ context.Context, name string) (*ovs.Bridge, error) {
	if f.getBridgeErr != nil {
		return nil, f.getBridgeErr
	}
	if !f.bridges[name] {
		return nil, ovs.ErrBridgeNotFound
	}
	b := &ovs.Bridge{Name: name}
	for port, on := range f.portBridge {
		if on == name {
			b.Ports = append(b.Ports, "uuid-"+port)
		}
	}
	return b, nil
}

func (f *fakeTrunkOVSClient) CreateBridgeWithOptions(_ context.Context, name string, opts *ovs.BridgeOptions) (*ovs.Bridge, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	if f.bridges[name] {
		return nil, ovs.ErrBridgeExists
	}
	f.bridges[name] = true
	f.created = append(f.created, name)
	if opts != nil {
		f.createOpts[name] = *opts
	}
	return &ovs.Bridge{Name: name}, nil
}

func (f *fakeTrunkOVSClient) SetInterfaceType(_ context.Context, name, ifType string) error {
	f.types[name] = ifType
	return nil
}

func (f *fakeTrunkOVSClient) SetPortVLAN(_ context.Context, name string, tag int64) error {
	f.tags[name] = tag
	return nil
}

// TestCreateOVSBond_OneMemberAddsATrunkPort: the one-member ovs bond the
// installer accepts (#3263) comes up as a plain port under the member's
// name on its bridge, with no bond; a bond of two stays a bond.
func TestCreateOVSBond_OneMemberAddsATrunkPort(t *testing.T) {
	a := newDADTestApp(t)
	client := newFakeTrunkOVS("br-sdn")
	a.ovsClient = client

	trunk := &installer.BondConfig{Name: "bond0", Type: installer.BondTypeOVS, Bridge: "br-sdn", Mode: "active-backup", Interfaces: []string{"eth0"}}
	require.NoError(t, a.createOVSBond(context.Background(), "br-sdn", trunk))
	assert.Equal(t, []string{"br-sdn eth0"}, client.ports)
	assert.Empty(t, client.bonds)

	pair := &installer.BondConfig{Name: "bond1", Type: installer.BondTypeOVS, Mode: "balance-tcp", Interfaces: []string{"eth1", "eth2"}}
	require.NoError(t, a.createOVSBond(context.Background(), "br-sdn", pair))
	assert.Equal(t, []string{"bond1"}, client.bonds)
	assert.Len(t, client.ports, 1)
}

// TestCreateOVSBond_OneMemberTrunkIdempotent keeps a trunk port already on
// its bridge, also when AddPort reports ErrPortExists after a GetPort miss.
func TestCreateOVSBond_OneMemberTrunkIdempotent(t *testing.T) {
	a := newDADTestApp(t)
	trunk := &installer.BondConfig{Name: "bond0", Type: installer.BondTypeOVS, Bridge: "br-sdn", Interfaces: []string{"eth0"}}

	client := newFakeTrunkOVS("br-sdn")
	client.portBridge["eth0"] = "br-sdn"
	a.ovsClient = client
	require.NoError(t, a.createOVSBond(context.Background(), "br-sdn", trunk))
	assert.Empty(t, client.ports)

	client.getPortMisses = 1
	require.NoError(t, a.createOVSBond(context.Background(), "br-sdn", trunk))
	assert.Empty(t, client.ports)

	failing := newFakeTrunkOVS("br-sdn")
	failing.addPortErr = errors.New("ovsdb down")
	a.ovsClient = failing
	require.Error(t, a.createOVSBond(context.Background(), "br-sdn", trunk))
}

// TestCreateOVSBond_OneMemberTrunkOnAnotherBridgeRefused (#3270): OVS port
// names are global, so a member already attached to another bridge is
// refused, whether GetPort finds it or AddPort reports ErrPortExists; it is
// never reported as up on the requested bridge.
func TestCreateOVSBond_OneMemberTrunkOnAnotherBridgeRefused(t *testing.T) {
	a := newDADTestApp(t)
	trunk := &installer.BondConfig{Name: "bond0", Type: installer.BondTypeOVS, Bridge: "br-sdn", Interfaces: []string{"eth0"}}

	for _, misses := range []int{0, 1} {
		client := newFakeTrunkOVS("br-sdn", "br-other")
		client.portBridge["eth0"] = "br-other"
		client.getPortMisses = misses
		a.ovsClient = client

		err := a.createOVSBond(context.Background(), "br-sdn", trunk)
		var target ErrSDNTrunkPortElsewhere
		require.ErrorAs(t, err, &target, "GetPort misses %d", misses)
		assert.Equal(t, ErrSDNTrunkPortElsewhere{Port: "eth0", Bridge: "br-sdn"}, target)
		assert.Contains(t, err.Error(), "another bridge")
		assert.Empty(t, client.ports)
		assert.Equal(t, "br-other", client.portBridge["eth0"])
	}
}

// TestCreateOVSBond_EmptyOrNamelessMemberRefused keeps the member-count
// error for a bond with no member or an empty member name.
func TestCreateOVSBond_EmptyOrNamelessMemberRefused(t *testing.T) {
	a := newDADTestApp(t)
	client := newFakeTrunkOVS("br-sdn")
	a.ovsClient = client
	for _, members := range [][]string{nil, {""}} {
		err := a.createOVSBond(context.Background(), "br-sdn", &installer.BondConfig{Name: "bond0", Interfaces: members})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "needs at least 2 member interfaces")
	}
	assert.Empty(t, client.ports)
	assert.Empty(t, client.bonds)
}

// TestCreateOVSBond_OneMemberNotATrunkRefused: a one-member bond that does not
// write out type ovs, or names no bridge, is not a trunk; it keeps the
// two-member refusal and adds nothing to the bridge.
func TestCreateOVSBond_OneMemberNotATrunkRefused(t *testing.T) {
	for name, bond := range map[string]installer.BondConfig{
		"no type":    {Name: "bond0", Bridge: "br-sdn", Interfaces: []string{"eth0"}},
		"linux type": {Name: "bond0", Type: installer.BondTypeLinux, Bridge: "br-sdn", Interfaces: []string{"eth0"}},
		"no bridge":  {Name: "bond0", Type: installer.BondTypeOVS, Interfaces: []string{"eth0"}},
	} {
		t.Run(name, func(t *testing.T) {
			a := newDADTestApp(t)
			client := newFakeTrunkOVS("br-sdn")
			a.ovsClient = client
			err := a.createOVSBond(context.Background(), "br-sdn", &bond)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "needs at least 2 member interfaces")
			assert.Empty(t, client.ports)
			assert.Empty(t, client.bonds)
		})
	}
}

// TestZoneAddresses_OneMemberTrunkBond: the zone VLANs of a one-member
// trunk bond resolve to zone ports on its bridge exactly as a bond's do.
func TestZoneAddresses_OneMemberTrunkBond(t *testing.T) {
	a := zoneAddressApp(t)
	a.NetworkConfig.Bonds[0].Interfaces = []string{"eth6"}
	addrs, err := a.zoneAddresses()
	require.NoError(t, err)
	require.Len(t, addrs, 2)
	for _, za := range addrs {
		assert.Equal(t, "br-fabric", za.bridge)
		assert.Equal(t, zonePortName(za.vlan), za.port)
		assert.NotZero(t, za.vlan)
	}
	assert.NotEqual(t, addrs[0].vlan, addrs[1].vlan)
}

// TestInitOVSBonds_OneMemberTrunkUp: the daemon startup path brings the
// one-member trunk up on its bridge instead of failing the bond.
func TestInitOVSBonds_OneMemberTrunkUp(t *testing.T) {
	a := newDADTestApp(t)
	client := newFakeTrunkOVS("br-sdn")
	a.ovsClient = client
	a.NetworkConfig = &installer.NetworkConfig{
		Bonds: []installer.BondConfig{{
			Name: "bond0", Type: installer.BondTypeOVS, Bridge: "br-sdn", Mode: "active-backup",
			Interfaces: []string{"eth0"},
		}},
	}
	require.NoError(t, a.initOVSBonds(context.Background()))
	assert.Equal(t, []string{"br-sdn eth0"}, client.ports)
	assert.Empty(t, client.bonds)
	assert.Empty(t, client.created, "an existing bridge is kept")
}

// TestInitOVSBonds_CreatesADeclaredBridge (#3270): a bond on a bridge other
// than sdn.ovs.bridge (one declared in network.bridges, for which the
// installer writes only a comment) gets its bridge created at startup before
// the trunk is added; sdn.ovs.bridge itself is left to initOVSBridge.
func TestInitOVSBonds_CreatesADeclaredBridge(t *testing.T) {
	a := zoneAddressApp(t)
	a.SDNConfig.OVS.Datapath = "netdev"
	a.SDNConfig.OVS.Protocols = []string{"OpenFlow13", "OpenFlow15"}
	client := newFakeTrunkOVS("br-fabric")
	a.ovsClient = client
	a.NetworkConfig = &installer.NetworkConfig{
		Bridges: []installer.BridgeConfig{{Name: "br-lan", Type: installer.BridgeTypeOVS}},
		Bonds: []installer.BondConfig{
			{Name: "bond0", Type: installer.BondTypeOVS, Bridge: "br-lan", Interfaces: []string{"eth0"}},
			{Name: "bond1", Type: installer.BondTypeOVS, Bridge: "br-fabric", Interfaces: []string{"eth1"}},
		},
	}
	require.NoError(t, a.initOVSBonds(context.Background()))
	assert.Equal(t, []string{"br-lan"}, client.created)
	assert.Equal(t, []string{"br-lan eth0", "br-fabric eth1"}, client.ports)
	// The secondary bridge gets the datapath and protocols of sdn.ovs, so
	// a netdev host does not end up with a kernel-datapath bridge.
	assert.Equal(t, map[string]ovs.BridgeOptions{
		"br-lan": {DatapathType: "netdev", Protocols: []string{"OpenFlow13", "OpenFlow15"}},
	}, client.createOpts)

	// A bridge that cannot be created fails its bond, not silently.
	failing := newFakeTrunkOVS("br-fabric")
	failing.createErr = errors.New("ovsdb down")
	a.ovsClient = failing
	err := a.initOVSBonds(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bond0")
	assert.Equal(t, []string{"br-fabric eth1"}, failing.ports)
}

// TestInitOVSBonds_CreatesADeclaredBridgeWithNoType: a bridge declared in
// network.bridges with no type is an ovs bridge (the installer's default and
// leaves its creation to platformd), so startup creates it and attaches the
// bond to it.
func TestInitOVSBonds_CreatesADeclaredBridgeWithNoType(t *testing.T) {
	a := zoneAddressApp(t)
	client := newFakeTrunkOVS("br-fabric")
	a.ovsClient = client
	a.NetworkConfig = &installer.NetworkConfig{
		Bridges: []installer.BridgeConfig{{Name: "br-lan"}},
		Bonds: []installer.BondConfig{
			{Name: "bond0", Type: installer.BondTypeOVS, Bridge: "br-lan", Interfaces: []string{"eth0", "eth1"}},
		},
	}
	require.NoError(t, a.initOVSBonds(context.Background()))
	assert.Equal(t, []string{"br-lan"}, client.created)
	assert.Equal(t, []string{"bond0"}, client.bonds)
	assert.Equal(t, "br-lan", client.portBridge["bond0"], "the bond sits on the created bridge")
}

// TestEnsureOVSBondBridge_LookupFailureKept: only a confirmed miss
// (ovs.ErrBridgeNotFound) goes on to the declaration check. A failed OVSDB
// read is returned as such: an undeclared bridge is not reported as
// undeclared, and a declared one is not created on an unconfirmed miss.
func TestEnsureOVSBondBridge_LookupFailureKept(t *testing.T) {
	readErr := errors.New("ovsdb read timed out")
	for _, bridges := range [][]installer.BridgeConfig{nil, {{Name: "br-lan", Type: installer.BridgeTypeOVS}}} {
		a := zoneAddressApp(t)
		client := newFakeTrunkOVS("br-lan")
		client.getBridgeErr = readErr
		a.ovsClient = client
		a.NetworkConfig = &installer.NetworkConfig{Bridges: bridges}

		err := a.ensureOVSBondBridge(context.Background(), "br-lan")
		require.ErrorIs(t, err, readErr, "declared=%v", bridges != nil)
		var undeclared ErrSDNBondBridgeUndeclared
		assert.False(t, errors.As(err, &undeclared), "a failed read is not a missing bridge")
		assert.Empty(t, client.created)
	}
}

// TestInitOVSBonds_UndeclaredBridgeNotCreated: startup creates a missing
// bond bridge only when network.bridges declares it as ovs. A misspelled
// target, or one declared as a Linux bridge, fails its bond with no switch
// created and no NIC attached; an existing OVS bridge is used as it is.
func TestInitOVSBonds_UndeclaredBridgeNotCreated(t *testing.T) {
	cases := []struct {
		name     string
		bridges  []installer.BridgeConfig
		wantType installer.BridgeType
	}{
		{name: "not declared", bridges: []installer.BridgeConfig{{Name: "br-lan", Type: installer.BridgeTypeOVS}}},
		{name: "declared linux", bridges: []installer.BridgeConfig{{Name: "br-lnx", Type: installer.BridgeTypeLinux}}, wantType: installer.BridgeTypeLinux},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := zoneAddressApp(t)
			client := newFakeTrunkOVS("br-fabric")
			a.ovsClient = client
			a.NetworkConfig = &installer.NetworkConfig{
				Bridges: tc.bridges,
				Bonds: []installer.BondConfig{
					{Name: "bond0", Type: installer.BondTypeOVS, Bridge: "br-lnx", Interfaces: []string{"eth0", "eth1"}},
					{Name: "bond1", Type: installer.BondTypeOVS, Bridge: "br-fabric", Interfaces: []string{"eth2", "eth3"}},
				},
			}
			err := a.initOVSBonds(context.Background())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "bond0")
			var target ErrSDNBondBridgeUndeclared
			require.ErrorAs(t, err, &target)
			assert.Equal(t, ErrSDNBondBridgeUndeclared{Bridge: "br-lnx", Type: tc.wantType}, target)
			assert.Empty(t, client.created)
			assert.Equal(t, []string{"bond1"}, client.bonds, "only the bond on the existing bridge comes up")
		})
	}

	// A bridge OVS already holds is accepted with no declaration.
	a := zoneAddressApp(t)
	client := newFakeTrunkOVS("br-fabric", "br-old")
	a.ovsClient = client
	a.NetworkConfig = &installer.NetworkConfig{
		Bonds: []installer.BondConfig{
			{Name: "bond0", Type: installer.BondTypeOVS, Bridge: "br-old", Interfaces: []string{"eth0", "eth1"}},
		},
	}
	require.NoError(t, a.initOVSBonds(context.Background()))
	assert.Empty(t, client.created)
	assert.Equal(t, []string{"bond0"}, client.bonds)
}

// TestInitSDNLinks_TrunkCarriesTaggedZonePorts (#3270, docs/plans/2614.md
// slice 2 acceptance): link setup of a gateway-style one-member trunk with
// zone entries puts the physical uplink and one internal port per zone,
// tagged with the plan's VLAN of that zone, on the same bridge — a bridge
// startup creates because it is not sdn.ovs.bridge.
func TestInitSDNLinks_TrunkCarriesTaggedZonePorts(t *testing.T) {
	a := zoneAddressApp(t)
	a.SDNConfig.OVS.Datapath = "netdev"
	a.SDNConfig.OVS.Protocols = []string{"OpenFlow13"}
	client := newFakeTrunkOVS()
	original := initOVSBridgeFn
	initOVSBridgeFn = func(app *App, _ context.Context) error {
		client.bridges[app.SDNConfig.OVS.Bridge] = true
		app.ovsClient = client
		return nil
	}
	t.Cleanup(func() { initOVSBridgeFn = original })
	assigned := stubBridgeNetlink(t)
	stubProbe(t, func(context.Context, string, net.IP) error { return nil })

	a.NetworkConfig.Bridges = []installer.BridgeConfig{{Name: "br-lan", Type: installer.BridgeTypeOVS}}
	a.NetworkConfig.Bonds[0].Bridge = "br-lan"
	a.NetworkConfig.Bonds[0].Interfaces = []string{"eth0"}

	require.NoError(t, a.initSDNLinks(context.Background()))
	assert.True(t, a.sdnLinksUp)

	// Environment 18: fabric is VLAN 1801, control-plane VLAN 1806.
	got := append([]string(nil), client.ports...)
	sort.Strings(got)
	assert.Equal(t, []string{"br-lan eth0", "br-lan zone1801", "br-lan zone1806"}, got)
	assert.Equal(t, []string{"br-lan"}, client.created)
	assert.Equal(t, ovs.BridgeOptions{DatapathType: "netdev", Protocols: []string{"OpenFlow13"}}, client.createOpts["br-lan"])
	assert.Equal(t, map[string]int64{"zone1801": 1801, "zone1806": 1806}, client.tags)
	assert.Equal(t, map[string]string{"zone1801": "internal", "zone1806": "internal"}, client.types)
	_, tagged := client.tags["eth0"]
	assert.False(t, tagged, "the physical uplink is a trunk, untagged")
	assert.Equal(t, []string{"zone1801 198.18.1.10/24", "zone1806 198.18.6.10/24"}, *assigned)
}

// TestInitSDNLinks_ZonePortOnOldBridgeRefused: when the trunk moves to a new
// bridge and a zone port is left on the old one, startup does not retag or
// address it there (the address would have no path through the new uplink)
// and the links are not reported up.
func TestInitSDNLinks_ZonePortOnOldBridgeRefused(t *testing.T) {
	a := zoneAddressApp(t)
	client := newFakeTrunkOVS()
	original := initOVSBridgeFn
	initOVSBridgeFn = func(app *App, _ context.Context) error {
		client.bridges[app.SDNConfig.OVS.Bridge] = true
		app.ovsClient = client
		return nil
	}
	t.Cleanup(func() { initOVSBridgeFn = original })
	assigned := stubBridgeNetlink(t)
	stubProbe(t, func(context.Context, string, net.IP) error { return nil })

	// zone1801 is left on br-fabric from before the trunk moved to br-lan.
	client.portBridge["zone1801"] = "br-fabric"
	a.NetworkConfig.Bridges = []installer.BridgeConfig{{Name: "br-lan", Type: installer.BridgeTypeOVS}}
	a.NetworkConfig.Bonds[0].Bridge = "br-lan"
	a.NetworkConfig.Bonds[0].Interfaces = []string{"eth0"}

	err := a.initSDNLinks(context.Background())
	require.Error(t, err)
	var target ErrSDNZonePortElsewhere
	require.ErrorAs(t, err, &target)
	assert.Equal(t, ErrSDNZonePortElsewhere{Port: "zone1801", Bridge: "br-lan"}, target)
	assert.False(t, a.sdnLinksUp)

	assert.Equal(t, "br-fabric", client.portBridge["zone1801"])
	_, tagged := client.tags["zone1801"]
	assert.False(t, tagged, "the port on the old bridge is not retagged")
	_, typed := client.types["zone1801"]
	assert.False(t, typed)
	assert.Equal(t, []string{"zone1806 198.18.6.10/24"}, *assigned)
}

// TestEnsureZonePort_OnAnotherBridge: a zone port found on another bridge,
// by GetPort or after AddPort reports ErrPortExists, is refused untouched;
// one already on its bridge is retagged in place.
func TestEnsureZonePort_OnAnotherBridge(t *testing.T) {
	za := zoneAddress{bridge: "br-lan", port: "zone1801", vlan: 1801, addr: "198.18.1.10/24"}

	for _, misses := range []int{0, 1} {
		client := newFakeTrunkOVS("br-lan", "br-fabric")
		client.portBridge["zone1801"] = "br-fabric"
		client.getPortMisses = misses
		err := ensureZonePort(context.Background(), client, za)
		var target ErrSDNZonePortElsewhere
		require.ErrorAs(t, err, &target, "misses=%d", misses)
		assert.Equal(t, ErrSDNZonePortElsewhere{Port: "zone1801", Bridge: "br-lan"}, target)
		assert.Empty(t, client.tags)
		assert.Empty(t, client.types)
	}

	client := newFakeTrunkOVS("br-lan")
	client.portBridge["zone1801"] = "br-lan"
	require.NoError(t, ensureZonePort(context.Background(), client, za))
	assert.Equal(t, map[string]int64{"zone1801": 1801}, client.tags)
	assert.Empty(t, client.ports, "the existing port is reused, not added again")
}

// TestEnsureZonePort_DestinationBridgeMissing: a zone port found on another
// bridge while the bond's bridge does not exist (startup refused to create
// an undeclared one) is refused with ErrSDNZonePortElsewhere, untouched; a
// failed OVSDB read of the bridge is returned as such.
func TestEnsureZonePort_DestinationBridgeMissing(t *testing.T) {
	za := zoneAddress{bridge: "br-lan", port: "zone1801", vlan: 1801, addr: "198.18.1.10/24"}

	client := newFakeTrunkOVS("br-fabric")
	client.portBridge["zone1801"] = "br-fabric"
	err := ensureZonePort(context.Background(), client, za)
	var target ErrSDNZonePortElsewhere
	require.ErrorAs(t, err, &target)
	assert.Equal(t, ErrSDNZonePortElsewhere{Port: "zone1801", Bridge: "br-lan"}, target)
	assert.Equal(t, "br-fabric", client.portBridge["zone1801"])
	assert.Empty(t, client.tags)
	assert.Empty(t, client.types)

	readErr := errors.New("ovsdb read timed out")
	failing := newFakeTrunkOVS("br-lan")
	failing.portBridge["zone1801"] = "br-lan"
	failing.getBridgeErr = readErr
	err = ensureZonePort(context.Background(), failing, za)
	require.ErrorIs(t, err, readErr)
	assert.False(t, errors.As(err, &target))
	assert.Empty(t, failing.tags)
}
