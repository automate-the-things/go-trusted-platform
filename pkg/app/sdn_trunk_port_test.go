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
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeTrunkOVSClient records the ports and bonds bond creation adds. Any
// other method panics on the nil embedded interface.
type fakeTrunkOVSClient struct {
	ovs.ClientInterface
	existing   map[string]bool
	ports      []string // "<bridge> <port>"
	bonds      []string
	addPortErr error
}

func (f *fakeTrunkOVSClient) GetPort(_ context.Context, name string) (*ovs.Port, error) {
	if f.existing[name] {
		return &ovs.Port{Name: name}, nil
	}
	return nil, errors.New("port not found")
}

func (f *fakeTrunkOVSClient) AddPort(_ context.Context, bridge, name string) (*ovs.Port, error) {
	if f.addPortErr != nil {
		return nil, f.addPortErr
	}
	f.ports = append(f.ports, bridge+" "+name)
	return &ovs.Port{Name: name}, nil
}

func (f *fakeTrunkOVSClient) AddBond(_ context.Context, _, bondName string, _ []string, _, _ string) (*ovs.Port, error) {
	f.bonds = append(f.bonds, bondName)
	return &ovs.Port{Name: bondName}, nil
}

// TestCreateOVSBond_OneMemberAddsATrunkPort: the one-member ovs bond the
// installer accepts (#3263) comes up as a plain port under the member's
// name on its bridge, with no bond; a bond of two stays a bond.
func TestCreateOVSBond_OneMemberAddsATrunkPort(t *testing.T) {
	a := newDADTestApp(t)
	client := &fakeTrunkOVSClient{}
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

// TestCreateOVSBond_OneMemberTrunkIdempotent keeps an existing trunk port
// and treats ErrPortExists as success.
func TestCreateOVSBond_OneMemberTrunkIdempotent(t *testing.T) {
	a := newDADTestApp(t)
	trunk := &installer.BondConfig{Name: "bond0", Type: installer.BondTypeOVS, Bridge: "br-sdn", Interfaces: []string{"eth0"}}

	client := &fakeTrunkOVSClient{existing: map[string]bool{"eth0": true}}
	a.ovsClient = client
	require.NoError(t, a.createOVSBond(context.Background(), "br-sdn", trunk))
	assert.Empty(t, client.ports)

	a.ovsClient = &fakeTrunkOVSClient{addPortErr: ovs.ErrPortExists}
	require.NoError(t, a.createOVSBond(context.Background(), "br-sdn", trunk))

	a.ovsClient = &fakeTrunkOVSClient{addPortErr: errors.New("ovsdb down")}
	require.Error(t, a.createOVSBond(context.Background(), "br-sdn", trunk))
}

// TestCreateOVSBond_EmptyOrNamelessMemberRefused keeps the member-count
// error for a bond with no member or an empty member name.
func TestCreateOVSBond_EmptyOrNamelessMemberRefused(t *testing.T) {
	a := newDADTestApp(t)
	client := &fakeTrunkOVSClient{}
	a.ovsClient = client
	for _, members := range [][]string{nil, {""}} {
		err := a.createOVSBond(context.Background(), "br-sdn", &installer.BondConfig{Name: "bond0", Interfaces: members})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "needs at least 2 member interfaces")
	}
	assert.Empty(t, client.ports)
	assert.Empty(t, client.bonds)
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
	client := &fakeTrunkOVSClient{}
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
}
