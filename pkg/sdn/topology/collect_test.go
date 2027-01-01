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

package topology

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
)

// recordedSwitch answers Collect from recorded bridge, port and flow states.
type recordedSwitch struct {
	bridges  []*ovs.Bridge
	ports    map[string][]*ovs.Port
	ifaces   map[string]*ovs.Interface
	options  map[string]map[string]string
	flows    map[string]int
	portsErr error
	flowsErr error
	ifaceErr error
}

func (s *recordedSwitch) ListBridges(context.Context) ([]*ovs.Bridge, error) {
	return s.bridges, nil
}

func (s *recordedSwitch) GetBridge(_ context.Context, name string) (*ovs.Bridge, error) {
	for _, b := range s.bridges {
		if b.Name == name {
			return b, nil
		}
	}
	return nil, ovs.ErrBridgeNotFound
}

func (s *recordedSwitch) ListPorts(_ context.Context, bridge string) ([]*ovs.Port, error) {
	return s.ports[bridge], s.portsErr
}

func (s *recordedSwitch) GetInterface(_ context.Context, name string) (*ovs.Interface, error) {
	if s.ifaceErr != nil {
		return nil, s.ifaceErr
	}
	if i, ok := s.ifaces[name]; ok {
		return i, nil
	}
	return nil, ovs.ErrPortNotFound
}

func (s *recordedSwitch) GetInterfaceOptions(_ context.Context, name string) (map[string]string, error) {
	return s.options[name], nil
}

func (s *recordedSwitch) ListFlows(_ context.Context, bridge string) ([]*ovs.Flow, error) {
	if s.flowsErr != nil {
		return nil, s.flowsErr
	}
	flows := make([]*ovs.Flow, s.flows[bridge])
	for i := range flows {
		flows[i] = &ovs.Flow{}
	}
	return flows, nil
}

func newRecordedSwitch() *recordedSwitch {
	return &recordedSwitch{
		bridges: []*ovs.Bridge{
			{UUID: "u-int", Name: "br-int", Ports: []string{"p-vm", "p-hand", "p-patch", "p-vx"}},
			{UUID: "u-fabric", Name: "br-fabric", Ports: []string{"p-peer", "p-gre"}},
		},
		ports: map[string][]*ovs.Port{
			"br-int": {
				{UUID: "p-vm", Name: "tap-web", Tag: 12, ExternalIDs: map[string]string{
					"instance_id": "vm-1", "instance_kind": "vm", "tenant_id": "tenant-a"}},
				{UUID: "p-hand", Name: "hand0"},
				{UUID: "p-patch", Name: "patch-fabric"},
				{UUID: "p-vx", Name: "vxlan0"},
			},
			"br-fabric": {
				{UUID: "p-peer", Name: "patch-int"},
				{UUID: "p-gre", Name: "gre7"},
			},
		},
		ifaces: map[string]*ovs.Interface{
			"tap-web":      {Name: "tap-web", AdminState: "up", LinkState: "up"},
			"hand0":        {Name: "hand0", Type: "internal", AdminState: "down", LinkState: "up"},
			"patch-fabric": {Name: "patch-fabric", Type: "patch", AdminState: "up", LinkState: "up"},
			"patch-int":    {Name: "patch-int", Type: "patch", AdminState: "up", LinkState: "up"},
			"vxlan0":       {Name: "vxlan0", Type: "vxlan", AdminState: "up", LinkState: "up"},
			"gre7":         {Name: "gre7", Type: "gre", AdminState: "up", LinkState: "down"},
		},
		options: map[string]map[string]string{
			"patch-fabric": {"peer": "patch-int"},
			"patch-int":    {"peer": "patch-fabric"},
			"vxlan0":       {"remote_ip": "flow", "key": "flow"},
			"gre7":         {"local_ip": "192.0.2.1", "remote_ip": "192.0.2.9", "key": "0x7"},
		},
		flows: map[string]int{"br-int": 3, "br-fabric": 1},
	}
}

func TestCollect_BridgesPortsAndCounts(t *testing.T) {
	readAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	overlayTunnel := Tunnel{
		Local: netip.MustParseAddr("192.0.2.1"), Remote: netip.MustParseAddr("192.0.2.2"),
		Segment: 100012, State: StateUp,
	}

	host, err := Collect(context.Background(), newRecordedSwitch(), Identity{ID: "1", Name: "host-1"},
		[]Tunnel{overlayTunnel}, readAt)
	require.NoError(t, err)

	assert.Equal(t, "1", host.ID)
	assert.Equal(t, "host-1", host.Name)
	assert.Equal(t, HostAnswering, host.State)
	assert.Equal(t, readAt, host.ReadAt)

	// Bridges and ports are ordered by name, whatever order OVSDB gave.
	require.Len(t, host.Bridges, 2)
	fabric, integration := host.Bridges[0], host.Bridges[1]
	assert.Equal(t, "br-fabric", fabric.Name)
	assert.Equal(t, &Counts{Ports: 2, Flows: 1}, fabric.Counts)
	assert.Equal(t, "u-int", integration.ID)
	assert.Equal(t, "br-int", integration.Name)
	assert.Equal(t, &Counts{Ports: 4, Flows: 3}, integration.Counts)
	assert.Equal(t, []Port{
		{ID: "p-hand", Name: "hand0", Type: "internal", State: StateDown},
		{ID: "p-patch", Name: "patch-fabric", Type: "patch", State: StateUp, Peer: "patch-int"},
		{ID: "p-vm", Name: "tap-web", Type: "system", State: StateUp, VLAN: 12,
			InstanceID: "vm-1", InstanceKind: "vm", TenantID: "tenant-a"},
		{ID: "p-vx", Name: "vxlan0", Type: "vxlan", State: StateUp},
	}, integration.Ports)

	// The overlay's tunnel is carried by the port that takes its far end
	// from the flows; that port is no tunnel of its own.
	assert.Equal(t, []Tunnel{
		{Kind: LinkTunnel, Protocol: "gre", Bridge: "br-fabric", Port: "gre7",
			Local: netip.MustParseAddr("192.0.2.1"), Remote: netip.MustParseAddr("192.0.2.9"),
			Segment: 7, State: StateDown},
		{Kind: LinkOverlay, Protocol: "vxlan", Bridge: "br-int", Port: "vxlan0",
			Local: overlayTunnel.Local, Remote: overlayTunnel.Remote,
			Segment: 100012, State: StateUp},
	}, host.Tunnels)
}

// tenantSwitch is a recordedSwitch whose bridges have the given flows.
type tenantSwitch struct {
	*recordedSwitch
	rows map[string][]*ovs.Flow
}

func (s *tenantSwitch) ListFlows(_ context.Context, bridge string) ([]*ovs.Flow, error) {
	return s.rows[bridge], nil
}

// The record is a system record: of a tenant it has the identifiers and the
// counts, and none of the names, addresses and rules the switch carries.
func TestCollect_RecordHoldsNoNameAddressOrMatchOfATenant(t *testing.T) {
	const (
		tenantName   = "acme-payments"
		instanceName = "ledger-primary"
		address      = "10.77.3.21"
		address6     = "fd00:77::21"
		mac          = "52:54:00:77:03:21"
		matchPort    = "tp_dst=5432"
		peer         = "10.77.9.0/24"
	)
	recorded := newRecordedSwitch()
	port, iface := recorded.ports["br-int"][0], recorded.ifaces["tap-web"]
	port.MAC, iface.MAC = mac, mac
	for key, value := range map[string]string{
		"tenant_name": tenantName, "instance_name": instanceName, "attached-mac": mac,
		"ip_address": address, "ip6_address": address6,
	} {
		port.ExternalIDs[key] = value
	}
	port.OtherConfig = map[string]string{"description": instanceName + " of " + tenantName}
	iface.ExternalIDs = map[string]string{"vm-name": instanceName, "iface-addr": address}
	iface.OtherConfig = map[string]string{"owner": tenantName}
	recorded.options["tap-web"] = map[string]string{"allowed_ip": address, "allowed_ip6": address6, "owner": tenantName}
	sw := &tenantSwitch{recordedSwitch: recorded, rows: map[string][]*ovs.Flow{
		"br-int": {
			{Match: "ip,nw_dst=" + address + "," + matchPort, Actions: "output:3", Cookie: "0x77"},
			{Match: "ip,nw_src=" + peer, Actions: "mod_dl_dst:" + mac + ",output:3"},
			{Match: "ipv6,ipv6_dst=" + address6, Actions: "drop"},
		},
		"br-fabric": {{Match: "arp,arp_tpa=" + address, Actions: "NORMAL"}},
	}}

	host, err := Collect(context.Background(), sw, Identity{ID: "1", Name: "host-1"}, nil, time.Now())
	require.NoError(t, err)
	// The store keeps the host as this JSON.
	record, err := json.Marshal(host)
	require.NoError(t, err)

	for _, text := range []string{tenantName, instanceName, address, address6, mac, matchPort, peer, "nw_dst", "0x77"} {
		assert.NotContains(t, string(record), text)
	}
	for _, text := range []string{
		`"instance_id":"vm-1"`, `"instance_kind":"vm"`, `"tenant_id":"tenant-a"`, `"vlan":12`,
		`"counts":{"ports":4,"flows":3}`, `"counts":{"ports":2,"flows":1}`,
	} {
		assert.Contains(t, string(record), text)
	}
}

// An overlay tunnel with a switch port of its own is one tunnel, not two.
func TestCollect_OverlayTunnelWithItsOwnPort(t *testing.T) {
	sw := newRecordedSwitch()
	sw.options["vxlan0"] = map[string]string{"remote_ip": "192.0.2.2", "key": "100012"}
	local, remote := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")

	host, err := Collect(context.Background(), sw, Identity{ID: "1"},
		[]Tunnel{{Local: local, Remote: remote, Segment: 100012, State: StateDown}}, time.Now())
	require.NoError(t, err)
	require.Len(t, host.Tunnels, 2)
	assert.Equal(t, Tunnel{Kind: LinkOverlay, Protocol: "vxlan", Bridge: "br-int", Port: "vxlan0",
		Local: local, Remote: remote, Segment: 100012, State: StateDown}, host.Tunnels[1])
}

// A read that fails is an error, never a host with less on it.
func TestCollect_FailedReadIsAnError(t *testing.T) {
	failed := errors.New("recorded failure")
	for name, breakSwitch := range map[string]func(*recordedSwitch){
		"ports":      func(s *recordedSwitch) { s.portsErr = failed },
		"flows":      func(s *recordedSwitch) { s.flowsErr = failed },
		"interfaces": func(s *recordedSwitch) { s.ifaceErr = failed },
	} {
		t.Run(name, func(t *testing.T) {
			sw := newRecordedSwitch()
			breakSwitch(sw)
			_, err := Collect(context.Background(), sw, Identity{ID: "1"}, nil, time.Now())
			var collectErr *CollectError
			require.ErrorAs(t, err, &collectErr)
			assert.ErrorIs(t, err, failed)
		})
	}
}

// The OVS client leaves out a port it could not read; the bridge still
// carries it, so the answer would be short.
func TestCollect_UnreadPortIsAnError(t *testing.T) {
	sw := newRecordedSwitch()
	sw.ports["br-int"] = sw.ports["br-int"][1:]
	_, err := Collect(context.Background(), sw, Identity{ID: "1"}, nil, time.Now())
	assert.ErrorIs(t, err, ErrPortUnread)
}

// A bridge deleted between the two reads is not on the host any more.
func TestCollect_BridgeDeletedMeanwhile(t *testing.T) {
	sw := newRecordedSwitch()
	sw.portsErr = ovs.ErrBridgeNotFound
	host, err := Collect(context.Background(), sw, Identity{ID: "1"}, nil, time.Now())
	require.NoError(t, err)
	assert.Empty(t, host.Bridges)
}
