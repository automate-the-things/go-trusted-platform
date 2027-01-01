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
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
)

const (
	typePatch  = "patch"
	typeSystem = "system"
	typeBond   = "bond"
	typeVXLAN  = "vxlan"
)

// tunnelTypes are the Open vSwitch interface types that are tunnels.
var tunnelTypes = map[string]bool{
	typeVXLAN: true, "gre": true, "ip6gre": true, "geneve": true, "erspan": true, "ip6erspan": true,
}

// Switch is what Collect reads of a host's switch; ovs.ClientInterface has it.
type Switch interface {
	ListBridges(ctx context.Context) ([]*ovs.Bridge, error)
	GetBridge(ctx context.Context, name string) (*ovs.Bridge, error)
	ListPorts(ctx context.Context, bridgeName string) ([]*ovs.Port, error)
	GetInterface(ctx context.Context, name string) (*ovs.Interface, error)
	GetInterfaceOptions(ctx context.Context, name string) (map[string]string, error)
	ListFlows(ctx context.Context, bridgeName string) ([]*ovs.Flow, error)
}

// Collect reads the switch of the host self. overlay holds the host's ends of
// the platform's overlay tunnels: each is given the switch port that carries
// it. A bridge or an interface deleted while the switch is read is left out;
// any other failed read is a CollectError.
func Collect(ctx context.Context, sw Switch, self Identity, overlay []Tunnel, now time.Time) (Host, error) {
	host := Host{ID: self.ID, Name: self.Name, State: HostAnswering, ReadAt: now}

	bridges, err := sw.ListBridges(ctx)
	if err != nil {
		return Host{}, &CollectError{What: "bridges", Cause: err}
	}
	var carriers []Tunnel
	for _, b := range bridges {
		bridge, tunnels, flowPorts, err := collectBridge(ctx, sw, b)
		if errors.Is(err, ovs.ErrBridgeNotFound) {
			continue
		}
		if err != nil {
			return Host{}, err
		}
		host.Bridges = append(host.Bridges, bridge)
		host.Tunnels = append(host.Tunnels, tunnels...)
		carriers = append(carriers, flowPorts...)
	}
	slices.SortFunc(host.Bridges, func(a, b Bridge) int { return cmp.Compare(a.Name, b.Name) })

	for _, t := range overlay {
		host.Tunnels = placeOverlay(host.Tunnels, carriers, t)
	}
	slices.SortFunc(host.Tunnels, compareTunnels)
	return host, nil
}

// collectBridge reads one bridge: its ports and counts, the tunnels its
// ports are, and the tunnel ports that take their far end from the flows.
func collectBridge(ctx context.Context, sw Switch, b *ovs.Bridge) (Bridge, []Tunnel, []Tunnel, error) {
	fail := func(what, name string, err error) (Bridge, []Tunnel, []Tunnel, error) {
		return Bridge{}, nil, nil, &CollectError{What: what, Name: name, Cause: err}
	}
	ports, err := sw.ListPorts(ctx, b.Name)
	if err != nil {
		return fail("ports", b.Name, err)
	}
	if err := everyPortRead(ctx, sw, b, ports); err != nil {
		return fail("ports", b.Name, err)
	}
	flows, err := sw.ListFlows(ctx, b.Name)
	if err != nil {
		return fail("flows", b.Name, err)
	}

	bridge := Bridge{ID: b.UUID, Name: b.Name, Counts: &Counts{Ports: len(ports), Flows: len(flows)}}
	var tunnels, flowPorts []Tunnel
	for _, p := range ports {
		port, options, err := collectPort(ctx, sw, p)
		if err != nil {
			return fail("interface", p.Name, err)
		}
		bridge.Ports = append(bridge.Ports, port)
		if !tunnelTypes[port.Type] {
			continue
		}
		tunnel := Tunnel{
			Kind: LinkTunnel, Protocol: port.Type, Bridge: b.Name, Port: port.Name,
			Local: parseAddr(options["local_ip"]), Remote: parseAddr(options["remote_ip"]),
			Segment: parseSegment(options["key"]), State: port.State,
		}
		if options["remote_ip"] == ovs.FlowOption {
			flowPorts = append(flowPorts, tunnel)
		} else {
			tunnels = append(tunnels, tunnel)
		}
	}
	slices.SortFunc(bridge.Ports, func(a, b Port) int { return cmp.Compare(a.Name, b.Name) })
	return bridge, tunnels, flowPorts, nil
}

// everyPortRead reports ErrPortUnread when the bridge carries a port that is
// not among ports: the OVS client leaves out a port that has no row and
// answers without an error. A port deleted since the bridge was listed is no failure,
// so the bridge is read again before one is reported.
func everyPortRead(ctx context.Context, sw Switch, b *ovs.Bridge, ports []*ovs.Port) error {
	unread := func(uuid string) bool {
		return !slices.ContainsFunc(ports, func(p *ovs.Port) bool { return p.UUID == uuid })
	}
	if !slices.ContainsFunc(b.Ports, unread) {
		return nil
	}
	current, err := sw.GetBridge(ctx, b.Name)
	if err != nil {
		return err
	}
	// Only a port both reads carry was there all along.
	if slices.ContainsFunc(b.Ports, func(uuid string) bool {
		return unread(uuid) && slices.Contains(current.Ports, uuid)
	}) {
		return ErrPortUnread
	}
	return nil
}

// collectPort reads a port and, for a patch or tunnel port, its options.
func collectPort(ctx context.Context, sw Switch, p *ovs.Port) (Port, map[string]string, error) {
	port := Port{
		ID: p.UUID, Name: p.Name, VLAN: uint32(p.Tag),
		InstanceID:   p.ExternalIDs[ExternalIDInstance],
		InstanceKind: p.ExternalIDs[ExternalIDInstanceKind],
		TenantID:     p.ExternalIDs[ExternalIDTenant],
	}
	// A bond has several interfaces and none of its own name.
	if len(p.Interfaces) > 1 {
		port.Type = typeBond
		return port, nil, nil
	}
	iface, err := sw.GetInterface(ctx, p.Name)
	if interfaceGone(err) {
		return port, nil, nil
	}
	if err != nil {
		return Port{}, nil, err
	}
	port.Type = cmp.Or(iface.Type, typeSystem)
	port.State = interfaceState(iface)
	if port.Type != typePatch && !tunnelTypes[port.Type] {
		return port, nil, nil
	}
	options, err := sw.GetInterfaceOptions(ctx, p.Name)
	if err != nil && !interfaceGone(err) {
		return Port{}, nil, err
	}
	if port.Type == typePatch {
		port.Peer = options["peer"]
	}
	return port, options, nil
}

func interfaceGone(err error) bool {
	return errors.Is(err, ovs.ErrPortNotFound) || errors.Is(err, ovs.ErrInterfaceNotFound)
}

// interfaceState is down when either the administrator or the link is.
func interfaceState(iface *ovs.Interface) State {
	switch {
	case iface.AdminState == "down" || iface.LinkState == "down":
		return StateDown
	case iface.LinkState == "up":
		return StateUp
	default:
		return StateUnknown
	}
}

// placeOverlay adds the overlay tunnel t to tunnels. A tunnel port with t's
// far end and segment is t itself and becomes the overlay's; otherwise t is
// carried by the VXLAN port that takes its far end from the flows.
func placeOverlay(tunnels, carriers []Tunnel, t Tunnel) []Tunnel {
	t.Kind, t.Protocol = LinkOverlay, typeVXLAN
	t.Local, t.Remote = t.Local.Unmap(), t.Remote.Unmap()

	own := slices.IndexFunc(tunnels, func(s Tunnel) bool {
		return s.Kind == LinkTunnel && s.Protocol == typeVXLAN && s.Remote == t.Remote && s.Segment == t.Segment &&
			(!s.Local.IsValid() || s.Local == t.Local)
	})
	if own >= 0 {
		t.Bridge, t.Port = tunnels[own].Bridge, tunnels[own].Port
		t.State = cmp.Or(t.State, tunnels[own].State)
		tunnels[own] = t
		return tunnels
	}
	carrier := slices.IndexFunc(carriers, func(s Tunnel) bool {
		return s.Protocol == typeVXLAN && (!s.Local.IsValid() || s.Local == t.Local)
	})
	if carrier >= 0 {
		t.Bridge, t.Port = carriers[carrier].Bridge, carriers[carrier].Port
		t.State = cmp.Or(t.State, carriers[carrier].State)
	}
	return append(tunnels, t)
}

func compareTunnels(a, b Tunnel) int {
	return cmp.Or(
		cmp.Compare(a.Bridge, b.Bridge), cmp.Compare(a.Port, b.Port),
		cmp.Compare(a.Segment, b.Segment), a.Remote.Compare(b.Remote),
	)
}

// parseAddr reads an address option. One that is not an address (a host name,
// "flow", unset) is the zero Addr: that end is not known.
func parseAddr(s string) netip.Addr {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// parseSegment reads a tunnel's key option, decimal or 0x-prefixed. An unset
// key and one taken from the flows are segment 0.
func parseSegment(s string) uint32 {
	segment, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return 0
	}
	return uint32(segment)
}
