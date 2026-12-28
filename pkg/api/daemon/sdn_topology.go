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

package daemon

import (
	"context"
	"net/netip"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/topology"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/vxlan"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// topologySource is what the topology needs beside the switch. Both
// functions are asked at each call, because the cluster and the overlay
// start after the SDN service is made. A nil function has nothing to say.
type topologySource struct {
	// host names the host the switch belongs to.
	host func() topology.Identity
	// tunnels are this host's ends of the overlay's tunnels.
	tunnels func() []topology.Tunnel
}

// setTopologySource sets what GetNetworkTopology reads beside the switch.
func (s *SDNService) setTopologySource(src topologySource) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.topologySource = src
}

// topologyHostOrder is the orders GetNetworkTopology pages its hosts by.
var topologyHostOrder = pageOrder[topology.Host]{
	"":     func(a, b topology.Host) bool { return a.ID < b.ID },
	"id":   func(a, b topology.Host) bool { return a.ID < b.ID },
	"name": func(a, b topology.Host) bool { return a.Name < b.Name },
}

// GetNetworkTopology answers with this host's bridges, their ports with what
// is behind them, and the links between them. A tenant's caller gets its own
// part; the system tenant and the host's own operator get the whole.
func (s *SDNService) GetNetworkTopology(ctx context.Context, req *platformv1.GetNetworkTopologyRequest) (*platformv1.GetNetworkTopologyResponse, error) {
	caller, bound := callerTenant(ctx)
	if !bound {
		if err := admitUnboundCaller(ctx); err != nil {
			return nil, err
		}
	}

	s.mu.RLock()
	client, src := s.ovsClient, s.topologySource
	s.mu.RUnlock()
	if client == nil {
		return nil, errOVSUnavailable
	}

	self := topology.Identity{ID: getHostname(), Name: getHostname()}
	if src.host != nil {
		self = src.host()
	}
	var overlay []topology.Tunnel
	if src.tunnels != nil {
		overlay = src.tunnels()
	}
	host, err := topology.Collect(ctx, client, self, overlay, time.Now())
	if err != nil {
		return nil, ovsCallError("failed to read the network topology", err)
	}

	topo := topology.Build([]topology.Host{host})
	if bound {
		topo = topology.Filter(topo, s.systemTenantID, caller)
	}
	if !sortPage(topo.Hosts, req.GetPagination(), topologyHostOrder) {
		return nil, status.Errorf(codes.InvalidArgument, "unknown sort_by %q", req.GetPagination().GetSortBy())
	}
	hosts, page := paginatePage(topo.Hosts, req.GetPagination())
	return &platformv1.GetNetworkTopologyResponse{Topology: &platformv1.NetworkTopology{
		Hosts:      topologyHostsToPb(hosts),
		Links:      topologyLinksToPb(topology.LinksOf(topo.Links, hosts)),
		Pagination: page,
	}}, nil
}

// clusterTopologyHost names this host by its cluster node id, or by its name
// while it is in no cluster.
func clusterTopologyHost(backend *clusterGRPCBackend, name string) topology.Identity {
	if name == "" {
		name = getHostname()
	}
	self := topology.Identity{ID: name, Name: name}
	if svc, err := backend.servicer(); err == nil {
		if id := svc.NodeID(); id != 0 {
			self.ID = formatClusterNodeID(id)
		}
	}
	return self
}

// overlayTopologyTunnels are this host's ends of the overlay's tunnels; ctrl
// is nil on a host with no overlay.
func overlayTopologyTunnels(ctrl OverlayControllerInterface) []topology.Tunnel {
	if ctrl == nil {
		return nil
	}
	state := ctrl.GetState()
	if state == nil {
		return nil
	}
	tunnels := make([]topology.Tunnel, 0, len(state.Tunnels))
	for _, t := range state.Tunnels {
		tunnels = append(tunnels, topology.Tunnel{
			Local: t.LocalVTEP, Remote: t.RemoteVTEP, Segment: t.VNI, State: overlayTunnelState(t.State),
		})
	}
	return tunnels
}

func overlayTunnelState(s vxlan.TunnelStatus) topology.State {
	switch s {
	case vxlan.TunnelStatusUp:
		return topology.StateUp
	case vxlan.TunnelStatusDown, vxlan.TunnelStatusError:
		return topology.StateDown
	default:
		return topology.StateUnknown
	}
}

func topologyHostsToPb(hosts []topology.Host) []*platformv1.TopologyHost {
	out := make([]*platformv1.TopologyHost, 0, len(hosts))
	for _, h := range hosts {
		host := &platformv1.TopologyHost{Id: h.ID, Name: h.Name, ReadAt: timestamppb.New(h.ReadAt)}
		if h.State == topology.HostAnswering {
			host.State = platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_ANSWERING
		}
		for _, b := range h.Bridges {
			host.Bridges = append(host.Bridges, topologyBridgeToPb(b))
		}
		out = append(out, host)
	}
	return out
}

func topologyBridgeToPb(b topology.Bridge) *platformv1.TopologyBridge {
	bridge := &platformv1.TopologyBridge{Id: b.ID, Name: b.Name}
	if b.Counts != nil {
		ports, flows := uint32(b.Counts.Ports), uint32(b.Counts.Flows)
		bridge.PortCount, bridge.FlowCount = &ports, &flows
	}
	for _, p := range b.Ports {
		bridge.Ports = append(bridge.Ports, &platformv1.TopologyPort{
			Id: p.ID, Name: p.Name, Type: p.Type, Status: topologyPortStatusToPb(p.State), Vlan: p.VLAN,
			InstanceId: p.InstanceID, InstanceKind: p.InstanceKind, TenantId: p.TenantID,
		})
	}
	return bridge
}

func topologyPortStatusToPb(s topology.State) platformv1.PortStatus {
	switch s {
	case topology.StateUp:
		return platformv1.PortStatus_PORT_STATUS_UP
	case topology.StateDown:
		return platformv1.PortStatus_PORT_STATUS_DOWN
	default:
		return platformv1.PortStatus_PORT_STATUS_UNSPECIFIED
	}
}

var topologyLinkKinds = map[topology.LinkKind]platformv1.TopologyLinkKind{
	topology.LinkPatch:   platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_PATCH,
	topology.LinkTunnel:  platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_TUNNEL,
	topology.LinkOverlay: platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_OVERLAY,
}

var topologyLinkStates = map[topology.State]platformv1.TopologyLinkState{
	topology.StateUp:   platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_UP,
	topology.StateDown: platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_DOWN,
	topology.StateOpen: platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_OPEN,
}

func topologyLinksToPb(links []topology.Link) []*platformv1.TopologyLink {
	out := make([]*platformv1.TopologyLink, 0, len(links))
	for _, l := range links {
		out = append(out, &platformv1.TopologyLink{
			Kind: topologyLinkKinds[l.Kind], Segment: l.Segment, State: topologyLinkStates[l.State],
			A: topologyEndToPb(l.Ends[0]), B: topologyEndToPb(l.Ends[1]),
		})
	}
	return out
}

func topologyEndToPb(e topology.End) *platformv1.TopologyLinkEnd {
	return &platformv1.TopologyLinkEnd{
		HostId: e.HostID, Bridge: e.Bridge, Port: e.Port, Address: addressString(e.Address),
	}
}

// addressString is addr in text, empty when there is none.
func addressString(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}
