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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/channelbind"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/topology"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/vxlan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// errNoClusterMembers is a cluster that gives no answer to who is in it.
var errNoClusterMembers = errors.New("the cluster did not list its members")

// topologySource is what the topology needs beside the switch. The functions
// are asked at each call, because the cluster and the overlay start after the
// SDN service is made. A nil field has nothing to say.
type topologySource struct {
	// host names the host the switch belongs to.
	host func() topology.Identity
	// tunnels are this host's ends of the overlay's tunnels.
	tunnels func() []topology.Tunnel
	// clustered reports whether this host is in a cluster. One that is not
	// is the whole network, and keeps no record.
	clustered func() bool
	// members are the hosts of the cluster.
	members func(ctx context.Context) ([]topology.Identity, error)
	// records are the hosts' records in the cluster's store.
	records topologyRecords
	// peers decides what the user of a client certificate may do. Without it
	// no certificate gets the whole network.
	peers *iamTokenAuthorizer
	// now is the clock; nil is time.Now.
	now func() time.Time
}

// topologyRecords keeps one record for each host; cluster.TopologyDAO is it.
type topologyRecords interface {
	topology.RecordStore
	ListByHost(ctx context.Context, hostIDs []string) ([]topology.Host, error)
}

// newTopologySource is the source of the daemon's topology, without the
// records. The configuration says whether this host is in a cluster: a
// standalone datastore has a node id too, so the id only names the host.
func newTopologySource(config *Config, backend *clusterGRPCBackend, overlay OverlayControllerInterface) topologySource {
	name, clustered := "", false
	if config.App != nil {
		name = config.App.Hostname
		clustered = config.App.QuicBaaSConfig != nil && config.App.QuicBaaSConfig.IsClustered()
	}
	return topologySource{
		host: func() topology.Identity {
			self := clusterTopologyHost(backend, name)
			if _, ok := clusterNodeID(backend); clustered && !ok {
				// The records are kept by node id. Without one the store
				// refuses the record, and the next check tries again.
				self.ID = ""
			}
			return self
		},
		tunnels:   func() []topology.Tunnel { return overlayTopologyTunnels(overlay) },
		clustered: func() bool { return clustered },
		members: func(ctx context.Context) ([]topology.Identity, error) {
			return clusterTopologyMembers(ctx, backend)
		},
	}
}

func (src topologySource) time() time.Time {
	if src.now == nil {
		return time.Now()
	}
	return src.now()
}

func (src topologySource) inCluster() bool {
	return src.clustered != nil && src.clustered()
}

// collect reads this host's part of the network from its switch.
func (src topologySource) collect(ctx context.Context, client ovs.ClientInterface) (topology.Host, error) {
	self := topology.Identity{ID: getHostname(), Name: getHostname()}
	if src.host != nil {
		self = src.host()
	}
	var overlay []topology.Tunnel
	if src.tunnels != nil {
		overlay = src.tunnels()
	}
	return topology.Collect(ctx, client, self, overlay, src.time())
}

// everyHost returns self and the other hosts of its cluster, each with what
// its record has. It fails when it cannot say who the members are or what
// they have: a part of the network is never given as the whole.
func (src topologySource) everyHost(ctx context.Context, self topology.Host) ([]topology.Host, error) {
	if !src.inCluster() {
		return []topology.Host{self}, nil
	}
	if src.members == nil || src.records == nil {
		return nil, status.Error(codes.Unavailable, "the topology records of the cluster are not configured on this host")
	}
	members, err := src.members(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "failed to read the members of the cluster: %v", err)
	}
	// A cluster lists the host that asks among its members, so a list
	// without it is not the whole cluster.
	listed := false
	var others []string
	for _, m := range members {
		if m.ID == self.ID {
			listed = true
			continue
		}
		others = append(others, m.ID)
	}
	if !listed {
		return nil, status.Errorf(codes.Unavailable, "the members of the cluster do not include this host %q", self.ID)
	}
	records, err := src.records.ListByHost(ctx, others)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "failed to read the topology records of the cluster: %v", err)
	}
	return topology.Members(self, members, records, src.time()), nil
}

// errWholeTopologyDenied refuses a caller of the system tenant whose sdn:read
// grant is not verified. It does not say why.
var errWholeTopologyDenied = status.Error(codes.PermissionDenied, "the topology of every tenant needs sdn:read in the system tenant")

// topologyScope is the scope GetNetworkTopology needs on every transport.
const topologyScope = "sdn:read"

// topologyCaller is callerTenant for the topology. A token without scopes has
// no grant on the context, only the tenant in which the IAM policy enforcement
// point allowed it one permission: decided reports a caller it allowed
// sdn:read. A caller it allowed another permission is not bound.
func topologyCaller(ctx context.Context) (tenantID string, bound, decided bool) {
	for _, pepTenant := range []func(context.Context, string) (string, bool){quic.PEPTenantForScope, mcp.PEPTenantForScope} {
		if tenantID, ok := pepTenant(ctx, topologyScope); ok {
			return tenantID, true, true
		}
	}
	// callerTenant binds an MCP caller to the tenant of any decision.
	if _, other := mcp.PEPTenantFromContext(ctx); other {
		return "", false, false
	}
	tenantID, bound = callerTenant(ctx)
	return tenantID, bound, false
}

// authorizeWhole admits a caller of the system tenant, systemTenantID, to the
// topology of every tenant. A token needs the scope sdn:read: the gRPC
// interceptor and the daemon's REST guard have checked it, and it is required
// here of a QUIC, MCP or web caller. The grant of a client certificate is a
// wildcard that says nothing of its user, so on every transport the
// certificate's stored user is decided by CheckPeerPermission. A user or a
// grant that cannot be read is a refusal.
func (src topologySource) authorizeWhole(ctx context.Context, systemTenantID string) error {
	if grant, ok := grpcapi.AuthorizedContextFromContext(ctx); ok && grant != nil {
		if leaf, ok := restCertificate(ctx); ok {
			return src.authorizeCertificate(ctx, systemTenantID, leafUserMatcher(leaf, grant.Subject))
		}
		return nil
	}
	if grant, ok := quic.AuthorizedContextFromContext(ctx); ok && grant != nil {
		if token, _ := quic.TokenFromContext(ctx); token == "" {
			return src.authorizeCertificate(ctx, systemTenantID,
				leafUserMatcher(verifiedLeaf(quic.ConnectionTLS(ctx)), grant.Subject))
		}
		return requireTopologyScope(grant)
	}
	if grant, ok := mcp.AuthorizedContextFromContext(ctx); ok && grant != nil {
		if mcp.TokenFromContext(ctx) == "" {
			state, _, _ := channelbind.ConnectionTLS(ctx)
			return src.authorizeCertificate(ctx, systemTenantID, leafUserMatcher(verifiedLeaf(state), grant.Subject))
		}
		return requireTopologyScope(grant)
	}
	if identity := IdentityFromContext(ctx); identity != nil {
		return src.authorizeCertificate(ctx, systemTenantID,
			subjectUserMatcher(identity.ID, identity.Name, certificateSubjectIsEmail(identity)))
	}
	if grant, ok := webiam.AuthorizedContextFromContext(ctx); ok && grant != nil {
		return requireTopologyScope(grant)
	}
	return errWholeTopologyDenied
}

// requireTopologyScope refuses a token's grant without sdn:read.
func requireTopologyScope(grant *platformtoken.AuthorizedContext) error {
	if grant.RequireScope(topologyScope) != nil {
		return errWholeTopologyDenied
	}
	return nil
}

// authorizeCertificate admits a client certificate whose stored user in the
// system tenant has sdn:read. match finds that user; nil is a certificate that
// names none, and a refusal.
func (src topologySource) authorizeCertificate(ctx context.Context, systemTenantID string, match func(*sdkiam.User) bool) error {
	if match == nil || src.peers == nil {
		return errWholeTopologyDenied
	}
	user, ok := lookupCertificateUser(ctx, src.peers.iam, systemTenantID, match)
	if !ok {
		return errWholeTopologyDenied
	}
	allowed, err := src.peers.CheckPeerPermission(ctx,
		&platformtoken.AuthorizedContext{Subject: user.ID, TenantID: systemTenantID}, "sdn", "read")
	if err != nil {
		slog.Warn("sdn:read of a certificate's user was not decided", "user_id", user.ID, "error", err)
		return errWholeTopologyDenied
	}
	if !allowed {
		return errWholeTopologyDenied
	}
	return nil
}

// verifiedLeaf is the client certificate the connection verified, or nil.
func verifiedLeaf(state *tls.ConnectionState) *x509.Certificate {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return nil
	}
	return state.VerifiedChains[0][0]
}

// leafUserMatcher is subjectUserMatcher for the certificate leaf; it is nil
// without one.
func leafUserMatcher(leaf *x509.Certificate, subject string) func(*sdkiam.User) bool {
	if leaf == nil {
		return nil
	}
	return subjectUserMatcher(subject, leaf.Subject.CommonName, slices.Contains(leaf.EmailAddresses, subject))
}

// subjectUserMatcher matches the stored user a certificate's subject names: by
// email when it is an email of the certificate, by username when it is its
// common name. The mTLS adapter also takes a subject from the serial number or
// a DNS name. Those name no user, so the matcher is nil.
func subjectUserMatcher(subject, commonName string, isEmail bool) func(*sdkiam.User) bool {
	if subject == "" || (!isEmail && subject != commonName) {
		return nil
	}
	return certificateUserMatcher(subject, isEmail)
}

// setTopologySource sets what GetNetworkTopology reads beside the switch.
func (s *SDNService) setTopologySource(src topologySource) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.topologySource = src
}

// startTopologyPublisher keeps this host's record in the cluster's store
// until the returned function is called, which waits for the last write to
// end. Without a switch or a store there is nothing to publish.
func (s *SDNService) startTopologyPublisher(logger *logging.Logger) (stop func()) {
	s.mu.RLock()
	client, src := s.ovsClient, s.topologySource
	s.mu.RUnlock()
	if client == nil || src.records == nil {
		return func() {}
	}
	read := func(ctx context.Context) (topology.Host, bool, error) {
		if !src.inCluster() {
			return topology.Host{}, false, nil
		}
		host, err := src.collect(ctx, client)
		return host, true, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		topology.NewPublisher(read, src.records, logger).Run(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}

// topologyHostOrder is the orders GetNetworkTopology pages its hosts by.
var topologyHostOrder = pageOrder[topology.Host]{
	"":     func(a, b topology.Host) bool { return a.ID < b.ID },
	"id":   func(a, b topology.Host) bool { return a.ID < b.ID },
	"name": func(a, b topology.Host) bool { return a.Name < b.Name },
}

// GetNetworkTopology answers with the bridges of every host of the cluster,
// their ports with what is behind them, and the links between them. This host
// is read from its switch, the others from their records. A tenant's caller
// gets its own part; the host's own operator and a caller of the system tenant
// with sdn:read get the whole.
func (s *SDNService) GetNetworkTopology(ctx context.Context, req *platformv1.GetNetworkTopologyRequest) (*platformv1.GetNetworkTopologyResponse, error) {
	caller, bound, decided := topologyCaller(ctx)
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
	if bound && !decided && tenant.IsSystemTenant(s.systemTenantID, caller) {
		if err := src.authorizeWhole(ctx, caller); err != nil {
			return nil, err
		}
	}

	self, err := src.collect(ctx, client)
	if err != nil {
		return nil, ovsCallError("failed to read the network topology", err)
	}
	every, err := src.everyHost(ctx, self)
	if err != nil {
		return nil, err
	}

	// The links are joined over every host before the filter and the page,
	// so a link names both of its ends whichever page its hosts are on.
	topo := topology.Build(every)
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
	if id, ok := clusterNodeID(backend); ok {
		self.ID = formatClusterNodeID(id)
	}
	return self
}

// clusterNodeID is this host's node id, false while it is in no cluster.
func clusterNodeID(backend *clusterGRPCBackend) (uint64, bool) {
	svc, err := backend.servicer()
	if err != nil {
		return 0, false
	}
	id := svc.NodeID()
	return id, id != 0
}

// clusterTopologyMembers are the members of the cluster by their node ids. The
// cluster knows no names, so a member is named by its record alone.
func clusterTopologyMembers(ctx context.Context, backend *clusterGRPCBackend) ([]topology.Identity, error) {
	svc, err := backend.servicer()
	if err != nil {
		return nil, err
	}
	nodes, err := svc.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	if nodes == nil || len(nodes.Nodes) == 0 {
		return nil, errNoClusterMembers
	}
	members := make([]topology.Identity, 0, len(nodes.Nodes))
	for _, n := range nodes.Nodes {
		members = append(members, topology.Identity{ID: formatClusterNodeID(n.ID)})
	}
	return members, nil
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

var topologyHostStates = map[topology.HostState]platformv1.TopologyHostState{
	topology.HostAnswering:    platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_ANSWERING,
	topology.HostNotAnswering: platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_NOT_ANSWERING,
}

func topologyHostsToPb(hosts []topology.Host) []*platformv1.TopologyHost {
	out := make([]*platformv1.TopologyHost, 0, len(hosts))
	for _, h := range hosts {
		host := &platformv1.TopologyHost{Id: h.ID, Name: h.Name, State: topologyHostStates[h.State]}
		// A member with no record was never read.
		if !h.ReadAt.IsZero() {
			host.ReadAt = timestamppb.New(h.ReadAt)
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
