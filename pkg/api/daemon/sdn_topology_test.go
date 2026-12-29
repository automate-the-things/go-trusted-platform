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
	"testing"
	"time"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/cluster"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/overlay"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/topology"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/vxlan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// newTopologyTestService is an SDN service over a switch with two bridges
// joined by a patch, a port of tenant-a, one of no tenant, and the overlay's
// VXLAN port with one tunnel.
func newTopologyTestService() *SDNService {
	mock := NewConfigurableMockOVSClient()
	mock.listBridgesFunc = func(context.Context) ([]*ovs.Bridge, error) {
		return []*ovs.Bridge{
			{UUID: "u-int", Name: "br-int", Ports: []string{"p1", "p2", "p3", "p4"}},
			{UUID: "u-fabric", Name: "br-fabric", Ports: []string{"p5"}},
		}, nil
	}
	mock.listPortsFunc = func(_ context.Context, bridge string) ([]*ovs.Port, error) {
		if bridge == "br-fabric" {
			return []*ovs.Port{{UUID: "p5", Name: "patch-int"}}, nil
		}
		return []*ovs.Port{
			{UUID: "p1", Name: "tap-web", Tag: 12, ExternalIDs: map[string]string{
				"instance_id": "vm-1", "instance_kind": "vm", "tenant_id": "tenant-a"}},
			{UUID: "p2", Name: "hand0"},
			{UUID: "p3", Name: "patch-fabric"},
			{UUID: "p4", Name: "vxlan0"},
		}, nil
	}
	types := map[string]string{"patch-int": "patch", "patch-fabric": "patch", "vxlan0": "vxlan"}
	mock.getInterfaceFunc = func(_ context.Context, name string) (*ovs.Interface, error) {
		return &ovs.Interface{Name: name, Type: types[name], AdminState: "up", LinkState: "up"}, nil
	}
	mock.getInterfaceOptionsFunc = func(_ context.Context, name string) (map[string]string, error) {
		return map[string]map[string]string{
			"patch-int":    {"peer": "patch-fabric"},
			"patch-fabric": {"peer": "patch-int"},
			"vxlan0":       {"remote_ip": "flow", "key": "flow"},
		}[name], nil
	}
	mock.listFlowsFunc = func(_ context.Context, bridge string) ([]*ovs.Flow, error) {
		if bridge == "br-int" {
			return []*ovs.Flow{{}, {}}, nil
		}
		return nil, nil
	}

	svc := newTestSDNService(mock)
	svc.systemTenantID = "system"
	svc.setTopologySource(topologySource{
		host: func() topology.Identity { return topology.Identity{ID: "7", Name: "host-7"} },
		tunnels: func() []topology.Tunnel {
			return []topology.Tunnel{{
				Local: netip.MustParseAddr("192.0.2.1"), Remote: netip.MustParseAddr("192.0.2.2"),
				Segment: 100012, State: topology.StateUp,
			}}
		},
		peers: topologyPeers(),
	})
	return svc
}

// topologyCallerCtx is a caller with the client certificate of the user
// operator of tenant.
func topologyCallerCtx(tenant string) context.Context {
	return context.WithValue(context.Background(), ContextKeyIdentity,
		&auth.Identity{ID: "operator", Name: "operator", TenantID: tenant})
}

// topologyPeers decides for one stored user, operator of the system tenant,
// who has the role net-reader. Only that role has sdn:read.
func topologyPeers() *iamTokenAuthorizer {
	var asked []*sdkiam.CheckRequest
	return &iamTokenAuthorizer{
		pep: pepGrantingRole("net-reader", "sdn", "read", &asked),
		iam: &storedUsersIAM{users: []*sdkiam.User{{
			ID: "7301", TenantID: "system", Username: "operator", Lifecycle: "active", Roles: []string{"net-reader"},
		}}},
	}
}

func TestGetNetworkTopology_OneHost(t *testing.T) {
	svc := newTopologyTestService()
	before := time.Now()
	resp, err := svc.GetNetworkTopology(topologyCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{})
	require.NoError(t, err)
	topo := resp.GetTopology()

	require.Len(t, topo.GetHosts(), 1)
	host := topo.GetHosts()[0]
	assert.Equal(t, "7", host.GetId())
	assert.Equal(t, "host-7", host.GetName())
	assert.Equal(t, platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_ANSWERING, host.GetState())
	assert.False(t, host.GetReadAt().AsTime().Before(before.Truncate(0).UTC()), "the switch is read at the call")

	require.Len(t, host.GetBridges(), 2)
	integration := host.GetBridges()[1]
	assert.Equal(t, "br-int", integration.GetName())
	assert.EqualValues(t, 4, integration.GetPortCount())
	assert.EqualValues(t, 2, integration.GetFlowCount())
	assert.NotNil(t, host.GetBridges()[0].FlowCount, "a count of 0 is a count")
	web := integration.GetPorts()[2]
	assert.Equal(t, "p1", web.GetId())
	assert.Equal(t, "tap-web", web.GetName())
	assert.Equal(t, "system", web.GetType())
	assert.Equal(t, platformv1.PortStatus_PORT_STATUS_UP, web.GetStatus())
	assert.EqualValues(t, 12, web.GetVlan())
	assert.Equal(t, "vm-1", web.GetInstanceId())
	assert.Equal(t, "vm", web.GetInstanceKind())
	assert.Equal(t, "tenant-a", web.GetTenantId())

	require.Len(t, topo.GetLinks(), 2)
	overlay, patch := topo.GetLinks()[0], topo.GetLinks()[1]
	assert.Equal(t, platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_PATCH, patch.GetKind())
	assert.Equal(t, platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_UP, patch.GetState())
	assert.Equal(t, "patch-int", patch.GetA().GetPort())
	assert.Equal(t, "br-int", patch.GetB().GetBridge())
	assert.Equal(t, "patch-fabric", patch.GetB().GetPort())
	assert.Empty(t, patch.GetA().GetAddress())

	// The far end is on another host, so the link is open.
	assert.Equal(t, platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_OVERLAY, overlay.GetKind())
	assert.Equal(t, platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_OPEN, overlay.GetState())
	assert.EqualValues(t, 100012, overlay.GetSegment())
	assert.Equal(t, "7", overlay.GetA().GetHostId())
	assert.Equal(t, "vxlan0", overlay.GetA().GetPort())
	assert.Equal(t, "192.0.2.1", overlay.GetA().GetAddress())
	assert.Equal(t, "192.0.2.2", overlay.GetB().GetAddress())

	assert.EqualValues(t, 1, topo.GetPagination().GetTotalItems())
}

// The Unix-socket operator and the embedded host get the whole network; a
// caller nothing vouches for gets none of it.
func TestGetNetworkTopology_UnboundCaller(t *testing.T) {
	svc := newTopologyTestService()
	resp, err := svc.GetNetworkTopology(peercred.ContextWithProcessCredentials(context.Background()), &platformv1.GetNetworkTopologyRequest{})
	require.NoError(t, err)
	assert.Len(t, resp.GetTopology().GetLinks(), 2)

	_, err = svc.GetNetworkTopology(context.Background(), &platformv1.GetNetworkTopologyRequest{})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestGetNetworkTopology_TenantCaller(t *testing.T) {
	svc := newTopologyTestService()
	resp, err := svc.GetNetworkTopology(topologyCallerCtx("tenant-a"), &platformv1.GetNetworkTopologyRequest{})
	require.NoError(t, err)
	topo := resp.GetTopology()

	require.Len(t, topo.GetHosts(), 1)
	host := topo.GetHosts()[0]
	assert.Equal(t, "7", host.GetId())
	assert.Empty(t, host.GetName())
	require.Len(t, host.GetBridges(), 1)
	assert.Nil(t, host.GetBridges()[0].PortCount)
	assert.Nil(t, host.GetBridges()[0].FlowCount)
	require.Len(t, host.GetBridges()[0].GetPorts(), 1)
	assert.Equal(t, "tap-web", host.GetBridges()[0].GetPorts()[0].GetName())
	assert.Empty(t, topo.GetLinks())

	// Another tenant, and a caller whose tenant is not known, see nothing.
	for _, caller := range []string{"tenant-b", ""} {
		resp, err := svc.GetNetworkTopology(topologyCallerCtx(caller), &platformv1.GetNetworkTopologyRequest{})
		require.NoError(t, err)
		assert.Empty(t, resp.GetTopology().GetHosts(), "caller %q", caller)
		assert.Empty(t, resp.GetTopology().GetLinks(), "caller %q", caller)
		assert.Zero(t, resp.GetTopology().GetPagination().GetTotalItems(), "caller %q", caller)
	}
}

func TestGetNetworkTopology_NoSwitch(t *testing.T) {
	// The stub of a host with no Open vSwitch.
	_, err := (&SDNService{systemTenantID: "system"}).GetNetworkTopology(
		topologyCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err))

	// A switch that does not answer is no empty network.
	svc := newTopologyTestService()
	svc.ovsClient.(*ConfigurableMockOVSClient).listBridgesFunc = func(context.Context) ([]*ovs.Bridge, error) {
		return nil, ovs.ErrConnectionFailed
	}
	_, err = svc.GetNetworkTopology(topologyCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestGetNetworkTopology_Pages(t *testing.T) {
	svc := newTopologyTestService()
	resp, err := svc.GetNetworkTopology(topologyCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{
		Pagination: &platformv1.PaginationRequest{Page: 2, PageSize: 1},
	})
	require.NoError(t, err)
	assert.Empty(t, resp.GetTopology().GetHosts())
	assert.Empty(t, resp.GetTopology().GetLinks(), "a page has the links of its own hosts")
	assert.EqualValues(t, 1, resp.GetTopology().GetPagination().GetTotalItems())

	_, err = svc.GetNetworkTopology(topologyCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{
		Pagination: &platformv1.PaginationRequest{SortBy: "color"},
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

// topologyTestStart is the time the clock of a topologyTestCluster starts at.
var topologyTestStart = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// signalledRecords tells the test of each record a publisher has written.
type signalledRecords struct {
	*cluster.TopologyDAO
	written chan string
}

func (r signalledRecords) Put(ctx context.Context, host topology.Host) error {
	err := r.TopologyDAO.Put(ctx, host)
	r.written <- host.ID
	return err
}

// topologyTestCluster is a cluster whose hosts have one store and one clock.
type topologyTestCluster struct {
	storage *quicbaas.MockStorage
	records signalledRecords
	nodes   *fakeClusterServicer
	now     time.Time
}

func newTopologyTestCluster(t *testing.T, nodeIDs ...uint64) *topologyTestCluster {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	c := &topologyTestCluster{
		storage: storage,
		records: signalledRecords{cluster.NewTopologyDAO(storage, logging.DefaultLogger()), make(chan string, 8)},
		nodes:   &fakeClusterServicer{nodes: &ClusterNodesInfo{}},
		now:     topologyTestStart,
	}
	for _, id := range nodeIDs {
		c.nodes.nodes.Nodes = append(c.nodes.nodes.Nodes, ClusterNodeInfo{ID: id})
	}
	return c
}

// service is the SDN service of the host id with the tunnel local to remote.
func (c *topologyTestCluster) service(id uint64, local, remote string) *SDNService {
	backend := newClusterGRPCBackend()
	backend.set(c.nodes)
	svc := newTopologyTestService()
	name := formatClusterNodeID(id)
	svc.setTopologySource(topologySource{
		host: func() topology.Identity { return topology.Identity{ID: name, Name: "host-" + name} },
		tunnels: func() []topology.Tunnel {
			return []topology.Tunnel{{
				Local: netip.MustParseAddr(local), Remote: netip.MustParseAddr(remote),
				Segment: 100012, State: topology.StateUp,
			}}
		},
		clustered: func() bool { return true },
		members: func(ctx context.Context) ([]topology.Identity, error) {
			return clusterTopologyMembers(ctx, backend)
		},
		records: c.records,
		peers:   topologyPeers(),
		now:     func() time.Time { return c.now },
	})
	return svc
}

// publish runs the publisher of svc until it has written one record.
func (c *topologyTestCluster) publish(t *testing.T, svc *SDNService) {
	t.Helper()
	stop := svc.startTopologyPublisher(logging.DefaultLogger())
	defer stop()
	select {
	case <-c.records.written:
	case <-time.After(30 * time.Second):
		t.Fatal("the publisher wrote no record")
	}
}

func askTopology(t *testing.T, svc *SDNService, tenant string, page *platformv1.PaginationRequest) *platformv1.NetworkTopology {
	t.Helper()
	resp, err := svc.GetNetworkTopology(topologyCallerCtx(tenant), &platformv1.GetNetworkTopologyRequest{Pagination: page})
	require.NoError(t, err)
	return resp.GetTopology()
}

// overlayLink returns the one overlay link of topo.
func overlayLink(t *testing.T, topo *platformv1.NetworkTopology) *platformv1.TopologyLink {
	t.Helper()
	var found []*platformv1.TopologyLink
	for _, l := range topo.GetLinks() {
		if l.GetKind() == platformv1.TopologyLinkKind_TOPOLOGY_LINK_KIND_OVERLAY {
			found = append(found, l)
		}
	}
	require.Len(t, found, 1)
	return found[0]
}

func TestGetNetworkTopology_SilentHostIsListed(t *testing.T) {
	c := newTopologyTestCluster(t, 7, 8)
	seven, eight := c.service(7, "192.0.2.1", "192.0.2.2"), c.service(8, "192.0.2.2", "192.0.2.1")
	c.publish(t, eight)

	// The host that is asked is read at the call, the other from its record.
	c.now = topologyTestStart.Add(90 * time.Second)
	topo := askTopology(t, seven, "system", nil)
	require.Len(t, topo.GetHosts(), 2)
	asked, other := topo.GetHosts()[0], topo.GetHosts()[1]
	assert.Equal(t, "7", asked.GetId())
	assert.Equal(t, c.now, asked.GetReadAt().AsTime())
	assert.Equal(t, "8", other.GetId())
	assert.Equal(t, "host-8", other.GetName())
	assert.Equal(t, topologyTestStart, other.GetReadAt().AsTime())
	assert.Equal(t, platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_ANSWERING, other.GetState())
	assert.Len(t, other.GetBridges(), 2)

	link := overlayLink(t, topo)
	assert.Equal(t, platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_UP, link.GetState())
	assert.Equal(t, "7", link.GetA().GetHostId())
	assert.Equal(t, "8", link.GetB().GetHostId())
	assert.Equal(t, "vxlan0", link.GetB().GetPort())

	// Host 8 stopped: past 90 seconds it does not answer, and has what it had.
	c.now = c.now.Add(time.Second)
	topo = askTopology(t, seven, "system", nil)
	require.Len(t, topo.GetHosts(), 2)
	assert.Equal(t, platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_ANSWERING, topo.GetHosts()[0].GetState())
	assert.Equal(t, platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_NOT_ANSWERING, topo.GetHosts()[1].GetState())
	assert.Len(t, topo.GetHosts()[1].GetBridges(), 2)
	assert.Equal(t, "8", overlayLink(t, topo).GetB().GetHostId())
}

func TestGetNetworkTopology_MemberWithoutARecordIsListed(t *testing.T) {
	c := newTopologyTestCluster(t, 7, 9)
	topo := askTopology(t, c.service(7, "192.0.2.1", "192.0.2.2"), "system", nil)
	require.Len(t, topo.GetHosts(), 2)
	silent := topo.GetHosts()[1]
	assert.Equal(t, "9", silent.GetId())
	assert.Equal(t, platformv1.TopologyHostState_TOPOLOGY_HOST_STATE_NOT_ANSWERING, silent.GetState())
	assert.Nil(t, silent.GetReadAt(), "it was never read")
	assert.Empty(t, silent.GetBridges())
	assert.Equal(t, platformv1.TopologyLinkState_TOPOLOGY_LINK_STATE_OPEN, overlayLink(t, topo).GetState())
}

func TestGetNetworkTopology_PagesByHost(t *testing.T) {
	c := newTopologyTestCluster(t, 7, 8)
	seven, eight := c.service(7, "192.0.2.1", "192.0.2.2"), c.service(8, "192.0.2.2", "192.0.2.1")
	c.publish(t, eight)
	for page, id := range []string{"7", "8"} {
		topo := askTopology(t, seven, "system", &platformv1.PaginationRequest{Page: uint32(page + 1), PageSize: 1})
		require.Len(t, topo.GetHosts(), 1)
		assert.Equal(t, id, topo.GetHosts()[0].GetId())
		assert.EqualValues(t, 2, topo.GetPagination().GetTotalItems())
		require.Len(t, topo.GetLinks(), 2, "the host's patch and the link to the other page's host")
		link := overlayLink(t, topo)
		assert.Equal(t, "7", link.GetA().GetHostId())
		assert.Equal(t, "8", link.GetB().GetHostId())
	}
}

// A tenant gets no more of another host than of the one it asks, whether the
// other host answers or not.
func TestGetNetworkTopology_TenantCallerOfTwoHosts(t *testing.T) {
	c := newTopologyTestCluster(t, 7, 8, 9)
	seven, eight := c.service(7, "192.0.2.1", "192.0.2.2"), c.service(8, "192.0.2.2", "192.0.2.1")
	c.publish(t, eight)
	for _, age := range []time.Duration{0, time.Hour} {
		c.now = topologyTestStart.Add(age)
		topo := askTopology(t, seven, "tenant-a", nil)
		require.Len(t, topo.GetHosts(), 2, "host 9 has nothing of the tenant")
		assert.Empty(t, topo.GetLinks())
		for _, host := range topo.GetHosts() {
			assert.Empty(t, host.GetName())
			require.Len(t, host.GetBridges(), 1)
			assert.Nil(t, host.GetBridges()[0].PortCount)
			assert.Nil(t, host.GetBridges()[0].FlowCount)
			require.Len(t, host.GetBridges()[0].GetPorts(), 1)
			assert.Equal(t, "tenant-a", host.GetBridges()[0].GetPorts()[0].GetTenantId())
		}
		assert.Empty(t, askTopology(t, seven, "tenant-b", nil).GetHosts())
	}
}

// A client certificate of the system tenant gets the whole network only when
// its stored user has sdn:read. Nothing of the network is in the refusal.
func TestGetNetworkTopology_SystemCertificateNeedsSDNRead(t *testing.T) {
	c := newTopologyTestCluster(t, 7, 8)
	seven, eight := c.service(7, "192.0.2.1", "192.0.2.2"), c.service(8, "192.0.2.2", "192.0.2.1")
	c.publish(t, eight)
	withPeers := func(change func(*iamTokenAuthorizer)) *iamTokenAuthorizer {
		peers := topologyPeers()
		change(peers)
		return peers
	}
	noRole := &storedUsersIAM{users: []*sdkiam.User{{
		ID: "7301", TenantID: "system", Username: "operator", Lifecycle: "active", Roles: []string{"auditor"},
	}}}

	for name, peers := range map[string]*iamTokenAuthorizer{
		"no grant":      withPeers(func(a *iamTokenAuthorizer) { a.iam = noRole }),
		"unknown user":  withPeers(func(a *iamTokenAuthorizer) { a.iam = &storedUsersIAM{} }),
		"no user store": withPeers(func(a *iamTokenAuthorizer) { a.iam = nil }),
		"no decision point": withPeers(func(a *iamTokenAuthorizer) {
			a.pep = nil
		}),
		"no decision": withPeers(func(a *iamTokenAuthorizer) {
			a.pep = &mockSDKPEPClient{checkFunc: func(context.Context, *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
				return &sdkiam.CheckResponse{Allowed: true}, assert.AnError
			}}
		}),
		"not configured": nil,
	} {
		t.Run(name, func(t *testing.T) {
			src := seven.topologySource
			src.peers = peers
			svc := c.service(7, "192.0.2.1", "192.0.2.2")
			svc.setTopologySource(src)

			resp, err := svc.GetNetworkTopology(topologyCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{})
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
			assert.Nil(t, resp)

			// The certificate of another tenant needs no grant for its own part,
			// and the operator on the host's socket needs none for the whole.
			own := askTopology(t, svc, "tenant-a", nil)
			require.Len(t, own.GetHosts(), 2)
			assert.Empty(t, own.GetLinks())
			for _, host := range own.GetHosts() {
				require.Len(t, host.GetBridges(), 1)
				require.Len(t, host.GetBridges()[0].GetPorts(), 1)
				assert.Equal(t, "tenant-a", host.GetBridges()[0].GetPorts()[0].GetTenantId())
			}
			local, err := svc.GetNetworkTopology(operatorContext(), &platformv1.GetNetworkTopologyRequest{})
			require.NoError(t, err)
			assert.Len(t, local.GetTopology().GetHosts(), 2)
		})
	}

	// A certificate that names no user has no grant to verify.
	_, err := seven.GetNetworkTopology(tenantCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// With the grant, and with a token whose scope the interceptor has checked,
	// the answer has every host.
	assert.Len(t, askTopology(t, seven, "system", nil).GetHosts(), 2)
	resp, err := seven.GetNetworkTopology(tokenCallerContext("system"), &platformv1.GetNetworkTopologyRequest{})
	require.NoError(t, err)
	assert.Len(t, resp.GetTopology().GetHosts(), 2)
}

// topologyGrant is the grant of a caller of tenant that holds sdn:read.
func topologyGrant(tenant string) *platformtoken.AuthorizedContext {
	return &platformtoken.AuthorizedContext{Subject: "7301", TenantID: tenant, Scopes: []string{"sdn:read"}}
}

// The grant a transport puts on the context of a system-tenant caller gives
// the whole network only with sdn:read.
func TestGetNetworkTopology_SystemGrantNeedsSDNRead(t *testing.T) {
	svc := newTopologyTestService()
	for name, withGrant := range map[string]func(context.Context, *platformtoken.AuthorizedContext) context.Context{
		"QUIC": func(ctx context.Context, grant *platformtoken.AuthorizedContext) context.Context {
			return quic.ContextWithAuthorizedContext(quic.ContextWithToken(ctx, "token"), grant)
		},
		"MCP": func(ctx context.Context, grant *platformtoken.AuthorizedContext) context.Context {
			return mcp.ContextWithAuthorizedContext(mcp.ContextWithToken(ctx, "token"), grant)
		},
		"web service": webiam.SetAuthorizedContext,
	} {
		t.Run(name, func(t *testing.T) {
			grant := topologyGrant("system")
			resp, err := svc.GetNetworkTopology(withGrant(context.Background(), grant), &platformv1.GetNetworkTopologyRequest{})
			require.NoError(t, err)
			assert.Len(t, resp.GetTopology().GetHosts(), 1)

			grant.Scopes = []string{"sdn:write"}
			resp, err = svc.GetNetworkTopology(withGrant(context.Background(), grant), &platformv1.GetNetworkTopologyRequest{})
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
			assert.Nil(t, resp)
		})
	}
}

// A part of the network is never given as the whole.
func TestGetNetworkTopology_StoreNotRead(t *testing.T) {
	c := newTopologyTestCluster(t, 7, 8)
	svc := c.service(7, "192.0.2.1", "192.0.2.2")
	refused := func(what string) {
		t.Helper()
		_, err := svc.GetNetworkTopology(topologyCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{})
		assert.Equal(t, codes.Unavailable, status.Code(err), what)
	}
	c.storage.GetError = assert.AnError
	refused("the store")
	c.storage.GetError = nil
	c.nodes.nodesErr = assert.AnError
	refused("the members")
	c.nodes.nodes, c.nodes.nodesErr = nil, nil
	refused("no list of members")
	c.nodes.nodes = &ClusterNodesInfo{}
	refused("an empty list of members")
	c.nodes.nodes = &ClusterNodesInfo{Nodes: []ClusterNodeInfo{{ID: 8}}}
	refused("a list without this host")
	c.nodes.nodes.Nodes = append(c.nodes.nodes.Nodes, ClusterNodeInfo{ID: 7})
	src := svc.topologySource
	src.records = nil
	svc.setTopologySource(src)
	refused("no store")

	// A host in no cluster is the whole network and needs no store.
	src.clustered = func() bool { return false }
	svc.setTopologySource(src)
	assert.Len(t, askTopology(t, svc, "system", nil).GetHosts(), 1)
}

func TestStartTopologyPublisher(t *testing.T) {
	c := newTopologyTestCluster(t, 7)
	logger := logging.DefaultLogger()

	// No switch, and no store.
	(&SDNService{}).startTopologyPublisher(logger)()
	newTopologyTestService().startTopologyPublisher(logger)()

	// A host in no cluster keeps no record.
	svc := c.service(7, "192.0.2.1", "192.0.2.2")
	src := svc.topologySource
	asked := make(chan struct{}, 8)
	src.clustered = func() bool {
		asked <- struct{}{}
		return false
	}
	svc.setTopologySource(src)
	stop := svc.startTopologyPublisher(logger)
	<-asked
	stop()
	assert.Empty(t, c.records.written)
}

// configured is the source of the daemon of node 7 with the datastore config.
func (c *topologyTestCluster) configured(backend *clusterGRPCBackend, config *quicbaas.Config) topologySource {
	src := newTopologySource(&Config{App: &app.App{QuicBaaSConfig: config}}, backend, nil)
	src.records = c.records
	return src
}

func TestStartTopologyPublisher_MemberOfACluster(t *testing.T) {
	c := newTopologyTestCluster(t, 7)
	c.nodes.nodeID = 7
	backend := newClusterGRPCBackend()
	member := &quicbaas.Config{NodeID: 7, JoinAddresses: []string{"7=192.0.2.7:4001", "8=192.0.2.8:4001"}}

	// A member that has no node id yet writes no record under another name.
	starting := newTopologyTestService()
	starting.setTopologySource(c.configured(backend, member))
	stop := starting.startTopologyPublisher(logging.DefaultLogger())
	defer stop()
	select {
	case id := <-c.records.written:
		assert.Empty(t, id)
	case <-time.After(30 * time.Second):
		t.Fatal("the publisher tried no record")
	}
	assert.Zero(t, c.storage.Count("SDNTopology"))
	stop()

	backend.set(c.nodes)
	clustered := newTopologyTestService()
	clustered.setTopologySource(c.configured(backend, member))
	c.publish(t, clustered)
	assert.Equal(t, 1, c.storage.Count("SDNTopology"))
}

// A standalone datastore has a node id as a cluster's does, so the
// configuration says which of the two a host is.
func TestStartTopologyPublisher_StandaloneWritesNoRecord(t *testing.T) {
	c := newTopologyTestCluster(t, 7)
	c.nodes.nodeID = 7
	backend := newClusterGRPCBackend()
	backend.set(c.nodes)
	for name, config := range map[string]*quicbaas.Config{"standalone": {NodeID: 7}, "no datastore": nil} {
		svc := newTopologyTestService()
		src := c.configured(backend, config)
		svc.setTopologySource(src)
		assert.Equal(t, "7", src.host().ID, name)
		assert.False(t, src.inCluster(), name)

		// The publisher asks whether it is in a cluster before it reads.
		asked := make(chan struct{}, 8)
		inCluster := src.clustered
		src.clustered = func() bool {
			defer func() { asked <- struct{}{} }()
			return inCluster()
		}
		svc.setTopologySource(src)
		stop := svc.startTopologyPublisher(logging.DefaultLogger())
		<-asked
		stop()
		assert.Empty(t, c.records.written, name)
	}
}

func TestClusterTopologyMembers(t *testing.T) {
	backend := newClusterGRPCBackend()
	_, err := clusterTopologyMembers(context.Background(), backend)
	assert.Error(t, err)
	_, clustered := clusterNodeID(backend)
	assert.False(t, clustered)

	for _, none := range []*ClusterNodesInfo{nil, {}} {
		backend.set(&fakeClusterServicer{nodeID: 7, nodes: none})
		_, err = clusterTopologyMembers(context.Background(), backend)
		assert.ErrorIs(t, err, errNoClusterMembers)
	}

	backend.set(&fakeClusterServicer{nodeID: 7, nodes: &ClusterNodesInfo{Nodes: []ClusterNodeInfo{{ID: 7}, {ID: 8}}}})
	members, err := clusterTopologyMembers(context.Background(), backend)
	require.NoError(t, err)
	assert.Equal(t, []topology.Identity{{ID: "7"}, {ID: "8"}}, members)
	id, clustered := clusterNodeID(backend)
	assert.True(t, clustered)
	assert.EqualValues(t, 7, id)
}

// A host is named by its cluster node id once it is in a cluster.
func TestClusterTopologyHost(t *testing.T) {
	backend := newClusterGRPCBackend()
	assert.Equal(t, topology.Identity{ID: "host-a", Name: "host-a"}, clusterTopologyHost(backend, "host-a"))
	backend.set(&fakeClusterServicer{})
	assert.Equal(t, topology.Identity{ID: "host-a", Name: "host-a"}, clusterTopologyHost(backend, "host-a"))
	backend.set(&fakeClusterServicer{nodeID: 7})
	assert.Equal(t, topology.Identity{ID: "7", Name: "host-a"}, clusterTopologyHost(backend, "host-a"))
	assert.Equal(t, getHostname(), clusterTopologyHost(backend, "").Name)
}

func TestOverlayTopologyTunnels(t *testing.T) {
	assert.Empty(t, overlayTopologyTunnels(nil))
	assert.Empty(t, overlayTopologyTunnels(&stubOverlayController{}))

	local, remote := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for status, want := range map[vxlan.TunnelStatus]topology.State{
		vxlan.TunnelStatusUp: topology.StateUp, vxlan.TunnelStatusDown: topology.StateDown,
		vxlan.TunnelStatusError: topology.StateDown, vxlan.TunnelStatusUnknown: topology.StateUnknown,
	} {
		ctrl := &stubOverlayController{state: &overlay.State{Tunnels: []overlay.TunnelInfo{
			{LocalVTEP: local, RemoteVTEP: remote, VNI: 100012, State: status},
		}}}
		assert.Equal(t, []topology.Tunnel{{Local: local, Remote: remote, Segment: 100012, State: want}},
			overlayTopologyTunnels(ctrl))
	}
}
