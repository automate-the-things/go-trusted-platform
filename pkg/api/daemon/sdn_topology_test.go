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
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/overlay"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/topology"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/vxlan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkgrpc "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/grpc"
	sdkunix "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/unix"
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
	})
	return svc
}

func TestGetNetworkTopology_OneHost(t *testing.T) {
	svc := newTopologyTestService()
	before := time.Now()
	resp, err := svc.GetNetworkTopology(tenantCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{})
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
	resp, err := svc.GetNetworkTopology(tenantCallerCtx("tenant-a"), &platformv1.GetNetworkTopologyRequest{})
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
		resp, err := svc.GetNetworkTopology(tenantCallerCtx(caller), &platformv1.GetNetworkTopologyRequest{})
		require.NoError(t, err)
		assert.Empty(t, resp.GetTopology().GetHosts(), "caller %q", caller)
		assert.Empty(t, resp.GetTopology().GetLinks(), "caller %q", caller)
		assert.Zero(t, resp.GetTopology().GetPagination().GetTotalItems(), "caller %q", caller)
	}
}

func TestGetNetworkTopology_NoSwitch(t *testing.T) {
	// The stub of a host with no Open vSwitch.
	_, err := (&SDNService{systemTenantID: "system"}).GetNetworkTopology(
		tenantCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err))

	// A switch that does not answer is no empty network.
	svc := newTopologyTestService()
	svc.ovsClient.(*ConfigurableMockOVSClient).listBridgesFunc = func(context.Context) ([]*ovs.Bridge, error) {
		return nil, ovs.ErrConnectionFailed
	}
	_, err = svc.GetNetworkTopology(tenantCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestGetNetworkTopology_Pages(t *testing.T) {
	svc := newTopologyTestService()
	resp, err := svc.GetNetworkTopology(tenantCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{
		Pagination: &platformv1.PaginationRequest{Page: 2, PageSize: 1},
	})
	require.NoError(t, err)
	assert.Empty(t, resp.GetTopology().GetHosts())
	assert.Empty(t, resp.GetTopology().GetLinks(), "a page has the links of its own hosts")
	assert.EqualValues(t, 1, resp.GetTopology().GetPagination().GetTotalItems())

	_, err = svc.GetNetworkTopology(tenantCallerCtx("system"), &platformv1.GetNetworkTopologyRequest{
		Pagination: &platformv1.PaginationRequest{SortBy: "color"},
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

// gRPC, the Unix socket and the embedded client reach the same service.
func TestGetNetworkTopology_Transports(t *testing.T) {
	f := &sdnPortAuthParityFixture{svc: newTopologyTestService(), tls: testutil.GenerateTestTLSBundle(t)}
	asTenant := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		return next(context.WithValue(ctx, ContextKeyIdentity, &auth.Identity{TenantID: "tenant-a"}), req)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	serveGRPCServices(t, lis, f.register,
		grpc.Creds(credentials.NewTLS(f.tls.ServerTLSConfig())), grpc.UnaryInterceptor(asTenant))
	grpcAdapter, err := sdkgrpc.Connect(context.Background(), platform.NewOptions(
		platform.WithGRPCAddr(lis.Addr().String()),
		platform.WithTLSConfig(f.tls.ClientTLSConfig()),
	))
	grpcClient := platformv1.NewSDNServiceClient(connection(t, grpcAdapter, err))

	// A unix socket path must fit in 108 bytes; t.TempDir can exceed it.
	dir, err := os.MkdirTemp("", "sdn-topology")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, os.RemoveAll(dir)) })
	socket := filepath.Join(dir, "platformd.sock")
	unixLis, err := net.Listen("unix", socket)
	require.NoError(t, err)
	serveGRPCServices(t, unixLis, f.register, grpc.Creds(peercred.NewUnixTransportCredentials()),
		grpc.ChainUnaryInterceptor(peercred.UnixCredentialsUnaryInterceptor()))
	unixAdapter, err := sdkunix.Connect(context.Background(), platform.NewOptions(platform.WithUnixSocket(socket)))
	unixClient := platformv1.NewSDNServiceClient(connection(t, unixAdapter, err))

	for _, tr := range []struct {
		name      string
		client    platformv1.SDNServiceClient
		ctx       context.Context
		wantLinks int
	}{
		{"gRPC, a tenant", grpcClient, context.Background(), 0},
		{"Unix socket, the daemon's user", unixClient, context.Background(), 2},
		{"embedded, the host", f.embeddedClient(t), peercred.ContextWithProcessCredentials(context.Background()), 2},
		{"embedded, a tenant", f.embeddedClient(t), tenantCallerCtx("tenant-a"), 0},
	} {
		t.Run(tr.name, func(t *testing.T) {
			resp, err := tr.client.GetNetworkTopology(tr.ctx, &platformv1.GetNetworkTopologyRequest{})
			require.NoError(t, err)
			require.Len(t, resp.GetTopology().GetHosts(), 1)
			assert.Equal(t, "7", resp.GetTopology().GetHosts()[0].GetId())
			assert.Len(t, resp.GetTopology().GetLinks(), tr.wantLinks)
		})
	}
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
