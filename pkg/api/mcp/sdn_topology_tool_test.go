// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package mcp

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

// topologyTestProvider serves an SDNService servicer to sdn_get_topology.
type topologyTestProvider struct {
	*mockServiceProvider
	server platformv1.SDNServiceServer
}

func (p topologyTestProvider) SDNGetNetworkTopology(ctx context.Context, req *platformv1.GetNetworkTopologyRequest) (*platformv1.GetNetworkTopologyResponse, error) {
	if p.server == nil {
		return nil, ErrAppServiceNotConfigured{Service: "sdn"}
	}
	return p.server.GetNetworkTopology(ctx, req)
}

// fakeTopologyServer records the request and the caller it was given.
type fakeTopologyServer struct {
	platformv1.UnimplementedSDNServiceServer
	calls  int
	got    *platformv1.GetNetworkTopologyRequest
	caller *platformtoken.AuthorizedContext
	err    error
}

func (f *fakeTopologyServer) GetNetworkTopology(ctx context.Context, req *platformv1.GetNetworkTopologyRequest) (*platformv1.GetNetworkTopologyResponse, error) {
	f.calls++
	f.got = req
	f.caller, _ = AuthorizedContextFromContext(ctx)
	if f.err != nil {
		return nil, f.err
	}
	return &platformv1.GetNetworkTopologyResponse{Topology: &platformv1.NetworkTopology{
		Hosts: []*platformv1.TopologyHost{{Id: "host-a"}},
	}}, nil
}

func newTopologyRegistry(server platformv1.SDNServiceServer) *ToolRegistry {
	return NewToolRegistry(topologyTestProvider{mockServiceProvider: newMockServiceProvider(), server: server}, newTestLogger())
}

// The tool needs the scope its gRPC method needs: a caller without it is
// refused before the SDN service runs, and a caller with it reaches the
// service as itself.
func TestSDNTopologyTool_Permission(t *testing.T) {
	scope := grpcapi.ScopeForMethod(platformv1.SDNService_GetNetworkTopology_FullMethodName)
	require.Equal(t, "sdn:read", scope)
	require.Equal(t, scope, declaredToolPermissions(PlatformTools{})["sdn_get_topology"])

	for name, tc := range map[string]struct {
		scopes  []string
		allowed bool
	}{
		"the read scope":    {scopes: []string{"sdn:read"}, allowed: true},
		"no scope":          {},
		"another action":    {scopes: []string{"sdn:write"}},
		"another component": {scopes: []string{"vm:read"}},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeTopologyServer{}
			server := NewServer(topologyTestProvider{mockServiceProvider: newMockServiceProvider(), server: fake}, nil, newTestLogger())
			server.SetAuthorizationService(nil, &claimsAuthManagerStub{authCtx: &platformtoken.AuthorizedContext{
				Subject:  "reader",
				TenantID: "tenant-a",
				Scopes:   tc.scopes,
			}})

			resp := server.handleRequest(context.Background(), &mcpwire.JSONRPCRequest{
				JSONRPC: "2.0",
				ID:      1,
				Method:  "tools/call",
				Params:  map[string]interface{}{"name": "sdn_get_topology", "arguments": map[string]interface{}{}, "_token": "caller"},
			})

			if tc.allowed {
				require.Nil(t, resp.Error)
				require.Equal(t, 1, fake.calls)
				require.NotNil(t, fake.caller, "the service must see the caller")
				assert.Equal(t, "tenant-a", fake.caller.TenantID)
				return
			}
			require.NotNil(t, resp.Error)
			assert.Equal(t, authErrorCodes[AuthErrorPermissionDenied], resp.Error.Code)
			assert.Zero(t, fake.calls, "the SDN service ran for a refused caller")
		})
	}
}

// The arguments are the gRPC request and the result is the gRPC response,
// under the proto field names.
func TestSDNTopologyTool_CallsTheService(t *testing.T) {
	fake := &fakeTopologyServer{}

	result, err := newTopologyRegistry(fake).ExecuteTool(context.Background(), "sdn_get_topology",
		map[string]interface{}{"pagination": map[string]interface{}{"page": 2, "page_size": 10}})

	require.NoError(t, err)
	assert.Equal(t, int32(2), int32(fake.got.GetPagination().GetPage()))
	assert.Equal(t, int32(10), int32(fake.got.GetPagination().GetPageSize()))
	assert.Equal(t, map[string]interface{}{
		"topology": map[string]interface{}{
			"hosts": []interface{}{map[string]interface{}{"id": "host-a"}},
		},
	}, result)
}

// An argument the request does not have, such as a tenant, is refused before
// the service runs: the tenant is the caller's.
func TestSDNTopologyTool_RefusesATenantArgument(t *testing.T) {
	fake := &fakeTopologyServer{}

	_, err := newTopologyRegistry(fake).ExecuteTool(context.Background(), "sdn_get_topology",
		map[string]interface{}{"tenant_id": "tenant-b"})

	require.ErrorAs(t, err, &ErrInvalidArgument{})
	assert.Zero(t, fake.calls)
}

// A refusal by the service keeps its status, and a daemon without an SDN
// service answers Unavailable.
func TestSDNTopologyTool_Errors(t *testing.T) {
	refusing := &fakeTopologyServer{err: status.Error(codes.PermissionDenied, "refused")}
	_, err := newTopologyRegistry(refusing).ExecuteTool(context.Background(), "sdn_get_topology", nil)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	for name, registry := range map[string]*ToolRegistry{
		"provider without an SDN service": NewToolRegistry(newMockServiceProvider(), newTestLogger()),
		"nil SDN service":                 newTopologyRegistry(nil),
	} {
		_, err := registry.ExecuteTool(context.Background(), "sdn_get_topology", nil)
		require.ErrorAs(t, err, &ErrAppServiceNotConfigured{}, name)
		assert.Equal(t, mcpwire.CodeForClass(codes.Unavailable), toolErrorCode(err), name)
	}
}
