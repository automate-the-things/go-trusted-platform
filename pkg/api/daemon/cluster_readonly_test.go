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

package daemon

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// removedClusterCalls are the membership calls the cluster service does not
// serve, by the name each transport would know them under.
var removedClusterCalls = []struct {
	rpc  string
	path string
	sub  byte
	tool string
}{
	{"/platform.v1.ClusterService/Bootstrap", "/api/v1/cluster/bootstrap", 0x01, "platform_cluster_bootstrap"},
	{"/platform.v1.ClusterService/Join", "/api/v1/cluster/join", 0x02, "platform_cluster_join"},
	{"/platform.v1.ClusterService/Leave", "/api/v1/cluster/leave", 0x03, "platform_cluster_leave"},
}

// TestClusterService_IsReadOnly checks that no transport offers a call that
// changes the cluster's membership: the three rpcs are unimplemented, their
// REST routes answer 404 and their QUIC sub-opcodes and MCP tools are
// unknown. The status and the node list keep answering beside them, the two
// QUIC sub-opcodes under their numbers.
func TestClusterService_IsReadOnly(t *testing.T) {
	newFake := func() *fakeClusterServicer {
		return &fakeClusterServicer{statusInfo: runningStatus(), nodes: stockNodes(), nodeID: 1, leader: true}
	}

	t.Run("gRPC", func(t *testing.T) {
		server := grpc.NewServer(grpc.Creds(local.NewCredentials()))
		_, backend := registerClusterGRPCService(logging.DefaultLogger(), server)
		fake := newFake()
		backend.set(fake)
		listener, err := net.Listen("unix", filepath.Join(shortSocketDir(t), "cluster.sock"))
		require.NoError(t, err)
		served := make(chan error, 1)
		go func() { served <- server.Serve(listener) }()
		t.Cleanup(func() {
			server.Stop()
			<-served
		})
		conn, err := grpc.NewClient("unix://"+listener.Addr().String(),
			grpc.WithTransportCredentials(local.NewCredentials()))
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, conn.Close()) })

		ctx := context.Background()
		for _, call := range removedClusterCalls {
			err := conn.Invoke(ctx, call.rpc, &platformv1.GetClusterStatusRequest{}, &platformv1.GetClusterStatusResponse{})
			assert.Equal(t, codes.Unimplemented, status.Code(err), "%s: %v", call.rpc, err)
		}
		assert.Equal(t, clusterCalls{}, fake.calls(), "a removed call reached the cluster")

		client := platformv1.NewClusterServiceClient(conn)
		_, err = client.GetStatus(ctx, &platformv1.GetClusterStatusRequest{})
		assert.NoError(t, err)
		_, err = client.ListNodes(ctx, &platformv1.ListClusterNodesRequest{})
		assert.NoError(t, err)
	})

	t.Run("REST", func(t *testing.T) {
		fake := newFake()
		s := newClusterRESTServer(t, fake)
		for _, call := range removedClusterCalls {
			code, body := doJSONAs(t, s, s6OperatorToken, http.MethodPost, call.path, map[string]string{})
			assert.Equal(t, http.StatusNotFound, code, "POST %s: %s", call.path, body)
		}
		assert.Equal(t, clusterCalls{}, fake.calls(), "a removed call reached the cluster")

		for _, path := range []string{"/api/v1/cluster/status", "/api/v1/cluster/nodes"} {
			code, body := doJSONAs(t, s, s6OperatorToken, http.MethodGet, path, nil)
			assert.Equal(t, http.StatusOK, code, "GET %s: %s", path, body)
		}
	})

	t.Run("QUIC", func(t *testing.T) {
		h := newTestQUICServiceHandler(logging.DefaultLogger())
		service, backend := registerClusterGRPCService(logging.DefaultLogger())
		fake := newFake()
		backend.set(fake)
		h.SetClusterServer(service)
		dispatch := func(sub byte) *quicwire.Response {
			return h.handleClusterCategory(context.Background(),
				&quicwire.Request{Opcode: quicwire.OpClusterCategory, Payload: []byte{sub}})
		}
		for _, call := range removedClusterCalls {
			assert.Equal(t, quicwire.StatusNotImplemented, dispatch(call.sub).Status, "sub-opcode 0x%02x", call.sub)
		}
		assert.Equal(t, clusterCalls{}, fake.calls(), "a removed call reached the cluster")

		assert.Equal(t, byte(0x04), quicwire.ClusterSubGetStatus)
		assert.Equal(t, byte(0x05), quicwire.ClusterSubListNodes)
		assert.Len(t, clusterQUICHandlers, 2)
		for sub := range clusterQUICHandlers {
			assert.Contains(t, []byte{0x04, 0x05}, sub)
		}
	})

	t.Run("MCP", func(t *testing.T) {
		fake := newFake()
		provider := newProviderWithCluster(fake)
		noSuchTool, _ := callMCPToolAs(t, provider, "cluster:write", mcpTestTenant, "platform_cluster_no_such_tool", nil)
		unknown := mcpToolErrorCode(t, noSuchTool)
		for _, call := range removedClusterCalls {
			resp, _ := callMCPToolAs(t, provider, "cluster:write", mcpTestTenant, call.tool, nil)
			if assert.NotNil(t, resp.Error, call.tool) {
				assert.Equal(t, unknown, resp.Error.Code, call.tool)
			}
		}
		assert.Equal(t, clusterCalls{}, fake.calls(), "a removed call reached the cluster")

		for _, tool := range []string{"platform_cluster_status", "platform_cluster_list_nodes"} {
			mcpToolResult(t, callMCPTool(t, provider, "cluster:read", tool, nil))
		}
	})
}
