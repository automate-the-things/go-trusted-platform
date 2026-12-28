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

package sdn

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func (s *scriptedSDNServer) GetNetworkTopology(_ context.Context, req *platformv1.GetNetworkTopologyRequest) (*platformv1.GetNetworkTopologyResponse, error) {
	return answer[*platformv1.GetNetworkTopologyResponse](s, req)
}

// scopeGrants validates every request as a caller with these scopes.
type scopeGrants []string

func (g scopeGrants) Validate(context.Context, string, string, string, string) (*platformtoken.AuthorizedContext, error) {
	return &platformtoken.AuthorizedContext{Subject: "7301", TenantID: "tenant-a", Scopes: g}, nil
}

// serveTopology asks for the topology as a caller with grants, through the
// platform token middleware the webservice mounts.
func serveTopology(t *testing.T, server platformv1.SDNServiceServer, grants scopeGrants, body string) *httptest.ResponseRecorder {
	t.Helper()
	logger := newTestLogger()
	writer := response.NewResponseWriter(logger, nil)
	auth, err := webiam.NewPlatformTokenMiddleware(logger, writer, grants, webiam.PlatformTokenConfig{AllowBearer: true})
	require.NoError(t, err)
	sdnRouter := NewSDNRouter(logger, server, writer)
	sdnRouter.SetScopeAuthorizer(auth)
	root := mux.NewRouter()
	root.Use(auth.Handler)
	sdnRouter.RegisterRoutes(root.PathPrefix("/api/v1").Subrouter())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/sdn/topology", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer caller")
	rec := httptest.NewRecorder()
	root.ServeHTTP(rec, req)
	return rec
}

// A caller without sdn:read is refused and the service is not called.
func TestTopology_PermissionRefused(t *testing.T) {
	for name, grants := range map[string]scopeGrants{
		"no scope":      nil,
		"another scope": {"dns:read", "sdn:write"},
	} {
		t.Run(name, func(t *testing.T) {
			server := &scriptedSDNServer{}
			rec := serveTopology(t, server, grants, "")
			assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.Nil(t, server.got, "a refused caller reached the service")
		})
	}

	t.Run("no scope authorizer", func(t *testing.T) {
		server := &scriptedSDNServer{}
		rec := serve(server, http.MethodGet, "/api/v1/sdn/topology", "")
		assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Nil(t, server.got, "a caller whose scope was not checked reached the service")
	})
}

// A caller with sdn:read gets the service's answer to the page it asked for.
func TestTopology_Answer(t *testing.T) {
	resp := &platformv1.GetNetworkTopologyResponse{Topology: &platformv1.NetworkTopology{
		Hosts: []*platformv1.TopologyHost{{Id: "7"}},
	}}
	server := &scriptedSDNServer{resp: resp}
	rec := serveTopology(t, server, scopeGrants{"sdn:read"}, `{"pagination":{"page":2,"pageSize":10}}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	want := &platformv1.GetNetworkTopologyRequest{Pagination: &platformv1.PaginationRequest{Page: 2, PageSize: 10}}
	assert.True(t, proto.Equal(want, server.got), "got %v", server.got)
	got := &platformv1.GetNetworkTopologyResponse{}
	payload(t, rec, got)
	assert.True(t, proto.Equal(resp, got), "got %v", got)

	t.Run("no service", func(t *testing.T) {
		assert.Equal(t, http.StatusServiceUnavailable, serveTopology(t, nil, scopeGrants{"sdn:read"}, "").Code)
	})
	t.Run("service error", func(t *testing.T) {
		failing := &scriptedSDNServer{err: status.Error(codes.InvalidArgument, "page_size")}
		assert.Equal(t, http.StatusBadRequest, serveTopology(t, failing, scopeGrants{"sdn:read"}, "").Code)
	})
}
