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

package v1

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/jwt"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// topologySDN counts the calls that reach the SDN service.
type topologySDN struct {
	platformv1.UnimplementedSDNServiceServer
	reads, writes int
}

func (s *topologySDN) GetNetworkTopology(context.Context, *platformv1.GetNetworkTopologyRequest) (*platformv1.GetNetworkTopologyResponse, error) {
	s.reads++
	return &platformv1.GetNetworkTopologyResponse{Topology: &platformv1.NetworkTopology{}}, nil
}

func (s *topologySDN) CreateBridge(context.Context, *platformv1.CreateBridgeRequest) (*platformv1.CreateBridgeResponse, error) {
	s.writes++
	return &platformv1.CreateBridgeResponse{}, nil
}

// sdnSessionRegistry is fakeSDNGatewayRegistry with the session under test.
type sdnSessionRegistry struct {
	*fakeSDNGatewayRegistry
	session jwt.TokenHandler
}

func (r *sdnSessionRegistry) JSONWebTokenHandler() jwt.TokenHandler { return r.session }

// The production router admits a reader to the topology by the scope sdn:read,
// whatever its roles, and keeps the network's mutations to administrators.
func TestSDNRoutes_TopologyNeedsScopeNotAdmin(t *testing.T) {
	for name, tc := range map[string]struct {
		roles, scopes []string
		read, mutate  bool
	}{
		"reader":              {roles: []string{"net-reader"}, scopes: []string{"sdn:read"}, read: true},
		"no role":             {scopes: []string{"sdn:read"}, read: true},
		"reader of another":   {roles: []string{"net-reader"}, scopes: []string{"dns:read"}},
		"admin":               {roles: []string{common.ROLE_ADMIN}, scopes: []string{"sdn:read"}, read: true, mutate: true},
		"admin without scope": {roles: []string{common.ROLE_ADMIN}, mutate: true},
	} {
		t.Run(name, func(t *testing.T) {
			logger := testLogger()
			writer := response.NewResponseWriter(logger, nil)
			svc := &topologySDN{}
			mr := mux.NewRouter()
			(&Router{
				logger: logger, responseWriter: writer, router: mr,
				restHandlerRegistry: &sdnSessionRegistry{
					fakeSDNGatewayRegistry: &fakeSDNGatewayRegistry{sdn: svc, writer: writer},
					session:                &scopedSessionAuth{sessionAuth: sessionAuth{roles: tc.roles, tenantID: "tenant-a"}, scopes: tc.scopes},
				},
				serviceRegistry: NewServiceRegistry(logger, writer),
			}).sdnRoutes()

			check := func(method, path string, allowed bool, calls *int) {
				rec := httptest.NewRecorder()
				mr.ServeHTTP(rec, httptest.NewRequest(method, path, http.NoBody))
				if !allowed {
					assert.Equal(t, http.StatusForbidden, rec.Code, "%s %s", method, path)
					assert.Zero(t, *calls, "a refused %s %s reached the service", method, path)
					return
				}
				assert.Less(t, rec.Code, 300, "%s %s: %s", method, path, rec.Body.String())
				assert.Equal(t, 1, *calls)
			}
			check(http.MethodGet, "/sdn/topology", tc.read, &svc.reads)
			check(http.MethodPost, "/sdn/bridges", tc.mutate, &svc.writes)
		})
	}
}
