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

//go:build codec_msgpack

package daemon

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// listingComputeService answers ListVMs with one VM and records the request.
// Every other compute RPC is unimplemented.
type listingComputeService struct {
	platformv1.UnimplementedComputeServiceServer

	listed *platformv1.ListVMsRequest
}

func (s *listingComputeService) ListVMs(_ context.Context, req *platformv1.ListVMsRequest) (*platformv1.ListVMsResponse, error) {
	s.listed = req
	return &platformv1.ListVMsResponse{Vms: []*platformv1.VM{{Id: "vm-1"}}}, nil
}

// computeCreates are the bodies of the REST creates by route.
var computeCreates = map[string]string{
	"/api/v1/compute/vms":        `{"config":{"name":"vm"}}`,
	"/api/v1/compute/containers": `{"config":{"name":"c","image":"i","resources":{"max_cpus":3,"max_memory_mb":256}}}`,
}

// serveCompute mounts the compute routes over orch as the daemon does, and
// answers a request with a token of tenantID.
func serveCompute(t *testing.T, orch compute.Orchestrator, tenantID string) func(path string) *httptest.ResponseRecorder {
	t.Helper()
	key := newPTIssuerKey(t)
	server := newTPMTestRESTServer(t)
	server.SetComputeHandlers(NewComputeGRPCService(logging.DefaultLogger(), orch),
		restapi.NewScopeGuard(newSharedValidator(t, key.jwksHandler(t).URL, true), nil, slog.Default()))
	token := key.sign(t, "operator", tenantID, []string{"vm:write", "container:write"})
	return func(path string) *httptest.ResponseRecorder {
		return serveTPMBody(server, http.MethodPost, path, token, computeCreates[path])
	}
}

func TestREST_CreateChargesTheCaller(t *testing.T) {
	for path := range computeCreates {
		t.Run(path, func(t *testing.T) {
			orch := &payingOrchestrator{}
			w := serveCompute(t, orch, "tenant-a")(path)
			require.Less(t, w.Code, 300, w.Body.String())
			assert.Equal(t, []string{"tenant-a"}, orch.payers)

			orch = &payingOrchestrator{}
			w = serveCompute(t, orch, "")(path)
			assert.Equal(t, http.StatusForbidden, w.Code, "a remote caller without a tenant: %s", w.Body.String())
			assert.Empty(t, orch.payers)
		})
	}
}

func TestREST_ContainerLimitsAreCharged(t *testing.T) {
	orch := &payingOrchestrator{}
	w := serveCompute(t, orch, "tenant-a")("/api/v1/compute/containers")
	require.Less(t, w.Code, 300, w.Body.String())
	assert.Equal(t, computequota.ContainerLimits{CPUs: "3", Memory: "256M"}, orch.limits)
}

func TestREST_AtTheLimitIs429(t *testing.T) {
	serve := serveCompute(t, refusingOrchestrator{
		err: quota.ErrQuotaExceeded{TenantID: "tenant-a", Resource: quota.ResourceVMs, Requested: 1}}, "tenant-a")
	for path := range computeCreates {
		w := serve(path)
		assert.Equal(t, http.StatusTooManyRequests, w.Code, "%s: %s", path, w.Body.String())
	}
}

func TestRESTServer_SetComputeHandlers_NilMountsNothing(t *testing.T) {
	t.Parallel()
	server := newTPMTestRESTServer(t)

	server.SetComputeHandlers(nil, restapi.NewScopeGuard(nil, nil, slog.Default()))

	assert.Equal(t, http.StatusNotFound, serveTPMRoute(server, http.MethodGet, "/api/v1/compute/vms", "token").Code)
}

func TestRESTServer_SetComputeHandlers_ServesAScopedToken(t *testing.T) {
	t.Parallel()
	key := newPTIssuerKey(t)
	validator := newSharedValidator(t, key.jwksHandler(t).URL, true)
	reader := key.sign(t, "operator", "", []string{"vm:read"})
	containers := key.sign(t, "operator", "", []string{"container:read"})

	server := newTPMTestRESTServer(t)
	compute := &listingComputeService{}
	server.SetComputeHandlers(compute, restapi.NewScopeGuard(validator, nil, slog.Default()))

	t.Run("a vm:read token lists through the compute service", func(t *testing.T) {
		w := serveTPMRoute(server, http.MethodGet, "/api/v1/compute/vms?pagination.pageSize=5", reader)

		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), `"vms"`)
		require.NotNil(t, compute.listed)
		assert.Equal(t, uint32(5), compute.listed.GetPagination().GetPageSize())
	})

	t.Run("a token without vm:read is refused", func(t *testing.T) {
		assert.Equal(t, http.StatusForbidden, serveTPMRoute(server, http.MethodGet, "/api/v1/compute/vms", containers).Code)
	})

	t.Run("no token is refused", func(t *testing.T) {
		assert.Equal(t, http.StatusUnauthorized, serveTPMRoute(server, http.MethodGet, "/api/v1/compute/vms", "").Code)
	})
}
