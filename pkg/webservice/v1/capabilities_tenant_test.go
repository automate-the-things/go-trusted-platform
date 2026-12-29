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

package v1

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
)

// managedTenantServer reports the features of a real tenant manager, as the
// daemon's tenant service does.
type managedTenantServer struct {
	stubTenantServer
	manager *tenant.Manager
}

func (s *managedTenantServer) BarrierConfigured() bool   { return s.manager.BarrierConfigured() }
func (s *managedTenantServer) TenantKeyConfigured() bool { return s.manager.TenantKeyConfigured() }

type stubTenantBarrierClient struct{ tenant.TenantBarrierClient }
type stubTenantDEKClient struct{ tenant.TenantDEKClient }

var tenantBarrierOps = []string{
	"POST /api/v1/tenants/{id}/barrier/init",
	"POST /api/v1/tenants/{id}/barrier/unseal",
	"POST /api/v1/tenants/{id}/barrier/seal",
	"GET /api/v1/tenants/{id}/barrier",
}

var tenantKeyOps = []string{
	"POST /api/v1/tenants/{id}/dek/rotate",
	"GET /api/v1/tenants/{id}/dek",
}

// tenantCapabilities lists the capabilities of a server whose tenant manager
// has the given clients.
func tenantCapabilities(t *testing.T, barrier tenant.TenantBarrierClient, key tenant.TenantDEKClient) map[string]Capability {
	t.Helper()
	cfg := tenant.DefaultConfig()
	cfg.EnableDEKIsolation = key != nil
	manager, err := tenant.NewManager(&tenant.ManagerConfig{
		IAMTenantClient:     stubTenantClient{},
		IAMRoleClient:       stubRoleClient{},
		TenantBarrierClient: barrier,
		DEKClient:           key,
		Config:              cfg,
		Logger:              slog.Default(),
	})
	require.NoError(t, err)
	return getCapabilities(t, newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler:  &sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"},
		tenantID:      "system",
		tenantService: &managedTenantServer{manager: manager},
	}))
}

func requireOpsNotConfigured(t *testing.T, caps map[string]Capability, name string, ops []string) {
	t.Helper()
	for _, op := range ops {
		c, found := caps[op]
		require.Truef(t, found, "%s is missing from the capabilities", op)
		require.Falsef(t, c.Enabled, "%s is listed enabled", op)
		require.Equal(t, CapabilityReasonNotConfigured+name, c.Reason, op)
	}
}

func requireOpsEnabled(t *testing.T, caps map[string]Capability, ops []string) {
	t.Helper()
	for _, op := range ops {
		c, found := caps[op]
		require.Truef(t, found, "%s is missing from the capabilities", op)
		require.Truef(t, c.Enabled, "%s is listed disabled (%s)", op, c.Reason)
	}
}

func TestCapabilities_TenantBarrierDisabledWithoutAClient(t *testing.T) {
	caps := tenantCapabilities(t, nil, stubTenantDEKClient{})
	requireOpsNotConfigured(t, caps, "tenant-barrier", tenantBarrierOps)
	requireOpsEnabled(t, caps, tenantKeyOps)
}

func TestCapabilities_TenantKeyDisabledWithoutAClient(t *testing.T) {
	caps := tenantCapabilities(t, stubTenantBarrierClient{}, nil)
	requireOpsNotConfigured(t, caps, "tenant-key", tenantKeyOps)
	requireOpsEnabled(t, caps, tenantBarrierOps)
}

func TestCapabilities_TenantRoutesEnabledWithBoth(t *testing.T) {
	caps := tenantCapabilities(t, stubTenantBarrierClient{}, stubTenantDEKClient{})
	requireOpsEnabled(t, caps, tenantBarrierOps)
	requireOpsEnabled(t, caps, tenantKeyOps)
	requireOpsEnabled(t, caps, []string{"GET /api/v1/tenants", "GET /api/v1/tenants/{id}"})
}
