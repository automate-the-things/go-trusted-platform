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

package commands

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

// stubTenantClient satisfies iam.TenantClient. Construction never calls it;
// any method a test reaches panics on the nil embedded interface, which is
// the failure we want if construction starts doing I/O.
type stubTenantClient struct{ iam.TenantClient }

// stubRoleClient satisfies tenant.RoleReconciler the same way.
type stubRoleClient struct{ iam.RoleClient }

// memoryTestQuotas are the quotas of a daemon without a store.
func memoryTestQuotas(t *testing.T) computequota.Quotas {
	t.Helper()
	quotas, err := newQuotas(newMemoryQuotas())
	require.NoError(t, err)
	return quotas
}

func TestNewIAMOnlyTenantManager_BuildsWithoutOptionalSubsystems(t *testing.T) {
	mgr, err := newIAMOnlyTenantManager(stubTenantClient{}, stubRoleClient{}, memoryTestQuotas(t))
	require.NoError(t, err)
	assert.NotNil(t, mgr)
}

func TestNewIAMOnlyTenantManager_RefusesMissingIAMClient(t *testing.T) {
	mgr, err := newIAMOnlyTenantManager(nil, stubRoleClient{}, memoryTestQuotas(t))
	require.Error(t, err)
	assert.Nil(t, mgr)
}

func TestNewIAMOnlyTenantManager_RefusesMissingRoleClient(t *testing.T) {
	// Without a role client a new tenant would be created with no roles,
	// and every user mirrored into it would fail (#641).
	mgr, err := newIAMOnlyTenantManager(stubTenantClient{}, nil, memoryTestQuotas(t))
	require.Error(t, err)
	assert.Nil(t, mgr)
}

// knownTenantClient answers a read for any tenant.
type knownTenantClient struct{ iam.TenantClient }

func (knownTenantClient) Get(_ context.Context, id string) (*iam.Tenant, error) {
	return &iam.Tenant{ID: id, Name: id}, nil
}

// oneRecordStore holds the stored limits of every tenant asked for.
type oneRecordStore struct{ quota.RecordStore }

func (oneRecordStore) GetRecord(_ context.Context, tenantID string) (*quota.Record, error) {
	return &quota.Record{
		TenantID: tenantID,
		Limits:   &quota.TenantQuotas{Compute: quota.ComputeQuota{MaxVMs: 3}},
	}, nil
}

func TestNewIAMOnlyTenantManager_ReadsStoredQuotas(t *testing.T) {
	stored, err := newQuotas(oneRecordStore{})
	require.NoError(t, err)
	mgr, err := newIAMOnlyTenantManager(knownTenantClient{}, stubRoleClient{}, stored)
	require.NoError(t, err)
	quotas, err := mgr.GetQuotas(context.Background(), "tenant-a")
	require.NoError(t, err)
	assert.Equal(t, int64(3), quotas.Compute.MaxVMs)
}

// noTenantClient knows no tenant.
type noTenantClient struct{ iam.TenantClient }

func (noTenantClient) Get(context.Context, string) (*iam.Tenant, error) {
	return nil, errors.New("no such tenant")
}

func TestNewIAMOnlyTenantManager_CheckQuotaRefusesUnknownTenant(t *testing.T) {
	mgr, err := newIAMOnlyTenantManager(noTenantClient{}, stubRoleClient{}, memoryTestQuotas(t))
	require.NoError(t, err)
	require.Error(t, mgr.CheckQuota(context.Background(), "missing", quota.ResourceVMs, 1))
}

func TestPlatformTenantManager_NilAppWiresNothing(t *testing.T) {
	assert.Nil(t, platformTenantManager(logging.NewLogger(0, nil), nil, memoryTestQuotas(t)))
}

func TestPlatformTenantManager_NoSDKClientWiresNothing(t *testing.T) {
	// An App whose QuicBaaS SDK client was never started has no IAM tenant
	// client to build on; the daemon then runs without tenant transports
	// rather than with a manager that fails every call.
	assert.Nil(t, platformTenantManager(logging.NewLogger(0, nil), &app.App{}, memoryTestQuotas(t)))
}

func TestPlatformTenantID_NamesTheAppTenant(t *testing.T) {
	// The TenantService admits this tenant across tenants, as the REST
	// tenant guards do; it must be the tenant the App runs as.
	assert.Equal(t, "system-tenant", platformTenantID(&app.App{TenantID: "system-tenant"}))
}

func TestPlatformTenantID_NilAppNamesNone(t *testing.T) {
	// No App means no system tenant, so no tenant-bound caller may act
	// across tenants.
	assert.Empty(t, platformTenantID(nil))
}

// guardedOrchestrator is a compute orchestrator that keeps the guard it is
// given.
type guardedOrchestrator struct {
	compute.Orchestrator
	guard *computequota.Guard
	slot  computequota.Slot
}

// newGuardedOrchestrator registers its guard as every orchestrator does.
func newGuardedOrchestrator() *guardedOrchestrator {
	o := &guardedOrchestrator{}
	computequota.Register(o, &o.slot, func(guard *computequota.Guard) { o.guard = guard })
	return o
}

func TestGuardCompute_WithoutAManagerDefaultsHold(t *testing.T) {
	ctx := computequota.WithOperator(context.Background())
	orch := newGuardedOrchestrator()
	require.NoError(t, guardCompute(logging.NewLogger(0, nil), &daemon.Config{ComputeOrchestrator: orch}, memoryTestQuotas(t)))

	allowed := tenant.DefaultConfig().DefaultComputeQuota.MaxVMs
	for range allowed {
		hold, err := orch.guard.Reserve(ctx, computequota.KindVM, "vm", 0, 0, 0)
		require.NoError(t, err)
		require.NoError(t, hold.Commit(ctx))
	}
	_, err := orch.guard.Reserve(ctx, computequota.KindVM, "one-more", 0, 0, 0)
	var exceeded quota.ErrQuotaExceeded
	require.ErrorAs(t, err, &exceeded)
	assert.Equal(t, unnamedPlatformTenant, exceeded.TenantID)
}

func TestGuardCompute_SharesTheManagersCount(t *testing.T) {
	ctx := computequota.WithOperator(context.Background())
	quotas := memoryTestQuotas(t)
	mgr, err := newIAMOnlyTenantManager(knownTenantClient{}, stubRoleClient{}, quotas)
	require.NoError(t, err)
	orch := newGuardedOrchestrator()
	require.NoError(t, guardCompute(logging.NewLogger(0, nil), &daemon.Config{
		ComputeOrchestrator: orch, PlatformTenantManager: mgr, PlatformTenantID: "system-tenant",
	}, quotas))

	limits, err := mgr.GetQuotas(ctx, "system-tenant")
	require.NoError(t, err)
	limits.Compute.MaxVMs = 1
	require.NoError(t, mgr.UpdateQuotas(ctx, "system-tenant", limits))

	hold, err := orch.guard.Reserve(ctx, computequota.KindVM, "vm-1", 0, 0, 0)
	require.NoError(t, err)
	require.True(t, tenant.IsQuotaExceeded(mgr.CheckQuota(ctx, "system-tenant", quota.ResourceVMs, 1)))
	_, err = orch.guard.Reserve(ctx, computequota.KindVM, "vm-2", 0, 0, 0)
	require.ErrorAs(t, err, new(quota.ErrQuotaExceeded))

	// The usage the tenant API shows is the same count.
	require.NoError(t, hold.Commit(ctx))
	usage, err := mgr.GetUsage(ctx, "system-tenant")
	require.NoError(t, err)
	assert.EqualValues(t, 1, usage.VMs)

	hold.GiveBack(ctx)
	require.NoError(t, mgr.CheckQuota(ctx, "system-tenant", quota.ResourceVMs, 1))
	usage, err = mgr.GetUsage(ctx, "system-tenant")
	require.NoError(t, err)
	assert.Zero(t, usage.VMs)
}

func TestGuardCompute_RefusesACallerThatIsNobody(t *testing.T) {
	orch := newGuardedOrchestrator()
	require.NoError(t, guardCompute(logging.NewLogger(0, nil), &daemon.Config{ComputeOrchestrator: orch}, memoryTestQuotas(t)))
	_, err := orch.guard.Reserve(context.Background(), computequota.KindVM, "vm", 0, 0, 0)
	require.ErrorAs(t, err, new(computequota.ErrNoTenant))
}

func TestGuardCompute_RefusesAnUnguardedOrchestrator(t *testing.T) {
	logger := logging.NewLogger(0, nil)
	require.NoError(t, guardCompute(logger, &daemon.Config{}, memoryTestQuotas(t)))
	err := guardCompute(logger, &daemon.Config{ComputeOrchestrator: &struct{ compute.Orchestrator }{}}, memoryTestQuotas(t))
	require.ErrorAs(t, err, new(errComputeWithoutQuota))
}
