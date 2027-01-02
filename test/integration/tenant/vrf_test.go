//go:build integration

// Copyright (c) 2025 Automate The Things, LLC
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenant

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// vrfTimeout bounds each VRF test.
const vrfTimeout = 3 * time.Minute

// vrfCLI returns a CLI adapter that is set up, and its context.
func vrfCLI(t *testing.T) (context.Context, *CLIAdapter) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), vrfTimeout)
	t.Cleanup(cancel)

	adapter := NewCLIAdapter()
	helpers.RequireAdapterSetup(t, "tenant", adapter.Name(), adapter.Setup(ctx))
	t.Cleanup(func() { _ = adapter.Teardown(context.Background()) })
	return ctx, adapter
}

// createVRFTenant creates a tenant and requires the reply to carry its VRF. The
// tenant is removed at the end of the test if the test did not delete it.
func createVRFTenant(t *testing.T, ctx context.Context, cmd TenantCommands) *TenantData {
	t.Helper()
	created, err := cmd.CreateTenant(ctx, CreateTenantOptions{Name: GenerateTestTenantName("vrf")})
	require.NoError(t, err, "create the tenant")
	id := created.Tenant.ID
	t.Cleanup(func() {
		_, _ = cmd.DeleteTenant(context.Background(), DeleteTenantOptions{TenantID: id})
	})
	requireVRF(t, created.Tenant)
	return created.Tenant
}

// requireVRF requires a named VRF with an L3VNI.
func requireVRF(t *testing.T, got *TenantData) {
	t.Helper()
	require.NotNil(t, got.VRF, "the tenant shows no VRF")
	require.NotEmpty(t, got.VRF.Name, "the VRF has no name")
	require.NotZero(t, got.VRF.L3VNI, "the VRF has no L3VNI")
}

// TestTenantCLI_Create_ShowsVRF creates a tenant with the CLI. The reply
// carries the VRF, and tenant show prints the same one.
func TestTenantCLI_Create_ShowsVRF(t *testing.T) {
	ctx, cli := vrfCLI(t)
	created := createVRFTenant(t, ctx, cli)

	shown, err := cli.GetTenant(ctx, GetTenantOptions{TenantID: created.ID})
	require.NoError(t, err, "show the tenant")
	require.Equal(t, created.VRF, shown.Tenant.VRF)
}

// TestTenantCLI_TwoTenants_DistinctVRFs creates two tenants. Neither the name
// nor the L3VNI of their VRFs is the same.
func TestTenantCLI_TwoTenants_DistinctVRFs(t *testing.T) {
	ctx, cli := vrfCLI(t)
	first := createVRFTenant(t, ctx, cli)
	second := createVRFTenant(t, ctx, cli)

	require.NotEqual(t, first.VRF.Name, second.VRF.Name)
	require.NotEqual(t, first.VRF.L3VNI, second.VRF.L3VNI)
}

// TestTenantCLI_Delete_ReleasesVRF deletes a tenant and creates another one. A
// new tenant gets the lowest free L3VNI, so its number is no higher than the
// one the deleted tenant held.
func TestTenantCLI_Delete_ReleasesVRF(t *testing.T) {
	ctx, cli := vrfCLI(t)
	deleted := createVRFTenant(t, ctx, cli)

	_, err := cli.DeleteTenant(ctx, DeleteTenantOptions{TenantID: deleted.ID})
	require.NoError(t, err, "delete the tenant")

	next := createVRFTenant(t, ctx, cli)
	require.LessOrEqual(t, next.VRF.L3VNI, deleted.VRF.L3VNI, "the deleted tenant still holds its L3VNI")
}
