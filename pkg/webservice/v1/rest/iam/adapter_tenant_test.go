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

package iam

import (
	"context"
	"testing"
	"time"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCov964Adapter_CreateTenantEncodesSettings(t *testing.T) {
	client := cov964NewClient()
	adapter := NewQuicBaaSIAMAdapter(client)

	resp, err := adapter.CreateTenant(context.Background(), &CreateTenantRequest{
		ID:       "tenant-b",
		Name:     "Tenant B",
		Settings: &TenantSettings{MaxUsers: 25, MFARequired: true},
	})

	require.NoError(t, err)
	assert.Equal(t, "tenant-b", client.tenants.created.ID)
	assert.Equal(t, "Tenant B", client.tenants.created.Name)
	assert.Equal(t, map[string]string{"max_users": "25", "mfa_required": "true"}, client.tenants.created.Settings)
	assert.Equal(t, "tenant-b", resp.ID)
	assert.Equal(t, &TenantSettings{MaxUsers: 25, MFARequired: true}, resp.Settings)
	require.NotNil(t, resp.CreatedAt)
	assert.Equal(t, time.Unix(1700000000, 0).UTC(), *resp.CreatedAt)
	assert.Nil(t, resp.UpdatedAt, "a zero UpdatedAt is omitted")
}

func TestCov964Adapter_CreateTenantErrors(t *testing.T) {
	_, err := NewQuicBaaSIAMAdapter(cov964NewClient()).CreateTenant(context.Background(), nil)
	require.Error(t, err)

	client := cov964NewClient()
	client.tenants.err = cov964Unavailable{}
	_, err = NewQuicBaaSIAMAdapter(client).CreateTenant(context.Background(), &CreateTenantRequest{ID: "tenant-b"})
	assert.ErrorIs(t, err, cov964Unavailable{})
	assert.Nil(t, client.tenants.created.Settings, "no settings are sent when none are given")
}

func TestCov964Adapter_GetAndDeleteTenant(t *testing.T) {
	ctx := context.Background()
	adapter := NewQuicBaaSIAMAdapter(cov964NewClient())

	resp, err := adapter.GetTenant(ctx, "tenant-a")
	require.NoError(t, err)
	assert.Equal(t, &TenantResponse{ID: "tenant-a", Name: "Tenant A"}, resp)

	_, err = adapter.GetTenant(ctx, "missing")
	cov964RequireNotFound(t, err, "tenant", "missing")

	require.NoError(t, adapter.DeleteTenant(ctx, "tenant-a"))
	cov964RequireNotFound(t, adapter.DeleteTenant(ctx, "tenant-a"), "tenant", "tenant-a")
}

func TestCov964Adapter_ListTenantsPageSize(t *testing.T) {
	tests := []struct {
		name  string
		limit int32
	}{
		{name: "positive limit still reads every tenant", limit: 10},
		{name: "zero limit reads every tenant", limit: 0},
		{name: "negative limit reads every tenant", limit: -4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := cov964NewClient()

			resp, err := NewQuicBaaSIAMAdapter(client).ListTenants(context.Background(), tt.limit, 0)

			require.NoError(t, err)
			assert.Equal(t, 0, client.tenants.listed.PageSize, "the SDK has no offset, so the adapter reads all and pages locally")
			require.Len(t, resp.Tenants, 1)
			assert.Equal(t, "tenant-a", resp.Tenants[0].ID)
			assert.Equal(t, int64(1), resp.Total)
			assert.Equal(t, tt.limit, resp.Limit)
			assert.Equal(t, int32(0), resp.Offset)
		})
	}
}

func TestCov964Adapter_ListTenantsWindow(t *testing.T) {
	tests := []struct {
		name    string
		limit   int32
		offset  int32
		wantIDs []string
	}{
		{name: "second page of two", limit: 2, offset: 2, wantIDs: []string{"tenant-c"}},
		{name: "first page of two", limit: 2, offset: 0, wantIDs: []string{"tenant-a", "tenant-b"}},
		{name: "no limit returns all from the offset", limit: 0, offset: 1, wantIDs: []string{"tenant-b", "tenant-c"}},
		{name: "offset past the end is empty", limit: 2, offset: 5, wantIDs: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := cov964NewClient()
			client.tenants.tenants["tenant-c"] = &iamsdk.Tenant{ID: "tenant-c", Name: "C"}
			client.tenants.tenants["tenant-b"] = &iamsdk.Tenant{ID: "tenant-b", Name: "B"}

			resp, err := NewQuicBaaSIAMAdapter(client).ListTenants(context.Background(), tt.limit, tt.offset)

			require.NoError(t, err)
			ids := make([]string, 0, len(resp.Tenants))
			for _, tn := range resp.Tenants {
				ids = append(ids, tn.ID)
			}
			assert.Equal(t, tt.wantIDs, ids)
			assert.Equal(t, int64(3), resp.Total)
			assert.Equal(t, tt.limit, resp.Limit)
			assert.Equal(t, tt.offset, resp.Offset)
		})
	}
}

func TestCov964Adapter_ListTenantsError(t *testing.T) {
	client := cov964NewClient()
	client.tenants.err = cov964Unavailable{}

	_, err := NewQuicBaaSIAMAdapter(client).ListTenants(context.Background(), 5, 0)

	assert.ErrorIs(t, err, cov964Unavailable{})
}

func TestCov964Adapter_UpdateTenant(t *testing.T) {
	ctx := context.Background()
	client := cov964NewClient()
	adapter := NewQuicBaaSIAMAdapter(client)

	resp, err := adapter.UpdateTenant(ctx, "tenant-a", &UpdateTenantRequest{Settings: &TenantSettings{MaxUsers: 7}})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"max_users": "7"}, client.tenants.updated.Settings)
	assert.Equal(t, &TenantSettings{MaxUsers: 7}, resp.Settings)
	require.NotNil(t, resp.UpdatedAt)

	_, err = adapter.UpdateTenant(ctx, "tenant-a", nil)
	require.Error(t, err)

	_, err = adapter.UpdateTenant(ctx, "missing", &UpdateTenantRequest{})
	cov964RequireNotFound(t, err, "tenant", "missing")
	assert.Nil(t, client.tenants.updated.Settings, "no settings are sent when none are given")
}

func TestCov964Adapter_UpdateTenantName(t *testing.T) {
	ctx := context.Background()
	client := cov964NewClient()
	adapter := NewQuicBaaSIAMAdapter(client)

	_, err := adapter.UpdateTenant(ctx, "tenant-a", &UpdateTenantRequest{Name: "Renamed"})
	require.NoError(t, err)
	assert.Equal(t, "Renamed", client.tenants.updated.DisplayName, "the SDK maps DisplayName to the tenant name")

	_, err = adapter.UpdateTenant(ctx, "tenant-a", &UpdateTenantRequest{Settings: &TenantSettings{MaxUsers: 2}})
	require.NoError(t, err)
	assert.Empty(t, client.tenants.updated.DisplayName, "no name is sent when none is given")
}

func TestCov964DecodeTenantSettings(t *testing.T) {
	tests := []struct {
		name string
		in   map[string]string
		want *TenantSettings
	}{
		{name: "empty map is no settings", in: map[string]string{}, want: nil},
		{name: "both keys", in: map[string]string{"max_users": "12", "mfa_required": "true"}, want: &TenantSettings{MaxUsers: 12, MFARequired: true}},
		{name: "mfa only true when literally true", in: map[string]string{"mfa_required": "yes"}, want: &TenantSettings{}},
		{name: "unparseable max users is zero", in: map[string]string{"max_users": "many"}, want: &TenantSettings{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, decodeTenantSettings(tt.in))
		})
	}
	assert.Nil(t, encodeTenantSettings(nil))
	assert.Empty(t, encodeTenantSettings(&TenantSettings{}))
	assert.Nil(t, decodeTenant(nil))
	assert.Nil(t, decodePolicy("tenant-a", nil))
	assert.Nil(t, decodeApp("tenant-a", nil))
}
