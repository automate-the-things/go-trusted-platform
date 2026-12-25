// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

package daemon

import (
	"context"
	"log/slog"
	"testing"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// tenantSettingsRecorder is the in-memory tenant client that also stores the
// settings of a create on the tenant and keeps the settings of the last create
// and update.
type tenantSettingsRecorder struct {
	*mockIAMClientForTenant
	created map[string]string
	updated map[string]string
}

func (r *tenantSettingsRecorder) Create(ctx context.Context, req *sdkiam.CreateTenantRequest) (*sdkiam.Tenant, error) {
	r.created = req.Settings
	tenant, err := r.mockIAMClientForTenant.Create(ctx, req)
	if err != nil {
		return nil, err
	}
	tenant.Settings = req.Settings
	return tenant, nil
}

func (r *tenantSettingsRecorder) Update(ctx context.Context, tenantID string, req *sdkiam.UpdateTenantRequest) (*sdkiam.Tenant, error) {
	r.updated = req.Settings
	return r.mockIAMClientForTenant.Update(ctx, tenantID, req)
}

func TestIAMGRPCService_TenantSettingsReachTheIAMClient(t *testing.T) {
	tests := []struct {
		name     string
		settings *platformv1.IAMTenantSettings
		want     map[string]string
	}{
		{
			name:     "limit",
			settings: &platformv1.IAMTenantSettings{MaxUsers: 25},
			want:     map[string]string{"max_users": "25"},
		},
		{
			name:     "limit and MFA",
			settings: &platformv1.IAMTenantSettings{MaxUsers: 7, MfaRequired: true},
			want:     map[string]string{"max_users": "7", "mfa_required": "true"},
		},
		{
			name:     "MFA only",
			settings: &platformv1.IAMTenantSettings{MfaRequired: true},
			want:     map[string]string{"mfa_required": "true"},
		},
		{
			name:     "negative limit is left out, as over REST",
			settings: &platformv1.IAMTenantSettings{MaxUsers: -1},
			want:     map[string]string{},
		},
		{name: "empty settings", settings: &platformv1.IAMTenantSettings{}, want: map[string]string{}},
		{name: "no settings", want: map[string]string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tenants := &tenantSettingsRecorder{mockIAMClientForTenant: newMockIAMClientForTenant()}
			svc := NewIAMGRPCService(slog.Default(), iamTenantOnlyClient{tenants: tenants}, nil)
			ctx := operatorContext()

			_, err := svc.CreateTenant(ctx, &platformv1.CreateIAMTenantRequest{
				Id: "acme", Name: "Acme", Settings: tt.settings,
			})
			require.NoError(t, err)
			assert.Equal(t, tt.want, tenants.created, "settings of the create")

			_, err = svc.UpdateTenant(ctx, &platformv1.UpdateIAMTenantRequest{
				TenantId: "acme", Name: "Acme Corp", Settings: tt.settings,
			})
			require.NoError(t, err)
			assert.Equal(t, tt.want, tenants.updated, "settings of the update")
		})
	}
}

// platformctl reads the tenant and sends back the settings it read, so the
// answer of the get must carry the limit for an update of another setting to
// keep it.
func TestIAMGRPCService_TenantUpdateOfMFAKeepsTheLimit(t *testing.T) {
	tenants := &tenantSettingsRecorder{mockIAMClientForTenant: newMockIAMClientForTenant()}
	svc := NewIAMGRPCService(slog.Default(), iamTenantOnlyClient{tenants: tenants}, nil)
	ctx := operatorContext()

	_, err := svc.CreateTenant(ctx, &platformv1.CreateIAMTenantRequest{
		Id: "acme", Name: "Acme", Settings: &platformv1.IAMTenantSettings{MaxUsers: 25},
	})
	require.NoError(t, err)

	current, err := svc.GetTenant(ctx, &platformv1.GetIAMTenantRequest{TenantId: "acme"})
	require.NoError(t, err)

	_, err = svc.UpdateTenant(ctx, &platformv1.UpdateIAMTenantRequest{
		TenantId: "acme",
		Name:     current.GetTenant().GetName(),
		Settings: &platformv1.IAMTenantSettings{
			MaxUsers:    current.GetTenant().GetSettings().GetMaxUsers(),
			MfaRequired: true,
		},
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"max_users": "25", "mfa_required": "true"}, tenants.updated)
}
