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

package main

import (
	"fmt"
	"log/slog"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdktenant "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/tenant"
)

// TenantBinding exposes tenant service methods to the Wails frontend.
type TenantBinding struct {
	logger *slog.Logger
	conn   *ConnectionBinding
}

// NewTenantBinding creates a new TenantBinding.
func NewTenantBinding(logger *slog.Logger, conn *ConnectionBinding) *TenantBinding {
	return &TenantBinding{logger: logger, conn: conn}
}

// getClient returns the current platform client or an error.
func (b *TenantBinding) getClient() (platform.Client, error) {
	cl, err := b.conn.loadClient()
	if err != nil {
		return nil, err
	}
	return *cl, nil
}

// ListTenants returns a paginated list of tenants.
func (b *TenantBinding) ListTenants(limit int32, offset int32) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}

	resp, err := cl.Tenant().ListTenants(b.conn.ctx, &platformv1.ListTenantsRequest{
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		return nil, err
	}

	return protoToMap(resp)
}

// GetTenant retrieves a tenant by ID.
func (b *TenantBinding) GetTenant(tenantID string) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}

	resp, err := cl.Tenant().GetTenant(b.conn.ctx, &platformv1.GetTenantRequest{
		TenantId: tenantID,
	})
	if err != nil {
		return nil, err
	}

	return protoToMap(resp)
}

// CreateTenant creates a new tenant that asks for no isolation class.
func (b *TenantBinding) CreateTenant(name string, displayName string) (map[string]interface{}, error) {
	return b.createTenant(&platformv1.CreateTenantRequest{Name: name, DisplayName: displayName})
}

// CreateTenantWithIsolationClass creates a new tenant that asks for an isolation
// class, shared-network or dedicated-cluster. Any other word, the empty one
// included, is refused before anything is sent.
func (b *TenantBinding) CreateTenantWithIsolationClass(name string, displayName string, isolationClass string) (map[string]interface{}, error) {
	req := &platformv1.CreateTenantRequest{Name: name, DisplayName: displayName}
	switch sdktenant.IsolationClass(isolationClass) {
	case sdktenant.IsolationClassSharedNetwork:
		req.IsolationClass = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_SHARED_NETWORK
	case sdktenant.IsolationClassDedicatedCluster:
		req.IsolationClass = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER
	default:
		return nil, fmt.Errorf("invalid tenant isolation class: %q (want %s or %s)", isolationClass,
			sdktenant.IsolationClassSharedNetwork, sdktenant.IsolationClassDedicatedCluster)
	}
	return b.createTenant(req)
}

// createTenant sends req through the SDK's tenant client, which sends a class
// only to a server that reads it.
func (b *TenantBinding) createTenant(req *platformv1.CreateTenantRequest) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}

	created, err := sdktenant.NewClientFromGRPC(cl.Tenant()).Create(b.conn.ctx, req)
	if err != nil {
		return nil, err
	}

	return protoToMap(&platformv1.CreateTenantResponse{Tenant: created})
}

// UpdateTenant updates an existing tenant.
func (b *TenantBinding) UpdateTenant(tenantID string, displayName string) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}

	resp, err := cl.Tenant().UpdateTenant(b.conn.ctx, &platformv1.UpdateTenantRequest{
		TenantId:    tenantID,
		DisplayName: displayName,
	})
	if err != nil {
		return nil, err
	}

	return protoToMap(resp)
}

// DeleteTenant deletes a tenant by ID.
func (b *TenantBinding) DeleteTenant(tenantID string) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}

	resp, err := cl.Tenant().DeleteTenant(b.conn.ctx, &platformv1.DeleteTenantRequest{
		TenantId: tenantID,
	})
	if err != nil {
		return nil, err
	}

	return protoToMap(resp)
}

// SuspendTenant suspends a tenant by ID.
func (b *TenantBinding) SuspendTenant(tenantID string) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}

	resp, err := cl.Tenant().SuspendTenant(b.conn.ctx, &platformv1.SuspendTenantRequest{
		TenantId: tenantID,
	})
	if err != nil {
		return nil, err
	}

	return protoToMap(resp)
}

// ResumeTenant resumes a suspended tenant by ID.
func (b *TenantBinding) ResumeTenant(tenantID string) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}

	resp, err := cl.Tenant().ResumeTenant(b.conn.ctx, &platformv1.ResumeTenantRequest{
		TenantId: tenantID,
	})
	if err != nil {
		return nil, err
	}

	return protoToMap(resp)
}

// GetQuotas retrieves the quotas for a tenant.
func (b *TenantBinding) GetQuotas(tenantID string) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}

	resp, err := cl.Tenant().GetQuotas(b.conn.ctx, &platformv1.GetQuotasRequest{
		TenantId: tenantID,
	})
	if err != nil {
		return nil, err
	}

	return protoToMap(resp)
}

// UpdateQuotas updates a tenant's quotas from an UpdateQuotasRequest body.
func (b *TenantBinding) UpdateQuotas(body map[string]interface{}) (map[string]interface{}, error) {
	req := &platformv1.UpdateQuotasRequest{}
	if err := decodeProxyRequest(body, req); err != nil {
		return nil, err
	}
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}

	resp, err := cl.Tenant().UpdateQuotas(b.conn.ctx, req)
	if err != nil {
		return nil, err
	}

	return protoToMap(resp)
}

// GetUsage retrieves the resource usage for a tenant.
func (b *TenantBinding) GetUsage(tenantID string) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}

	resp, err := cl.Tenant().GetUsage(b.conn.ctx, &platformv1.GetUsageRequest{
		TenantId: tenantID,
	})
	if err != nil {
		return nil, err
	}

	return protoToMap(resp)
}
