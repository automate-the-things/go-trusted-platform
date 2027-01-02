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

//go:build iam && codec_msgpack && codec_cbor && codec_json && local && objstore

package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTenantGRPCServer_Options(t *testing.T) {
	t.Run("WithTenantManager", func(t *testing.T) {
		// Can't create a real tenant.Manager without a lot of setup
		// Just verify the option function signature works
		opt := WithTenantManager(nil)
		assert.NotNil(t, opt)
	})

	t.Run("NewTenantGRPCServer_DefaultLogger", func(t *testing.T) {
		server := NewTenantGRPCServer()
		assert.NotNil(t, server)
		assert.NotNil(t, server.logger)
	})
}

func TestTenantGRPCServer_ListTenants_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	// Without manager set
	resp, err := server.ListTenants(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_GetTenant_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.GetTenant(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_GetTenantByName_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.GetTenantByName(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_CreateTenant_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.CreateTenant(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_UpdateTenant_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.UpdateTenant(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_DeleteTenant_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.DeleteTenant(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_SuspendTenant_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.SuspendTenant(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_ResumeTenant_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.ResumeTenant(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_GetQuotas_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.GetQuotas(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_UpdateQuotas_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.UpdateQuotas(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_GetUsage_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.GetUsage(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_CheckQuota_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.CheckQuota(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_SyncTenants_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.Sync(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_RotateDEK_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.RotateTenantDEK(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_GetDEKStatus_NoManager(t *testing.T) {
	server := NewTenantGRPCServer()
	ctx := context.Background()

	resp, err := server.GetTenantDEKStatus(ctx, nil)
	assert.Nil(t, resp)
	assert.Error(t, err)
}

func TestTenantGRPCServer_SetManager(t *testing.T) {
	server := NewTenantGRPCServer()
	assert.NotNil(t, server)

	// SetManager with nil
	server.SetManager(nil)
	// Manager is nil, so calls should fail
}
