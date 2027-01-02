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

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
)

func TestMCPServiceProvider_IDevIDCSR(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("NilRequest_ReturnsError", func(t *testing.T) {
		result, err := provider.IDevIDCSR(ctx, nil)
		assert.Nil(t, result)
		assert.Error(t, err)
	})

	t.Run("WithRequest_NoTPMService", func(t *testing.T) {
		req := &mcp.IDevIDCSRMCPRequest{
			CommonName:   "test",
			Organization: "test-org",
		}
		result, err := provider.IDevIDCSR(ctx, req)
		assert.Nil(t, result)
		assert.Error(t, err)
	})
}

func TestMCPServiceProvider_IDevIDInstallCert(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("NoTPMService_ReturnsError", func(t *testing.T) {
		result, err := provider.IDevIDInstallCert(ctx, "-----BEGIN CERTIFICATE-----")
		assert.Nil(t, result)
		assert.Error(t, err)
	})
}

func TestMCPServiceProvider_IDevIDGetCert(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("NoTPMService_ReturnsError", func(t *testing.T) {
		result, err := provider.IDevIDGetCert(ctx, true)
		assert.Nil(t, result)
		assert.Error(t, err)
	})
}

func TestMCPServiceProvider_IDevIDDeleteCert(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("NoTPMService_ReturnsError", func(t *testing.T) {
		err := provider.IDevIDDeleteCert(ctx)
		assert.Error(t, err)
	})
}

func TestMCPServiceProvider_IDevIDExists(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("NoTPMService_ReturnsError", func(t *testing.T) {
		exists, err := provider.IDevIDExists(ctx)
		assert.False(t, exists)
		assert.Error(t, err)
	})
}

func TestMCPServiceProvider_IAKCSR(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("NilRequest_ReturnsError", func(t *testing.T) {
		result, err := provider.IAKCSR(ctx, nil)
		assert.Nil(t, result)
		assert.Error(t, err)
	})

	t.Run("WithRequest_NoTPMService", func(t *testing.T) {
		req := &mcp.IDevIDCSRMCPRequest{
			CommonName:   "test-iak",
			Organization: "test-org",
		}
		result, err := provider.IAKCSR(ctx, req)
		assert.Nil(t, result)
		assert.Error(t, err)
	})
}

func TestMCPServiceProvider_IAKInstallCert(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("NoTPMService_ReturnsError", func(t *testing.T) {
		result, err := provider.IAKInstallCert(ctx, "-----BEGIN CERTIFICATE-----")
		assert.Nil(t, result)
		assert.Error(t, err)
	})
}

func TestMCPServiceProvider_IAKGetCert(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("NoTPMService_ReturnsError", func(t *testing.T) {
		result, err := provider.IAKGetCert(ctx, true)
		assert.Nil(t, result)
		assert.Error(t, err)
	})
}

func TestMCPServiceProvider_IAKDeleteCert(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("NoTPMService_ReturnsError", func(t *testing.T) {
		err := provider.IAKDeleteCert(ctx)
		assert.Error(t, err)
	})
}

func TestMCPServiceProvider_IAKExists(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	t.Run("NoTPMService_ReturnsError", func(t *testing.T) {
		exists, err := provider.IAKExists(ctx)
		assert.False(t, exists)
		assert.Error(t, err)
	})
}

func TestMCPServiceProvider_IDevIDInstallCert_ValidPEM(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	// Even with valid-looking PEM, the service is not available
	validPEM := "-----BEGIN CERTIFICATE-----\nMIIBkDCB+gIJAJwM...\n-----END CERTIFICATE-----"
	result, err := provider.IDevIDInstallCert(ctx, validPEM)
	assert.Nil(t, result)
	assert.Error(t, err) // Service not available
}

func TestMCPServiceProvider_IAKInstallCert_ValidPEM(t *testing.T) {
	provider := &MCPServiceProvider{}
	ctx := context.Background()

	validPEM := "-----BEGIN CERTIFICATE-----\nMIIBkDCB+gIJAJwM...\n-----END CERTIFICATE-----"
	result, err := provider.IAKInstallCert(ctx, validPEM)
	assert.Nil(t, result)
	assert.Error(t, err) // Service not available
}
