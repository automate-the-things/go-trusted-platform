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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// SetTPM2Service Tests
// =============================================================================

func TestMCPSetTPM2Service_WithValidService(t *testing.T) {
	mockTPM := &mockTPM2MCPService{}

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		Logger: slog.Default(),
	})

	// Initially nil
	assert.Nil(t, provider.tpm2Service)

	// Set the service
	provider.SetTPM2Service(mockTPM)

	// Should now be set
	assert.NotNil(t, provider.tpm2Service)
	assert.Equal(t, mockTPM, provider.tpm2Service)
}

func TestMCPSetTPM2Service_OverwriteExisting(t *testing.T) {
	mockTPM1 := &mockTPM2MCPService{}
	mockTPM2 := &mockTPM2MCPService{}

	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		Logger: slog.Default(),
	})

	// Set first service
	provider.SetTPM2Service(mockTPM1)
	assert.Equal(t, mockTPM1, provider.tpm2Service)

	// Overwrite with second service
	provider.SetTPM2Service(mockTPM2)
	assert.Equal(t, mockTPM2, provider.tpm2Service)
}

// =============================================================================
// MCPServiceProvider Constructor Tests
// =============================================================================

func TestNewMCPServiceProvider_WithAllServices(t *testing.T) {
	mockTPM := &mockTPM2MCPService{}

	config := &MCPServiceProviderConfig{
		Logger:      slog.Default(),
		TPM2Service: mockTPM,
	}

	provider := NewMCPServiceProvider(config)

	require.NotNil(t, provider)
	assert.NotNil(t, provider.logger)
	assert.Equal(t, mockTPM, provider.tpm2Service)
}

func TestNewMCPServiceProvider_NilLogger(t *testing.T) {
	config := &MCPServiceProviderConfig{
		Logger: nil,
	}

	provider := NewMCPServiceProvider(config)

	require.NotNil(t, provider)
	assert.NotNil(t, provider.logger) // Should use slog.Default()
}
