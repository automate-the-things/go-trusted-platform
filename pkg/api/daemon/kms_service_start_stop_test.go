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
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// KMSService Tests
// =============================================================================

func TestKMSService_StartStopCoverage(t *testing.T) {
	service := &KMSService{
		logger: slog.Default(),
	}

	ctx := context.Background()
	err := service.Start(ctx)
	require.NoError(t, err)
	assert.True(t, service.IsRunning())

	// Start again should be no-op
	err = service.Start(ctx)
	require.NoError(t, err)

	// Stop
	err = service.Stop(ctx)
	require.NoError(t, err)
	assert.False(t, service.IsRunning())

	// Stop again should be no-op
	err = service.Stop(ctx)
	require.NoError(t, err)
}

func TestKMSService_Servers_NotInitializedCoverage(t *testing.T) {
	service := &KMSService{}

	// All server getters should return nil before initialization
	assert.Nil(t, service.KMSServer())
	assert.Nil(t, service.SecretsServer())
	assert.Nil(t, service.CryptoServer())
	assert.Nil(t, service.DEKServer())
}
