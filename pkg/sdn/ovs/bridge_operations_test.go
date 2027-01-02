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

package ovs

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeleteBridgeNilBridgeCheck tests the nil bridge check in DeleteBridge
func TestDeleteBridgeNilBridgeCheck(t *testing.T) {
	t.Run("DeleteBridge with empty name returns ErrInvalidBridgeName", func(t *testing.T) {
		client := &Client{}
		client.connected.Store(true)
		ctx := context.Background()

		err := client.DeleteBridge(ctx, "")
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidBridgeName)
	})
}

// TestBridgeEdgeCases covers additional bridge scenarios
func TestBridgeEdgeCases(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	defer server.Close()
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	defer client.Close()

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	t.Run("create and list bridges", func(t *testing.T) {
		_, err := client.CreateBridge(ctx, "br-test-123")
		require.NoError(t, err)

		bridges, err := client.ListBridges(ctx)
		require.NoError(t, err)
		assert.NotEmpty(t, bridges)
	})

	t.Run("update bridge", func(t *testing.T) {
		_, err := client.CreateBridge(ctx, "br-update-123")
		require.NoError(t, err)

		err = client.UpdateBridge(ctx, "br-update-123", map[string]interface{}{
			"fail_mode": Set{Set: []interface{}{"standalone"}},
		})
		require.NoError(t, err)
	})

	t.Run("delete bridge", func(t *testing.T) {
		_, err := client.CreateBridge(ctx, "br-delete-123")
		require.NoError(t, err)

		err = client.DeleteBridge(ctx, "br-delete-123")
		require.NoError(t, err)
	})
}
