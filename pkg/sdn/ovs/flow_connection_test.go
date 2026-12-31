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

// TestGetFlowStatsEmptyMatch tests GetFlowStats with empty match string
func TestGetFlowStatsEmptyMatch(t *testing.T) {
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

	t.Run("GetFlowStats with empty match string", func(t *testing.T) {
		// This tests the empty match path in GetFlowStats
		// Will fail because native OpenFlow client can't connect (no .mgmt socket)
		_, err := client.GetFlowStats(ctx, "br0", "")
		assert.Error(t, err)
	})

	t.Run("GetFlowStats with invalid bridge name", func(t *testing.T) {
		_, err := client.GetFlowStats(ctx, "", "in_port=1")
		assert.Error(t, err)
		assert.Equal(t, ErrInvalidBridgeName, err)
	})

	t.Run("GetFlowStats not connected", func(t *testing.T) {
		// Use a client with a nonexistent socket so lazy connect fails
		deadClient, err := NewClient(filepath.Join(tmpDir, "nonexistent.sock"))
		require.NoError(t, err)
		defer deadClient.Close()

		_, err = deadClient.GetFlowStats(ctx, "br0", "in_port=1")
		assert.Error(t, err)
		assert.ErrorIs(t, err, ErrConnectionFailed)
	})
}

// TestListFlowsNotConnected tests ListFlows when not connected
func TestListFlowsNotConnected(t *testing.T) {
	client := &Client{}

	t.Run("ListFlows when not connected", func(t *testing.T) {
		ctx := context.Background()
		_, err := client.ListFlows(ctx, "br0")
		assert.Error(t, err)
		assert.ErrorIs(t, err, ErrConnectionFailed)
	})

	t.Run("ListFlows with empty bridge name", func(t *testing.T) {
		ctx := context.Background()
		_, err := client.ListFlows(ctx, "")
		assert.Error(t, err)
		assert.Equal(t, ErrInvalidBridgeName, err)
	})
}

// TestDeleteFlowNotConnected tests DeleteFlow when not connected
func TestDeleteFlowNotConnected(t *testing.T) {
	client := &Client{}

	t.Run("DeleteFlow when not connected", func(t *testing.T) {
		ctx := context.Background()
		err := client.DeleteFlow(ctx, "br0", "in_port=1")
		assert.Error(t, err)
		assert.ErrorIs(t, err, ErrConnectionFailed)
	})

	t.Run("DeleteFlow with empty bridge name", func(t *testing.T) {
		ctx := context.Background()
		err := client.DeleteFlow(ctx, "", "in_port=1")
		assert.Error(t, err)
		assert.Equal(t, ErrInvalidBridgeName, err)
	})

	t.Run("DeleteFlow with empty match", func(t *testing.T) {
		ctx := context.Background()
		err := client.DeleteFlow(ctx, "br0", "")
		assert.Error(t, err)
		assert.Equal(t, ErrInvalidFlow, err)
	})
}

// TestAddFlowNotConnected tests AddFlow when not connected
func TestAddFlowNotConnected(t *testing.T) {
	client := &Client{}

	flow := &FlowMod{
		Table:    0,
		Priority: 100,
		Match:    "in_port=1",
		Actions:  "output:2",
	}

	t.Run("AddFlow when not connected", func(t *testing.T) {
		ctx := context.Background()
		err := client.AddFlow(ctx, "br0", flow)
		assert.Error(t, err)
		assert.ErrorIs(t, err, ErrConnectionFailed)
	})

	t.Run("AddFlow with empty bridge name", func(t *testing.T) {
		ctx := context.Background()
		err := client.AddFlow(ctx, "", flow)
		assert.Error(t, err)
		assert.Equal(t, ErrInvalidBridgeName, err)
	})

	t.Run("AddFlow with nil flow", func(t *testing.T) {
		ctx := context.Background()
		err := client.AddFlow(ctx, "br0", nil)
		assert.Error(t, err)
		assert.Equal(t, ErrInvalidFlow, err)
	})
}

// TestModifyFlowNotConnected tests ModifyFlow when not connected
func TestModifyFlowNotConnected(t *testing.T) {
	client := &Client{}

	flow := &FlowMod{
		Table:    0,
		Priority: 100,
		Match:    "in_port=1",
		Actions:  "output:2",
	}

	t.Run("ModifyFlow when not connected", func(t *testing.T) {
		ctx := context.Background()
		err := client.ModifyFlow(ctx, "br0", flow)
		assert.Error(t, err)
		assert.ErrorIs(t, err, ErrConnectionFailed)
	})

	t.Run("ModifyFlow with empty bridge name", func(t *testing.T) {
		ctx := context.Background()
		err := client.ModifyFlow(ctx, "", flow)
		assert.Error(t, err)
		assert.Equal(t, ErrInvalidBridgeName, err)
	})

	t.Run("ModifyFlow with nil flow", func(t *testing.T) {
		ctx := context.Background()
		err := client.ModifyFlow(ctx, "br0", nil)
		assert.Error(t, err)
		assert.Equal(t, ErrInvalidFlow, err)
	})
}

// TestDeleteAllFlowsNotConnected tests DeleteAllFlows when not connected
func TestDeleteAllFlowsNotConnected(t *testing.T) {
	client := &Client{}

	t.Run("DeleteAllFlows when not connected", func(t *testing.T) {
		ctx := context.Background()
		err := client.DeleteAllFlows(ctx, "br0")
		assert.Error(t, err)
		assert.ErrorIs(t, err, ErrConnectionFailed)
	})

	t.Run("DeleteAllFlows with empty bridge name", func(t *testing.T) {
		ctx := context.Background()
		err := client.DeleteAllFlows(ctx, "")
		assert.Error(t, err)
		assert.Equal(t, ErrInvalidBridgeName, err)
	})
}
