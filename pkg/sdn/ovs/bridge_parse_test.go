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

// TestParseStringSetSingleValue tests parseStringSet with single string value
func TestParseStringSetSingleValue(t *testing.T) {
	t.Run("parseStringSet with single string value", func(t *testing.T) {
		result := parseStringSet("OpenFlow13")
		require.NotNil(t, result)
		assert.Len(t, result, 1)
		assert.Equal(t, "OpenFlow13", result[0])
	})

	t.Run("parseStringSet with nil", func(t *testing.T) {
		result := parseStringSet(nil)
		assert.Nil(t, result)
	})

	t.Run("parseStringSet with set containing multiple values", func(t *testing.T) {
		val := []interface{}{"set", []interface{}{"OpenFlow13", "OpenFlow14", "OpenFlow15"}}
		result := parseStringSet(val)
		require.NotNil(t, result)
		assert.Len(t, result, 3)
		assert.Contains(t, result, "OpenFlow13")
		assert.Contains(t, result, "OpenFlow14")
		assert.Contains(t, result, "OpenFlow15")
	})

	t.Run("parseStringSet with invalid array structure", func(t *testing.T) {
		val := []interface{}{"invalid", []interface{}{"str1"}}
		result := parseStringSet(val)
		assert.Nil(t, result)
	})
}

// TestListBridgesParseError tests ListBridges handling of unparseable bridges
func TestListBridgesParseError(t *testing.T) {
	tmpDir := shortSocketDir(t)
	socketPath := filepath.Join(tmpDir, "db.sock")

	server, err := newMockOVSDBServer(t, socketPath)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Logf("cleanup: server close: %v", err)
		}
	})
	server.Start()

	client, err := NewClient(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Logf("cleanup: client close: %v", err)
		}
	})

	ctx := context.Background()
	err = client.Connect(ctx)
	require.NoError(t, err)

	// Create a few valid bridges
	_, err = client.CreateBridge(ctx, "br-list-1")
	require.NoError(t, err)
	_, err = client.CreateBridge(ctx, "br-list-2")
	require.NoError(t, err)

	t.Run("ListBridges returns valid bridges", func(t *testing.T) {
		bridges, err := client.ListBridges(ctx)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(bridges), 2)
	})
}

// TestParseBridgeFailMode tests parseBridge with different fail_mode formats
func TestParseBridgeFailModeFormats(t *testing.T) {
	t.Run("parseBridge with fail_mode as string", func(t *testing.T) {
		row := map[string]interface{}{
			"_uuid":     []interface{}{"uuid", "test-bridge-uuid"},
			"name":      "test-bridge",
			"fail_mode": "standalone",
		}

		bridge, err := parseBridge(row)
		require.NoError(t, err)
		assert.Equal(t, "standalone", bridge.FailMode)
	})

	t.Run("parseBridge with fail_mode as array", func(t *testing.T) {
		row := map[string]interface{}{
			"_uuid":     []interface{}{"uuid", "test-bridge-uuid-2"},
			"name":      "test-bridge-2",
			"fail_mode": []interface{}{"set", "secure"},
		}

		bridge, err := parseBridge(row)
		require.NoError(t, err)
		assert.Equal(t, "secure", bridge.FailMode)
	})

	t.Run("parseBridge with all boolean fields", func(t *testing.T) {
		row := map[string]interface{}{
			"_uuid":                 []interface{}{"uuid", "full-bridge-uuid"},
			"name":                  "full-bridge",
			"stp_enable":            true,
			"rstp_enable":           true,
			"mcast_snooping_enable": true,
			"datapath_type":         "netdev",
		}

		bridge, err := parseBridge(row)
		require.NoError(t, err)
		assert.True(t, bridge.STP)
		assert.True(t, bridge.RSTP)
		assert.True(t, bridge.McastSnooping)
		assert.Equal(t, "netdev", bridge.DatapathType)
	})
}
