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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParseInterfaceOFPortInt64 tests parseInterface with ofport as int64
func TestParseInterfaceOFPortInt64(t *testing.T) {
	t.Run("parseInterface with ofport as int64", func(t *testing.T) {
		row := map[string]interface{}{
			"_uuid":  []interface{}{"uuid", "test-iface-uuid"},
			"name":   "test-iface",
			"ofport": int64(10), // int64 type instead of float64
		}

		iface, err := parseInterface(row)
		require.NoError(t, err)
		assert.Equal(t, int32(10), iface.OFPort)
	})

	t.Run("parseInterface with all fields and int64 types", func(t *testing.T) {
		row := map[string]interface{}{
			"_uuid":  []interface{}{"uuid", "complete-iface-uuid"},
			"name":   "complete-iface",
			"type":   "internal",
			"ofport": int64(42),
			"mtu":    int64(1500),
		}

		iface, err := parseInterface(row)
		require.NoError(t, err)
		assert.Equal(t, int32(42), iface.OFPort)
		assert.Equal(t, int64(1500), iface.MTU)
	})
}

// TestParsePortTagTypes tests parsePort with different tag types
func TestParsePortTagTypes(t *testing.T) {
	t.Run("parsePort with tag as array non-set", func(t *testing.T) {
		row := map[string]interface{}{
			"name": "test-port",
			"tag":  []interface{}{"other", "value"},
		}

		port, err := parsePort(row)
		require.NoError(t, err)
		// Tag should be 0 since it's not a valid set format
		assert.Equal(t, int64(0), port.Tag)
	})
}

// TestParsePortEdgeCases tests edge cases in parsePort
func TestParsePortEdgeCases(t *testing.T) {
	t.Run("parsePort with minimal data", func(t *testing.T) {
		row := map[string]interface{}{
			"name": "test-port",
		}

		port, err := parsePort(row)
		require.NoError(t, err)
		assert.Equal(t, "test-port", port.Name)
		assert.Empty(t, port.UUID)
		assert.Equal(t, int64(0), port.Tag)
		assert.Empty(t, port.Trunks)
	})

	t.Run("parsePort with tag as float64", func(t *testing.T) {
		row := map[string]interface{}{
			"name": "test-port",
			"tag":  float64(100),
		}

		port, err := parsePort(row)
		require.NoError(t, err)
		assert.Equal(t, int64(100), port.Tag)
	})

	t.Run("parsePort with tag as int64", func(t *testing.T) {
		row := map[string]interface{}{
			"name": "test-port",
			"tag":  int64(200),
		}

		port, err := parsePort(row)
		require.NoError(t, err)
		assert.Equal(t, int64(200), port.Tag)
	})

	t.Run("parsePort with tag as empty set", func(t *testing.T) {
		row := map[string]interface{}{
			"name": "test-port",
			"tag":  []interface{}{"set", []interface{}{}},
		}

		port, err := parsePort(row)
		require.NoError(t, err)
		assert.Equal(t, int64(0), port.Tag)
	})

	t.Run("parsePort with trunks", func(t *testing.T) {
		row := map[string]interface{}{
			"name":   "test-port",
			"trunks": []interface{}{"set", []interface{}{float64(100), float64(200)}},
		}

		port, err := parsePort(row)
		require.NoError(t, err)
		assert.Len(t, port.Trunks, 2)
		assert.Contains(t, port.Trunks, int64(100))
		assert.Contains(t, port.Trunks, int64(200))
	})

	t.Run("parsePort with full UUID format", func(t *testing.T) {
		row := map[string]interface{}{
			"_uuid": []interface{}{"uuid", "550e8400-e29b-41d4-a716-446655440000"},
			"name":  "test-port",
		}

		port, err := parsePort(row)
		require.NoError(t, err)
		assert.Equal(t, "550e8400-e29b-41d4-a716-446655440000", port.UUID)
	})

	t.Run("parsePort with interfaces", func(t *testing.T) {
		row := map[string]interface{}{
			"name":       "test-port",
			"interfaces": []interface{}{"set", []interface{}{[]interface{}{"uuid", "iface-uuid-1"}}},
		}

		port, err := parsePort(row)
		require.NoError(t, err)
		assert.NotNil(t, port.Interfaces)
	})
}

// TestParseInterfaceEdgeCases tests edge cases in parseInterface
func TestParseInterfaceEdgeCases(t *testing.T) {
	t.Run("parseInterface with minimal data", func(t *testing.T) {
		row := map[string]interface{}{
			"name": "test-iface",
		}

		iface, err := parseInterface(row)
		require.NoError(t, err)
		assert.Equal(t, "test-iface", iface.Name)
		assert.Empty(t, iface.UUID)
		assert.Equal(t, int64(0), iface.MTU)
	})

	t.Run("parseInterface with MTU as float64", func(t *testing.T) {
		row := map[string]interface{}{
			"name": "test-iface",
			"mtu":  float64(1500),
		}

		iface, err := parseInterface(row)
		require.NoError(t, err)
		assert.Equal(t, int64(1500), iface.MTU)
	})

	t.Run("parseInterface with MTU as int64", func(t *testing.T) {
		row := map[string]interface{}{
			"name": "test-iface",
			"mtu":  int64(9000),
		}

		iface, err := parseInterface(row)
		require.NoError(t, err)
		assert.Equal(t, int64(9000), iface.MTU)
	})

	t.Run("parseInterface with all fields", func(t *testing.T) {
		row := map[string]interface{}{
			"_uuid":       []interface{}{"uuid", "iface-uuid"},
			"name":        "eth0",
			"type":        "internal",
			"mac_in_use":  "00:11:22:33:44:55",
			"mtu":         float64(1500),
			"admin_state": "up",
			"link_state":  "up",
			"external_ids": map[string]interface{}{
				"map": []interface{}{[]interface{}{"key", "value"}},
			},
			"other_config": map[string]interface{}{
				"map": []interface{}{[]interface{}{"cfg", "val"}},
			},
		}

		iface, err := parseInterface(row)
		require.NoError(t, err)
		assert.Equal(t, "iface-uuid", iface.UUID)
		assert.Equal(t, "eth0", iface.Name)
		assert.Equal(t, "internal", iface.Type)
		assert.Equal(t, "00:11:22:33:44:55", iface.MAC)
		assert.Equal(t, int64(1500), iface.MTU)
		assert.Equal(t, "up", iface.AdminState)
		assert.Equal(t, "up", iface.LinkState)
		assert.NotNil(t, iface.ExternalIDs)
		assert.NotNil(t, iface.OtherConfig)
	})
}
