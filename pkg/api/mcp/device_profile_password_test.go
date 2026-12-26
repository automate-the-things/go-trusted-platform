package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// TestDeviceProfileTools_LeaveOutBMCPassword verifies no tool that answers
// with a profile shows its BMC password, and the provider's own profile keeps
// it.
func TestDeviceProfileTools_LeaveOutBMCPassword(t *testing.T) {
	const password = "bmc-test-value"
	tools := map[string]map[string]interface{}{
		"profile_get_by_id":            {"id": "2414"},
		"profile_list_all":             {},
		"profile_update_by_id":         {"id": "2414", "zone": "rack-2"},
		"profile_find_matching":        {"mac_address": "aa:bb:cc:00:00:01"},
		"profile_find_by_mac":          {"mac_address": "aa:bb:cc:00:00:01"},
		"profile_find_config":          {"mac_address": "aa:bb:cc:00:00:01"},
		"profile_assign_to_device":     {"profile_id": "2414", "mac_address": "aa:bb:cc:00:00:01"},
		"profile_unassign_from_device": {"profile_id": "2414"},
	}
	for name, args := range tools {
		t.Run(name, func(t *testing.T) {
			registry, stub := newDeviceProfileRegistry()
			stored := &entities.DeviceProfile{
				ID: 2414, Name: "node-01", MACAddress: "aa:bb:cc:00:00:01",
				MatchRules: &entities.ProfileMatchRules{MACPrefix: "aa:bb:cc"},
				BMC:        &entities.BMCConfig{Address: "bmc.example.com", Username: "operator", Password: password},
			}
			stub.profiles[stored.ID] = stored

			result, err := registry.ExecuteTool(context.Background(), name, args)
			require.NoError(t, err)

			reply, err := json.Marshal(result)
			require.NoError(t, err)
			assert.Contains(t, string(reply), "bmc.example.com")
			assert.NotContains(t, string(reply), password)
			assert.Equal(t, password, stored.BMC.Password)
		})
	}
}
