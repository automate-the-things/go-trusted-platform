// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package daemon

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// A profile the service refuses for its networks, or a prestaged EK
// certificate that does not parse, is the caller's mistake on every MCP
// profile write tool, as it is on gRPC, not a server fault.
func TestMCPDeviceProfile_RefusedInput_IsInvalidArgument(t *testing.T) {
	registry, svcs := newMCPDeviceTemplateRegistry(t)
	ctx := tokenCallerContext(testTemplateTenant)
	require.NoError(t, svcs.profiles.Save(ctx, &entities.DeviceProfile{
		ID: 2414, Name: "edge", Role: entities.DeviceRoleWorker,
	}))
	template := &entities.DeviceTemplate{
		ID: 7414, TenantID: testTemplateTenant, Name: "edge-template", Role: entities.DeviceRoleWorker,
		Config: []byte(testTemplateConfigYAML),
	}
	require.NoError(t, svcs.templates.Save(ctx, template))

	for _, field := range []struct {
		name  string
		key   string
		value interface{}
	}{
		{"retired zone", "zone", "trusted"},
		{"shared VLAN", "networks", map[string]interface{}{
			entities.DefaultEnrollmentNetwork:     map[string]interface{}{"vlan": 10},
			entities.DefaultPostEnrollmentNetwork: map[string]interface{}{"vlan": 10},
		}},
		{"EK certificate", "ek_cert", "not a certificate"},
	} {
		t.Run(field.name, func(t *testing.T) {
			_, err := registry.ExecuteTool(ctx, "profile_create", map[string]interface{}{
				"name": "edge-new", "role": "worker", field.key: field.value,
			})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, mcpErrorClass(err), "create: %v", err)

			_, err = registry.ExecuteTool(ctx, "profile_update_by_id", map[string]interface{}{
				"id": 2414, field.key: field.value,
			})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, mcpErrorClass(err), "update: %v", err)

			_, err = registry.ExecuteTool(ctx, "profile_create_from_template", map[string]interface{}{
				"template_id": strconv.FormatUint(template.ID, 10),
				"overrides":   map[string]interface{}{"name": "edge-derived", field.key: field.value},
			})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, mcpErrorClass(err), "from template: %v", err)
		})
	}
}

// Assign, unassign and create-from-template answer an unknown device,
// profile or template with NotFound, and a device without an EK certificate
// with FailedPrecondition, the classes gRPC answers.
func TestMCPDeviceProfile_AssignErrors_CarryTheirClass(t *testing.T) {
	ctx := tokenCallerContext(testTemplateTenant)
	svcs := newRealTemplateServices(t)
	devices := newRealDeviceService(t)
	require.NoError(t, svcs.profiles.Save(ctx, &entities.DeviceProfile{
		ID: 2414, Name: "edge", Role: entities.DeviceRoleWorker,
	}))
	require.NoError(t, devices.Create(ctx, &entities.Device{ID: 4242, Serial: "SN-4242"}))
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
		DeviceService:         devices,
		DeviceProfileService:  svcs.profiles,
		DeviceTemplateService: svcs.templates,
	})

	t.Run("unknown device", func(t *testing.T) {
		_, err := provider.DeviceProfileAssign(ctx, 2414, 999999999, "", "", "")
		require.Error(t, err)
		assert.Equal(t, codes.NotFound, mcpErrorClass(err), "error = %v", err)
	})
	t.Run("unknown profile", func(t *testing.T) {
		_, err := provider.DeviceProfileAssign(ctx, 999999999, 0, "EK-1", "", "")
		require.Error(t, err)
		assert.Equal(t, codes.NotFound, mcpErrorClass(err), "error = %v", err)
	})
	t.Run("unassign unknown profile", func(t *testing.T) {
		_, err := provider.DeviceProfileUnassign(ctx, 999999999)
		require.Error(t, err)
		assert.Equal(t, codes.NotFound, mcpErrorClass(err), "error = %v", err)
	})
	t.Run("unknown template", func(t *testing.T) {
		_, err := provider.DeviceProfileFromTemplate(ctx, 999999999, nil)
		require.Error(t, err)
		assert.Equal(t, codes.NotFound, mcpErrorClass(err), "error = %v", err)
	})
	t.Run("device without EK certificate", func(t *testing.T) {
		_, err := provider.DeviceProfileAssign(ctx, 2414, 4242, "", "", "")
		var noCert device.ErrDeviceHasNoEKCert
		require.ErrorAs(t, err, &noCert)
		assert.Equal(t, codes.FailedPrecondition, mcpErrorClass(err), "error = %v", err)
	})
}

// A failed store that names its own class keeps it: "failed to get" in the
// message does not turn an outage into NotFound.
func TestClassifyDeviceErr_KeepsAnExistingClass(t *testing.T) {
	outage := &device.WrappedError{
		Msg: "failed to get profile", Err: status.Error(codes.Unavailable, "store down"),
	}
	assert.Equal(t, codes.Unavailable, mcpErrorClass(classifyDeviceErr(outage)))
	assert.NoError(t, classifyDeviceErr(nil))
}
