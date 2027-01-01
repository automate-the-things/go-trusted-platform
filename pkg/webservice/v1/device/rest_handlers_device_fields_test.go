// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package device

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// TestDeviceToResponse_CarriesHostnameAndNetworkPort: a device reply names the
// host and its network port, and omits both when the device has neither.
func TestDeviceToResponse_CarriesHostnameAndNetworkPort(t *testing.T) {
	handler, _, _ := newTestHandler()

	raw, err := json.Marshal(handler.deviceToResponse(
		&entities.Device{ID: 1, Hostname: "node-1", NetworkPortID: "port-7"}))
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"hostname":"node-1"`)
	assert.Contains(t, string(raw), `"network_port_id":"port-7"`)

	raw, err = json.Marshal(handler.deviceToResponse(&entities.Device{ID: 2}))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "hostname")
	assert.NotContains(t, string(raw), "network_port_id")
}
