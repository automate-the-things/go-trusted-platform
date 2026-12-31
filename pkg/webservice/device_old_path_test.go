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

package webservice

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestProvisioningSurface_DevicePathWithoutPlatformIs404: the boot-time
// config fetch answers under /api/v1/platform/devices alone.
func TestProvisioningSurface_DevicePathWithoutPlatformIs404(t *testing.T) {
	server := newSurfaceServer(t, provisioningConfig(t, testPlan(t)), provisioningRegistryFor(t))
	assert.NoError(t, server.buildRoutes())

	assert.Equal(t, http.StatusOK, get(server.router, "192.0.2.1", "/api/v1/platform/devices/config?mac="+bootMAC).Code)
	for _, path := range []string{"/api/v1/devices/config?mac=" + bootMAC, "/api/v1/devices", "/api/v1/devices/templates"} {
		assert.Equal(t, http.StatusNotFound, get(server.router, "192.0.2.1", path).Code, path)
	}
}
