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

package rest

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// A device that never attested or reported has no such time; year 1 is not one.
func TestHandleGetDeviceState_OmitsUnsetTimes(t *testing.T) {
	deviceSvc := newMockDeviceService()
	deviceSvc.addDevice(&entities.Device{ID: 12345, Serial: "SN-12345", State: entities.DeviceStateRegistered})
	_, router := setupDeviceTestHandler(deviceSvc, newMockProfileService())

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/platform/devices/12345/state", nil))

	assert.Equal(t, http.StatusOK, w.Code)
	assert.NotContains(t, w.Body.String(), "last_attested")
	assert.NotContains(t, w.Body.String(), "last_heartbeat")
}
