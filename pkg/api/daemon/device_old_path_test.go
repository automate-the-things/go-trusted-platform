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

package daemon

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
)

// TestDeviceREST_DevicePathWithoutPlatformIs404: the daemon listener serves
// the platform's device records under /api/v1/platform/devices alone, by the
// shared device router and by the device facade mounted after it. The path
// without "platform" belongs to the device registry of go-xkms, so no alias
// may answer there.
func TestDeviceREST_DevicePathWithoutPlatformIs404(t *testing.T) {
	s := deviceRESTServer(t, deviceRESTCallers, &recordingLifecycleServer{})
	require.NoError(t, s.SetDeviceHandlers(routeTableDevices{}, routeTableDeviceProfiles{}, nil,
		restapi.NewScopeGuard(deviceRESTCallers, nil, nil), iamRESTSystemTenant))

	for _, route := range []struct{ method, path string }{
		{http.MethodGet, ""},
		{http.MethodPost, ""},
		{http.MethodGet, "/count"},
		{http.MethodGet, "/serial/SN-1"},
		{http.MethodGet, "/7"},
		{http.MethodPut, "/7"},
		{http.MethodDelete, "/7"},
		{http.MethodPost, "/7/activate"},
		{http.MethodGet, "/7/state"},
		{http.MethodPost, "/7/attest"},
		{http.MethodPost, "/7/attest/challenge"},
		{http.MethodPost, "/7/attest-cert/record"},
		{http.MethodPost, "/7/disable"},
		{http.MethodPost, "/7/enable"},
		{http.MethodGet, "/profiles"},
		{http.MethodGet, "/profiles/7"},
	} {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			var match mux.RouteMatch
			served := httptest.NewRequest(route.method, "/api/v1/platform/devices"+route.path, nil)
			assert.True(t, s.router.Match(served, &match), "the listener must route %s %s", route.method, served.URL.Path)

			recorder := serveIAM(s, route.method, "/api/v1/devices"+route.path, "device-writer")
			assert.Equal(t, http.StatusNotFound, recorder.Code)
			assert.Equal(t, "404 page not found\n", recorder.Body.String(), "the router, not a handler, must answer")
		})
	}
}
