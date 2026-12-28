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

package v1

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
)

// TestRegisterRoutes_DevicePathWithoutPlatformIs404: a full listener serves
// the platform's device records under /api/v1/platform/devices alone. The
// path without "platform" belongs to the device registry of go-xkms, so no
// alias may answer there.
func TestRegisterRoutes_DevicePathWithoutPlatformIs404(t *testing.T) {
	router := newGatedTestRouter(t, &testHandlerRegistry{tokenHandler: &anonymousAuth{}})

	for _, route := range []struct{ method, path string }{
		{http.MethodGet, ""},
		{http.MethodPost, ""},
		{http.MethodGet, "/count"},
		{http.MethodGet, "/serial/SN-1"},
		{http.MethodGet, "/7"},
		{http.MethodPut, "/7"},
		{http.MethodDelete, "/7"},
		{http.MethodPost, "/7/attest"},
		{http.MethodPost, "/7/attest/challenge"},
		{http.MethodPost, "/7/attest-cert/record"},
		{http.MethodPost, "/7/disable"},
		{http.MethodPost, "/7/enable"},
		{http.MethodPost, "/templates"},
		{http.MethodPost, "/templates/7/create-profile"},
	} {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			var match mux.RouteMatch
			served := httptest.NewRequest(route.method, "/api/v1/platform/devices"+route.path, nil)
			assert.True(t, router.Match(served, &match), "the listener must route %s %s", route.method, served.URL.Path)

			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(route.method, "/api/v1/devices"+route.path, nil))
			assert.Equal(t, http.StatusNotFound, recorder.Code)
		})
	}
}
