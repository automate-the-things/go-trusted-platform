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

package device

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	devicepkg "github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

func newDeviceClassRESTHandler(t *testing.T) (*CRUDHandler, *devicepkg.ProfileService) {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	profiles, err := devicepkg.NewProfileService(devicepkg.NewDatastore(storage, logging.DefaultLogger()))
	require.NoError(t, err)
	return &CRUDHandler{
		logger:         logging.DefaultLogger(),
		responseWriter: &mockResponseWriter{},
		deviceService:  newMockDeviceService(),
		profileService: profiles,
	}, profiles
}

func TestProfileMapping_CarriesDeviceClass(t *testing.T) {
	profile, err := profileRequestToEntity(&ProfileRequest{ID: 1, Name: "mcu", Role: "worker", DeviceClass: "esp32-c6"})
	require.NoError(t, err)
	assert.Equal(t, entities.DeviceClassESP32C6, profile.DeviceClass)

	resp := profileToResponse(&entities.DeviceProfile{ID: 1, Name: "mcu", Role: entities.DeviceRoleWorker, DeviceClass: entities.DeviceClassESP32C6})
	assert.Equal(t, "esp32-c6", resp.DeviceClass)
	body, err := json.Marshal(resp)
	require.NoError(t, err)
	assert.Contains(t, string(body), `"device_class":"esp32-c6"`)

	raw, err := json.Marshal(profileToResponse(&entities.DeviceProfile{ID: 2, Name: "q", Role: entities.DeviceRoleWorker}))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "device_class")
}

func TestCRUDHandler_DeviceClass_RoundTripAndRefusal(t *testing.T) {
	handler, profiles := newDeviceClassRESTHandler(t)

	create := httptest.NewRequest(http.MethodPost, "/device/profiles",
		bytes.NewBufferString(`{"id": 1095, "name": "mcu", "role": "worker", "device_class": "nrf54l15"}`))
	create.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.CreateProfile(w, create)
	require.Contains(t, []int{http.StatusOK, http.StatusCreated}, w.Code, w.Body.String())

	const id = uint64(1095)
	created, err := profiles.Get(context.Background(), id)
	require.NoError(t, err)
	assert.Equal(t, entities.DeviceClassNRF54L15, created.DeviceClass)

	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/device/profiles/x", bytes.NewBufferString(body))
		req = mux.SetURLVars(req, map[string]string{"id": "1095"})
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.UpdateProfile(w, req)
		return w
	}

	w = put(`{"name": "mcu-renamed", "role": "worker"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp ProfileFullResponse
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
	assert.Equal(t, "nrf54l15", resp.DeviceClass, "a PUT that omits the class must keep it")

	w = put(`{"name": "mcu-renamed", "role": "worker", "device_class": "nrf52"}`)
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	bad := httptest.NewRequest(http.MethodPost, "/device/profiles",
		bytes.NewBufferString(`{"name": "bad", "role": "worker", "device_class": "AVR"}`))
	bad.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	handler.CreateProfile(w, bad)
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())

	stored, err := profiles.Get(context.Background(), id)
	require.NoError(t, err)
	assert.Equal(t, entities.DeviceClassNRF54L15, stored.DeviceClass)
}
