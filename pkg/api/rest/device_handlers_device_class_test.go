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
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

const deviceClassProfilesPath = "/api/v1/devices/profiles"

// setupDeviceClassHandler serves the profile routes over a real
// ProfileService, so a class is validated and stored as it is in production.
func setupDeviceClassHandler(t *testing.T) (*mux.Router, *device.ProfileService) {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	profiles, err := device.NewProfileService(device.NewDatastore(storage, logging.DefaultLogger()))
	require.NoError(t, err)
	_, router := setupDeviceTestHandlerWithInterfaces(newMockDeviceService(), profiles)
	return router, profiles
}

// requireDeviceClassRefused sends a body with an unknown class and requires a
// 400 whose text names the device class.
func requireDeviceClassRefused(t *testing.T, router *mux.Router, method, path, body string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "invalid device class")
	assert.Contains(t, w.Body.String(), "esp32")
}

func TestDeviceHandlers_DeviceClass_CreateAndGet(t *testing.T) {
	router, _ := setupDeviceClassHandler(t)

	created := restProfileCall(t, router, http.MethodPost, deviceClassProfilesPath,
		map[string]string{"name": "mcu", "role": "iot", "device_class": "esp32-c6"}, http.StatusCreated)
	assert.Equal(t, "esp32-c6", created.DeviceClass)

	got := restProfileCall(t, router, http.MethodGet, fmt.Sprintf("%s/%d", deviceClassProfilesPath, created.ID), nil, http.StatusOK)
	assert.Equal(t, "esp32-c6", got.DeviceClass)
}

func TestDeviceHandlers_DeviceClass_UpdateKeepsOrReplaces(t *testing.T) {
	router, _ := setupDeviceClassHandler(t)

	created := restProfileCall(t, router, http.MethodPost, deviceClassProfilesPath,
		map[string]string{"name": "mcu", "role": "iot", "device_class": "esp32-c6"}, http.StatusCreated)
	path := fmt.Sprintf("%s/%d", deviceClassProfilesPath, created.ID)

	kept := restProfileCall(t, router, http.MethodPut, path, map[string]string{"model": "devkit"}, http.StatusOK)
	assert.Equal(t, "devkit", kept.Model)
	assert.Equal(t, "esp32-c6", kept.DeviceClass, "an update that omits the class must keep it")
	got := restProfileCall(t, router, http.MethodGet, path, nil, http.StatusOK)
	assert.Equal(t, "esp32-c6", got.DeviceClass)

	replaced := restProfileCall(t, router, http.MethodPut, path, map[string]string{"device_class": "nrf54l15"}, http.StatusOK)
	assert.Equal(t, "nrf54l15", replaced.DeviceClass)
	got = restProfileCall(t, router, http.MethodGet, path, nil, http.StatusOK)
	assert.Equal(t, "nrf54l15", got.DeviceClass)
	assert.Equal(t, "devkit", got.Model)
}

// interleavedProfileService runs afterGet once, after the next Get has read
// the profile and before its caller sees it.
type interleavedProfileService struct {
	*device.ProfileService
	afterGet func()
}

func (s *interleavedProfileService) Get(ctx context.Context, id uint64) (*entities.DeviceProfile, error) {
	profile, err := s.ProfileService.Get(ctx, id)
	if run := s.afterGet; run != nil {
		s.afterGet = nil
		run()
	}
	return profile, err
}

// TestDeviceHandlers_DeviceClass_OmissionKeepsAClassSetMeanwhile pins that an
// update without a class does not write back the class it read: another update
// that changes the class in between keeps its effect.
func TestDeviceHandlers_DeviceClass_OmissionKeepsAClassSetMeanwhile(t *testing.T) {
	_, profiles := setupDeviceClassHandler(t)
	service := &interleavedProfileService{ProfileService: profiles}
	_, router := setupDeviceTestHandlerWithInterfaces(newMockDeviceService(), service)

	created := restProfileCall(t, router, http.MethodPost, deviceClassProfilesPath,
		map[string]string{"name": "mcu", "role": "iot", "device_class": "avr"}, http.StatusCreated)
	path := fmt.Sprintf("%s/%d", deviceClassProfilesPath, created.ID)

	changed := false
	service.afterGet = func() {
		restProfileCall(t, router, http.MethodPut, path, map[string]string{"device_class": "rp2350"}, http.StatusOK)
		changed = true
	}
	renamed := restProfileCall(t, router, http.MethodPut, path, map[string]string{"name": "mcu-renamed"}, http.StatusOK)
	require.True(t, changed, "the class must change between the read and the save of the rename")
	assert.Equal(t, "mcu-renamed", renamed.Name)
	assert.Equal(t, "rp2350", renamed.DeviceClass)

	stored, err := profiles.Get(context.Background(), created.ID)
	require.NoError(t, err)
	assert.Equal(t, "mcu-renamed", stored.Name)
	assert.Equal(t, entities.DeviceClassRP2350, stored.DeviceClass)
}

func TestDeviceHandlers_DeviceClass_UnknownIsRefused(t *testing.T) {
	router, profiles := setupDeviceClassHandler(t)

	requireDeviceClassRefused(t, router, http.MethodPost, deviceClassProfilesPath,
		`{"name": "bad", "role": "iot", "device_class": "esp32"}`)
	count, err := profiles.Count(context.Background())
	require.NoError(t, err)
	assert.Zero(t, count, "a refused create must store nothing")

	created := restProfileCall(t, router, http.MethodPost, deviceClassProfilesPath,
		map[string]string{"name": "mcu", "role": "iot", "device_class": "esp32-c6"}, http.StatusCreated)
	requireDeviceClassRefused(t, router, http.MethodPut, fmt.Sprintf("%s/%d", deviceClassProfilesPath, created.ID),
		`{"model": "changed", "device_class": "esp32"}`)

	stored, err := profiles.Get(context.Background(), created.ID)
	require.NoError(t, err)
	assert.Equal(t, entities.DeviceClassESP32C6, stored.DeviceClass)
	assert.Empty(t, stored.Model, "a refused update must change nothing")
}

// TestDeviceHandlers_DeviceClass_RefusalIgnoresItsText pins that the refusal
// is classified by its type. The error text quotes the caller's value, so the
// string-matching arms of writeProfileError would read these classes as a
// missing profile (404) or a taken name (409).
func TestDeviceHandlers_DeviceClass_RefusalIgnoresItsText(t *testing.T) {
	router, _ := setupDeviceClassHandler(t)

	for _, class := range []string{"not found", "duplicate"} {
		req := httptest.NewRequest(http.MethodPost, deviceClassProfilesPath,
			strings.NewReader(fmt.Sprintf(`{"name": "bad", "role": "iot", "device_class": %q}`, class)))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	}
}
