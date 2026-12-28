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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

const (
	typedStatusDevicesPath  = "/api/v1/platform/devices"
	typedStatusProfilesPath = "/api/v1/platform/devices/profiles"
)

// setupTypedStatusHandler serves the device and profile routes over the real
// services, so every error reaches the handler as production returns it. The
// store holds one device and one profile, both with ID 7.
func setupTypedStatusHandler(t *testing.T) (*mux.Router, *quicbaas.MockStorage) {
	t.Helper()
	ctx := context.Background()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(ctx))
	ds := device.NewDatastore(storage, logging.DefaultLogger())
	devices, err := device.NewService(ds)
	require.NoError(t, err)
	profiles, err := device.NewProfileService(ds)
	require.NoError(t, err)
	require.NoError(t, devices.Create(ctx, &entities.Device{ID: 7, Serial: "SN-7"}))
	require.NoError(t, profiles.Save(ctx, &entities.DeviceProfile{ID: 7, Name: "p7"}))
	_, router := setupDeviceTestHandlerWithInterfaces(devices, profiles)
	return router, storage
}

func typedStatusCall(router *mux.Router, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// TestDeviceHandlers_StorageFaultIsInternal pins that a fault of the store
// answers 500 whatever words its text holds.
func TestDeviceHandlers_StorageFaultIsInternal(t *testing.T) {
	faults := []error{
		errors.New("invalid page checksum"),
		errors.New("leader not found"),
		errors.New("lock file already exists"),
		errors.New("duplicate log entry"),
		sdkerrors.NewInvalidInput("kv", "malformed request"),
	}
	operations := []struct {
		name   string
		method string
		path   string
		body   string
		fail   func(*quicbaas.MockStorage, error)
	}{
		{"create device", http.MethodPost, typedStatusDevicesPath, `{"serial":"SN-8"}`,
			func(s *quicbaas.MockStorage, err error) { s.PutError = err }},
		{"list devices", http.MethodGet, typedStatusDevicesPath, "",
			func(s *quicbaas.MockStorage, err error) { s.ListError = err }},
		{"get device", http.MethodGet, typedStatusDevicesPath + "/7", "",
			func(s *quicbaas.MockStorage, err error) { s.GetError = err }},
		{"update device", http.MethodPut, typedStatusDevicesPath + "/7", `{"model":"m"}`,
			func(s *quicbaas.MockStorage, err error) { s.PutError = err }},
		{"delete device", http.MethodDelete, typedStatusDevicesPath + "/7", "",
			func(s *quicbaas.MockStorage, err error) { s.DeleteError = err }},
		{"create profile", http.MethodPost, typedStatusProfilesPath, `{"name":"p8","role":"iot"}`,
			func(s *quicbaas.MockStorage, err error) { s.PutError = err }},
		{"list profiles", http.MethodGet, typedStatusProfilesPath, "",
			func(s *quicbaas.MockStorage, err error) { s.ListError = err }},
		{"get profile", http.MethodGet, typedStatusProfilesPath + "/7", "",
			func(s *quicbaas.MockStorage, err error) { s.GetError = err }},
		{"update profile", http.MethodPut, typedStatusProfilesPath + "/7", `{"model":"m"}`,
			func(s *quicbaas.MockStorage, err error) { s.PutError = err }},
		{"delete profile", http.MethodDelete, typedStatusProfilesPath + "/7", "",
			func(s *quicbaas.MockStorage, err error) { s.DeleteError = err }},
	}

	for _, op := range operations {
		for _, fault := range faults {
			t.Run(op.name+"/"+fault.Error(), func(t *testing.T) {
				router, storage := setupTypedStatusHandler(t)
				op.fail(storage, fault)
				rec := typedStatusCall(router, op.method, op.path, op.body)
				assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			})
		}
	}
}

// TestDeviceHandlers_TypedRefusalKeepsItsStatus drives the refusals the
// services make themselves through the routes.
func TestDeviceHandlers_TypedRefusalKeepsItsStatus(t *testing.T) {
	cases := []struct {
		name   string
		method string
		path   string
		body   string
		want   int
	}{
		{"missing device", http.MethodGet, typedStatusDevicesPath + "/9", "", http.StatusNotFound},
		{"missing serial", http.MethodGet, typedStatusDevicesPath + "/serial/SN-9", "", http.StatusNotFound},
		{"missing profile", http.MethodGet, typedStatusProfilesPath + "/9", "", http.StatusNotFound},
		{"device ID 0", http.MethodGet, typedStatusDevicesPath + "/0", "", http.StatusBadRequest},
		{"profile ID 0", http.MethodGet, typedStatusProfilesPath + "/0", "", http.StatusBadRequest},
		{"taken serial", http.MethodPost, typedStatusDevicesPath, `{"serial":"SN-7"}`, http.StatusConflict},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			router, _ := setupTypedStatusHandler(t)
			rec := typedStatusCall(router, tc.method, tc.path, tc.body)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
		})
	}
}

// TestDeviceHandlers_writeProfileError_ByType pins the status of each typed
// error, bare and wrapped. Some texts quote the caller's value, so the values
// here hold the words of another status.
func TestDeviceHandlers_writeProfileError_ByType(t *testing.T) {
	h := &DeviceHandlers{logger: vlanErrTestLogger()}
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"profile ID", device.ErrInvalidProfileID{}, http.StatusBadRequest},
		{"retired network", device.ErrRetiredNetworkKey{Field: `networks["not found"].zone`}, http.StatusBadRequest},
		{"TLS name set and cleared", device.ErrTLSServerNameClearConflict{}, http.StatusBadRequest},
		{"DICE device ID", entities.ErrInvalidDICEDeviceID{Value: "not found", Reason: entities.DICEReasonNotHex}, http.StatusBadRequest},
		{"firmware hash", entities.ErrInvalidGoldenFWHash{Value: "duplicate", Reason: entities.DICEReasonNotHex}, http.StatusBadRequest},
		{"device class", entities.ErrInvalidDeviceClass{Value: "already exists"}, http.StatusBadRequest},
		{"DAO miss", quicbaas.ErrNotFound{EntityType: "device_profile", ID: 9}, http.StatusNotFound},
		{"DAO index miss", quicbaas.ErrNotFoundByIndex{EntityType: "device_profile", IndexField: "EKSerial", Value: "x"}, http.StatusNotFound},
		{"datastore miss", datastore.ErrRecordNotFound, http.StatusNotFound},
		{"store miss", sdkerrors.NewNotFound("kv.Delete", "no such key"), http.StatusNotFound},
		{"store conflict", sdkerrors.NewAlreadyExists("kv.Put", "key is taken"), http.StatusConflict},
	}

	for _, tc := range cases {
		for shape, err := range map[string]error{
			"bare":    tc.err,
			"wrapped": fmt.Errorf("outer: %w", &device.WrappedError{Msg: "failed", Err: tc.err}),
		} {
			t.Run(tc.name+"/"+shape, func(t *testing.T) {
				rec := httptest.NewRecorder()
				h.writeProfileError(rec, "save", err)
				assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			})
		}
	}
}
