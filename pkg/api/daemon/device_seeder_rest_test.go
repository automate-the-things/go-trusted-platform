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

package daemon

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

const (
	seederTemplatesPath  = "/api/v1/platform/devices/templates"
	deviceProfilesPath   = "/api/v1/device/profiles"
	seederTemplateUpload = `{"role":"iot","template":{"domain":"two-tenants.test"}}`
	seederNodeProfile    = `{"hostname":"node-01","role":"iot"}`
)

// deviceRecordCallers are one operator per tenant, and a caller that may only
// read.
var deviceRecordCallers = iamRESTTokens{
	"system": {Subject: "system", TenantID: iamRESTSystemTenant, Scopes: []string{"device:read", "device:write"}},
	"tenant": {Subject: "tenant", TenantID: iamRESTTenantA, Scopes: []string{"device:read", "device:write"}},
	"reader": {Subject: "reader", TenantID: iamRESTSystemTenant, Scopes: []string{"device:read"}},
}

// deviceRecordServer serves the device routes of the daemon's REST listener
// over one store.
func deviceRecordServer(t *testing.T) (*RESTServer, realTemplateServices, rowsStore) {
	t.Helper()
	store := newRowsStore(t)
	svcs := store.services(t)
	s := &RESTServer{router: mux.NewRouter(), logger: slog.Default()}
	require.NoError(t, s.SetDeviceRouterHandlers(logging.DefaultLogger(), routeTableDeviceService{}, svcs.profiles,
		svcs.templates, nil, restapi.NewScopeGuard(deviceRecordCallers, nil, nil), iamRESTSystemTenant))
	return s, svcs, store
}

func sendDeviceRequest(s *RESTServer, token, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	recorder := httptest.NewRecorder()
	s.router.ServeHTTP(recorder, req)
	return recorder
}

// createdRecordID is the ID in the reply to a request that stored a record.
func createdRecordID(t *testing.T, recorder *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusCreated, recorder.Code, recorder.Body.String())
	var envelope struct {
		Payload struct {
			ID string `json:"id"`
		} `json:"payload"`
	}
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &envelope), recorder.Body.String())
	require.NotEmpty(t, envelope.Payload.ID)
	return envelope.Payload.ID
}

// The daemon's REST listener serves the seeder's two routes, and each acts in
// the tenant of its caller.
func TestDeviceRouterREST_SeederRoutesStayInTheCallersTenant(t *testing.T) {
	s, _, store := deviceRecordServer(t)

	templateID := createdRecordID(t, sendDeviceRequest(s, "system", http.MethodPost, seederTemplatesPath, seederTemplateUpload))
	id, err := strconv.ParseUint(templateID, 10, 64)
	require.NoError(t, err)
	templateBefore := store.row(t, storedTemplates, id)
	createProfile := seederTemplatesPath + "/" + templateID + "/create-profile"

	refused := sendDeviceRequest(s, "tenant", http.MethodPost, createProfile, seederNodeProfile)
	assert.Equal(t, http.StatusNotFound, refused.Code, refused.Body.String())
	assert.Empty(t, store.rows.GetAllData(storedProfiles))

	tenantTemplateID := createdRecordID(t, sendDeviceRequest(s, "tenant", http.MethodPost, seederTemplatesPath, seederTemplateUpload))
	assert.Equal(t, templateID, tenantTemplateID, "the ID of a role template comes from its role")
	assert.Equal(t, templateBefore, store.row(t, storedTemplates, id))

	profileID := createdRecordID(t, sendDeviceRequest(s, "system", http.MethodPost, createProfile, seederNodeProfile))
	profilesBefore := store.rows.GetAllData(storedProfiles)
	require.Len(t, profilesBefore, 1)
	taken := sendDeviceRequest(s, "tenant", http.MethodPost, createProfile, seederNodeProfile)
	assert.Equal(t, http.StatusConflict, taken.Code, taken.Body.String())
	assert.Equal(t, profilesBefore, store.rows.GetAllData(storedProfiles))

	assert.Equal(t, http.StatusOK, sendDeviceRequest(s, "system", http.MethodGet, deviceProfilesPath+"/"+profileID, "").Code)
	assert.Equal(t, http.StatusNotFound, sendDeviceRequest(s, "tenant", http.MethodGet, deviceProfilesPath+"/"+profileID, "").Code)
}

// The seeder's routes need a credential with device:write, and a refused
// request stores nothing.
func TestDeviceRouterREST_SeederRoutesNeedTheWriteScope(t *testing.T) {
	s, _, store := deviceRecordServer(t)
	for _, path := range []string{seederTemplatesPath, seederTemplatesPath + "/7/create-profile"} {
		for token, want := range map[string]int{"": http.StatusUnauthorized, "reader": http.StatusForbidden} {
			recorder := sendDeviceRequest(s, token, http.MethodPost, path, seederTemplateUpload)
			assert.Equal(t, want, recorder.Code, "%q on %s: %s", token, path, recorder.Body.String())
		}
	}
	assert.Empty(t, store.rows.GetAllData(storedTemplates))
	assert.Empty(t, store.rows.GetAllData(storedProfiles))
}

// The profile routes of the device router read the profiles of the caller's
// tenant only, and each reply carries the tenant.
func TestDeviceRouterREST_ProfileReadsStayInTheCallersTenant(t *testing.T) {
	s, svcs, _ := deviceRecordServer(t)
	const ofSystem, ofTenant = uint64(81), uint64(82)
	for id, tenantID := range map[uint64]string{ofSystem: iamRESTSystemTenant, ofTenant: iamRESTTenantA} {
		require.NoError(t, svcs.profiles.Save(context.Background(), &entities.DeviceProfile{
			ID: id, TenantID: tenantID, Name: "of-" + tenantID, Role: entities.DeviceRoleWorker,
			MatchRules: &entities.ProfileMatchRules{SerialPrefix: "SN-" + strconv.FormatUint(id, 10)},
		}))
	}
	type listedProfile struct {
		ID       string `json:"id"`
		TenantID string `json:"tenant_id"`
	}
	for _, tc := range []struct {
		token, tenantID string
		own, foreign    uint64
	}{
		{"system", iamRESTSystemTenant, ofSystem, ofTenant},
		{"tenant", iamRESTTenantA, ofTenant, ofSystem},
	} {
		t.Run(tc.token, func(t *testing.T) {
			own, foreign := strconv.FormatUint(tc.own, 10), strconv.FormatUint(tc.foreign, 10)
			for _, path := range []string{"/", "/serial/SN-"} {
				read := sendDeviceRequest(s, tc.token, http.MethodGet, deviceProfilesPath+path+own, "")
				require.Equal(t, http.StatusOK, read.Code, read.Body.String())
				var one struct {
					Payload listedProfile `json:"payload"`
				}
				require.NoError(t, json.Unmarshal(read.Body.Bytes(), &one))
				assert.Equal(t, listedProfile{ID: own, TenantID: tc.tenantID}, one.Payload)
				assert.Equal(t, http.StatusNotFound,
					sendDeviceRequest(s, tc.token, http.MethodGet, deviceProfilesPath+path+foreign, "").Code)
			}

			listed := sendDeviceRequest(s, tc.token, http.MethodGet, deviceProfilesPath, "")
			require.Equal(t, http.StatusOK, listed.Code, listed.Body.String())
			var list struct {
				Payload struct {
					Profiles   []listedProfile `json:"profiles"`
					Pagination struct {
						Total int `json:"total"`
					} `json:"pagination"`
				} `json:"payload"`
			}
			require.NoError(t, json.Unmarshal(listed.Body.Bytes(), &list))
			assert.Equal(t, []listedProfile{{ID: own, TenantID: tc.tenantID}}, list.Payload.Profiles)
			assert.Equal(t, 1, list.Payload.Pagination.Total)
		})
	}
}
