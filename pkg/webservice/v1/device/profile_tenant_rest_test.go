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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	devicepkg "github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// newTenantProfileHandlers builds the template and CRUD handlers over one
// store. The caller of the template routes acts in tenantID.
func newTenantProfileHandlers(t *testing.T, tenantID string) (TemplateCRUDHandler, *CRUDHandler, *devicepkg.TemplateService, *devicepkg.ProfileService) {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	ds := devicepkg.NewDatastore(storage, logging.DefaultLogger())
	templates, err := devicepkg.NewTemplateService(ds)
	require.NoError(t, err)
	profiles, err := devicepkg.NewProfileService(ds)
	require.NoError(t, err)
	held := NewTenantTemplateService(templates, "system", func(context.Context) (string, error) { return tenantID, nil })
	crud := &CRUDHandler{
		logger:         logging.DefaultLogger(),
		responseWriter: &mockResponseWriter{},
		deviceService:  newMockDeviceService(),
		profileService: profiles,
	}
	return NewTemplateHandler(logging.DefaultLogger(), &mockResponseWriter{}, held, profiles, nil), crud, templates, profiles
}

// TestTenantProfileService_FindProfileForDevice: a device is resolved among the
// caller's profiles, whatever another tenant's profiles fit.
func TestTenantProfileService_FindProfileForDevice(t *testing.T) {
	ctx := context.Background()
	_, _, _, profiles := newTenantProfileHandlers(t, "tenant-a")
	held := NewTenantProfileService(profiles, "system", func(context.Context) (string, error) { return "tenant-a", nil })
	certPEM := newEKCertPEMForWebserviceTest(t)
	ekSerial, err := entities.EKSerialFromCertPEM(certPEM)
	require.NoError(t, err)
	rules := &entities.ProfileMatchRules{SerialPrefix: "NODE-"}
	for _, profile := range []*entities.DeviceProfile{
		{ID: 11, TenantID: "tenant-b", Name: "foreign-bound", EKSerial: ekSerial},
		{ID: 12, TenantID: "tenant-b", Name: "foreign-rules", MatchRules: rules},
		{ID: 13, TenantID: "tenant-a", Name: "own-rules", MatchRules: rules},
	} {
		require.NoError(t, profiles.Save(ctx, profile))
	}
	dev := &entities.Device{ID: 7, Serial: "NODE-7", EKCert: certPEM}

	found, err := held.FindProfileForDevice(ctx, dev)
	require.NoError(t, err)
	assert.Equal(t, uint64(13), found.ID)

	require.NoError(t, profiles.Save(ctx, &entities.DeviceProfile{ID: 14, TenantID: "tenant-a", Name: "own-bound", EKSerial: ekSerial}))
	found, err = held.FindProfileForDevice(ctx, dev)
	require.NoError(t, err)
	assert.Equal(t, uint64(14), found.ID, "the EK serial decides before the match rules")

	_, err = held.FindProfileForDevice(ctx, &entities.Device{ID: 8, Serial: "OTHER-8"})
	assert.Equal(t, devicepkg.ErrNoProfileForDevice{DeviceID: 8, Serial: "OTHER-8"}, err)
	_, err = held.FindProfileForDevice(ctx, nil)
	assert.Equal(t, devicepkg.ErrDeviceRequired{}, err)
}

func decodeProfileResponse(t *testing.T, rec *httptest.ResponseRecorder) ProfileFullResponse {
	t.Helper()
	var resp ProfileFullResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp), rec.Body.String())
	return resp
}

// TestProfileToResponse_CarriesTenant: the one response mapping carries the
// profile's tenant, and leaves the field out when the profile has none.
func TestProfileToResponse_CarriesTenant(t *testing.T) {
	raw, err := json.Marshal(profileToResponse(&entities.DeviceProfile{ID: 1, TenantID: "acme", Name: "p", Role: entities.DeviceRoleWorker}))
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"tenant_id":"acme"`)

	raw, err = json.Marshal(profileToResponse(&entities.DeviceProfile{ID: 2, Name: "q", Role: entities.DeviceRoleWorker}))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "tenant_id")
}

// TestTemplateHandler_CreateProfileFromTemplate_AnswersTheCallersTenant: the
// profile is stored in the caller's tenant and the answer says so, also when
// the overrides name another tenant.
func TestTemplateHandler_CreateProfileFromTemplate_AnswersTheCallersTenant(t *testing.T) {
	h, _, templates, profiles := newTenantProfileHandlers(t, "acme")
	require.NoError(t, templates.Save(context.Background(), &entities.DeviceTemplate{
		ID: 7300, TenantID: "acme", Name: "edge", Role: entities.DeviceRoleWorker,
	}))

	for name, body := range map[string]string{
		"no overrides":            "",
		"overrides":               `{"overrides":{"name":"edge-01"}}`,
		"overrides name a tenant": `{"overrides":{"name":"edge-02","tenant_id":"other"}}`,
		"the body names a tenant": `{"tenant_id":"other","overrides":{"name":"edge-03"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			rec := serveTemplateRoute(h.CreateProfileFromTemplate, http.MethodPost, "/t/{id}/create-profile", "/t/7300/create-profile", body)
			require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
			created := decodeProfileResponse(t, rec)
			assert.Equal(t, "acme", created.TenantID)

			stored, err := profiles.Get(context.Background(), created.ID.Uint64())
			require.NoError(t, err)
			assert.Equal(t, "acme", stored.TenantID)
		})
	}
}

// TestProfileRoutes_AnswerTheTenant: every other route that answers with a
// profile carries its tenant, and none of them lets a body change it.
func TestProfileRoutes_AnswerTheTenant(t *testing.T) {
	h, crud, _, profiles := newTenantProfileHandlers(t, "acme")
	require.NoError(t, profiles.Save(context.Background(), &entities.DeviceProfile{
		ID: 7400, TenantID: "acme", Name: "node", Role: entities.DeviceRoleWorker,
	}))

	const mac = "52:54:00:00:74:00"
	const byID = "/p/{id}"
	matching := `"match_rules":{"serial_prefix":"SN-74"}`
	// The order matters: assign binds the identity find-config and the MAC
	// lookup resolve, and unassign clears it.
	for _, tc := range []struct {
		name                          string
		handler                       http.HandlerFunc
		method, pattern, target, body string
	}{
		{"update", crud.UpdateProfile, http.MethodPut, byID, "/p/7400", `{"name":"node","role":"worker","tenant_id":"other",` + matching + `}`},
		{"get", crud.GetProfileByID, http.MethodGet, byID, "/p/7400", ""},
		{"find by serial", crud.FindProfileBySerial, http.MethodGet, "/p/serial/{serial}", "/p/serial/SN-7400", ""},
		{"match", crud.FindMatchingProfile, http.MethodPost, "/p/match", "/p/match", `{"serial":"SN-7400"}`},
		{"assign", h.AssignProfileToDevice, http.MethodPost, byID, "/p/7400", `{"ek_serial":"EK-7400","mac_address":"` + mac + `"}`},
		{"find config", h.FindConfigForDevice, http.MethodGet, "/find-config", "/find-config?ek_serial=EK-7400", ""},
		{"unassign", h.UnassignProfileFromDevice, http.MethodPost, byID, "/p/7400", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := serveTemplateRoute(tc.handler, tc.method, tc.pattern, tc.target, tc.body)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			got := decodeProfileResponse(t, rec)
			assert.Equal(t, uint64(7400), got.ID.Uint64())
			assert.Equal(t, "acme", got.TenantID)
		})
	}

	t.Run("list", func(t *testing.T) {
		rec := serveTemplateRoute(crud.ListProfiles, http.MethodGet, "/p", "/p", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var list ProfileListResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
		require.Len(t, list.Profiles, 1)
		assert.Equal(t, "acme", list.Profiles[0].TenantID)
	})
}

// TestCRUDHandler_CreateProfile_IgnoresARequestedTenant: a create body cannot
// put a profile in the tenant it names.
func TestCRUDHandler_CreateProfile_IgnoresARequestedTenant(t *testing.T) {
	_, crud, _, profiles := newTenantProfileHandlers(t, "acme")
	rec := serveTemplateRoute(crud.CreateProfile, http.MethodPost, "/p", "/p", `{"id":7500,"name":"node","role":"worker","tenant_id":"other"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.NotEqual(t, "other", decodeProfileResponse(t, rec).TenantID)

	stored, err := profiles.Get(context.Background(), 7500)
	require.NoError(t, err)
	assert.NotEqual(t, "other", stored.TenantID)
}
