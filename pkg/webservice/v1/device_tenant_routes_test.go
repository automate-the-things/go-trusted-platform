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

package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	devicepkg "github.com/jeremyhahn/go-trusted-platform/pkg/device"
	deviceentities "github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/jwt"
)

const (
	routeTenantA     = "tenant-a"
	routeTenantB     = "tenant-b"
	seederTemplates  = "/api/v1/platform/devices/templates"
	profileRoutes    = "/api/v1/device/profiles"
	storedTemplates  = "DeviceTemplate"
	storedProfiles   = "DeviceProfile"
	missingProfileID = uint64(990099)
)

// deviceRoutesFixture is the v1 router over real device services, whose
// stored rows a test reads and writes directly.
type deviceRoutesFixture struct {
	rows      *quicbaas.MockStorage
	templates *devicepkg.TemplateService
	profiles  *devicepkg.ProfileService
}

func newDeviceRoutesFixture(t *testing.T) *deviceRoutesFixture {
	t.Helper()
	rows := quicbaas.NewMockStorage()
	require.NoError(t, rows.Start(context.Background()))
	ds := devicepkg.NewDatastore(rows, testLogger())
	templates, err := devicepkg.NewTemplateService(ds)
	require.NoError(t, err)
	profiles, err := devicepkg.NewProfileService(ds)
	require.NoError(t, err)
	return &deviceRoutesFixture{rows: rows, templates: templates, profiles: profiles}
}

// as returns the router as a caller with auth sees it.
func (f *deviceRoutesFixture) as(t *testing.T, auth jwt.TokenHandler) *mux.Router {
	t.Helper()
	return newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler:          auth,
		deviceTemplateService: f.templates,
		deviceProfileService:  f.profiles,
	})
}

// admin returns the router as the administrator of a tenant sees it.
func (f *deviceRoutesFixture) admin(t *testing.T, tenantID string) *mux.Router {
	t.Helper()
	return f.as(t, &allScopesSessionAuth{sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: tenantID}})
}

// stored copies the rows of one entity type.
func (f *deviceRoutesFixture) stored(entityType string) map[uint64]string {
	rows := make(map[uint64]string)
	for id, data := range f.rows.GetAllData(entityType) {
		rows[id] = string(data)
	}
	return rows
}

func (f *deviceRoutesFixture) saveProfile(t *testing.T, id uint64, tenantID string) {
	t.Helper()
	require.NoError(t, f.profiles.Save(context.Background(), &deviceentities.DeviceProfile{
		ID: id, TenantID: tenantID, Name: "of-" + tenantID, Role: deviceentities.DeviceRoleWorker,
		MatchRules: &deviceentities.ProfileMatchRules{SerialPrefix: "SN-" + strconv.FormatUint(id, 10)},
	}))
}

func send(router *mux.Router, method, target, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(method, target, strings.NewReader(body)))
	return rec
}

// payloadOf decodes the payload of an answer into T.
func payloadOf[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var envelope struct {
		Payload T `json:"payload"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &envelope), rec.Body.String())
	return envelope.Payload
}

func roleTemplateBody(domain string) string {
	return `{"role":"worker","template":{"domain":"` + domain + `"}}`
}

// The seeder's two routes answer an administrator only, and a refused request
// stores nothing.
func TestSeederTemplateRoutes_AnswerAnAdministratorOnly(t *testing.T) {
	fixture := newDeviceRoutesFixture(t)
	require.Equal(t, http.StatusCreated,
		send(fixture.admin(t, "system"), http.MethodPost, seederTemplates, roleTemplateBody("system.example.com")).Code)
	template := strconv.FormatUint(util.NewID([]byte("worker")), 10)
	before := fixture.stored(storedTemplates)
	require.Len(t, before, 1)

	for name, tc := range map[string]struct {
		auth jwt.TokenHandler
		want int
	}{
		"no token":              {&anonymousAuth{}, http.StatusUnauthorized},
		"no administrator role": {&allScopesSessionAuth{sessionAuth{roles: []string{"user"}, tenantID: "system"}}, http.StatusForbidden},
		"device:read only":      {&scopedSessionAuth{sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"}, []string{"device:read"}}, http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			router := fixture.as(t, tc.auth)
			assert.Equal(t, tc.want, send(router, http.MethodPost, seederTemplates, roleTemplateBody("other.example.com")).Code)
			assert.Equal(t, tc.want, send(router, http.MethodPost, seederTemplates+"/"+template+"/create-profile",
				`{"hostname":"node-01","role":"worker"}`).Code)
			assert.Equal(t, before, fixture.stored(storedTemplates))
			assert.Empty(t, fixture.stored(storedProfiles))
		})
	}
}

// On the seeder's routes a caller neither replaces nor uses a template of
// another tenant, and does not write over another tenant's profile.
func TestSeederTemplateRoutes_StayInTheCallersTenant(t *testing.T) {
	fixture := newDeviceRoutesFixture(t)
	ofA, ofB := fixture.admin(t, routeTenantA), fixture.admin(t, routeTenantB)
	roleTemplate := util.NewID([]byte("worker"))
	createProfile := seederTemplates + "/" + strconv.FormatUint(roleTemplate, 10) + "/create-profile"
	const node = `{"hostname":"node-01","role":"worker"}`

	require.Equal(t, http.StatusCreated, send(ofA, http.MethodPost, seederTemplates, roleTemplateBody("a.example.com")).Code)
	templateOfA := fixture.stored(storedTemplates)[roleTemplate]
	require.Contains(t, templateOfA, routeTenantA)

	refused := send(ofB, http.MethodPost, createProfile, node)
	assert.Equal(t, http.StatusNotFound, refused.Code, refused.Body.String())
	assert.Empty(t, fixture.stored(storedProfiles))

	uploaded := send(ofB, http.MethodPost, seederTemplates, roleTemplateBody("b.example.com"))
	require.Equal(t, http.StatusCreated, uploaded.Code, uploaded.Body.String())
	assert.Equal(t, templateOfA, fixture.stored(storedTemplates)[roleTemplate], "another tenant's template was replaced")
	assert.Len(t, fixture.stored(storedTemplates), 2)

	created := send(ofA, http.MethodPost, createProfile, node)
	require.Equal(t, http.StatusCreated, created.Code, created.Body.String())
	profilesOfA := fixture.stored(storedProfiles)
	require.Len(t, profilesOfA, 1)

	// The route derives the profile's ID from the hostname.
	taken := send(ofB, http.MethodPost, createProfile, node)
	assert.Equal(t, http.StatusConflict, taken.Code, taken.Body.String())
	assert.Equal(t, profilesOfA, fixture.stored(storedProfiles))
	again := send(ofA, http.MethodPost, createProfile, node)
	assert.Equal(t, http.StatusCreated, again.Code, again.Body.String())
}

// Another tenant's profile is answered as one that is not stored, and stays
// as it is.
func TestDeviceProfileRoutes_ForeignProfileIsAnsweredAsMissing(t *testing.T) {
	fixture := newDeviceRoutesFixture(t)
	const own, foreign = uint64(81), uint64(82)
	fixture.saveProfile(t, own, routeTenantA)
	fixture.saveProfile(t, foreign, routeTenantB)
	before := fixture.stored(storedProfiles)
	router := fixture.admin(t, routeTenantA)

	for name, tc := range map[string]struct{ method, path, body string }{
		"get":      {http.MethodGet, "/%d", ""},
		"update":   {http.MethodPut, "/%d", `{"name":"written","role":"worker"}`},
		"delete":   {http.MethodDelete, "/%d", ""},
		"assign":   {http.MethodPost, "/%d/assign", `{"ek_serial":"EK-1","mac_address":"52:54:00:00:00:01"}`},
		"unassign": {http.MethodPost, "/%d/unassign", ""},
		"serial":   {http.MethodGet, "/serial/SN-%d", ""},
	} {
		t.Run(name, func(t *testing.T) {
			answer := func(id uint64) (int, string) {
				rec := send(router, tc.method, profileRoutes+fmt.Sprintf(tc.path, id), tc.body)
				return rec.Code, strings.ReplaceAll(rec.Body.String(), strconv.FormatUint(id, 10), "ID")
			}
			missingCode, missingBody := answer(missingProfileID)
			require.Equal(t, http.StatusNotFound, missingCode, missingBody)
			code, body := answer(foreign)
			assert.Equal(t, missingCode, code)
			assert.Equal(t, missingBody, body)
			assert.Equal(t, before, fixture.stored(storedProfiles))
		})
	}

	target := profileRoutes + "/" + strconv.FormatUint(own, 10)
	assert.Equal(t, http.StatusOK, send(router, http.MethodGet, target, "").Code)
	assert.Equal(t, http.StatusOK, send(router, http.MethodPut, target, `{"name":"written","role":"worker"}`).Code)
	assert.Equal(t, http.StatusNoContent, send(router, http.MethodDelete, target, "").Code)
	delete(before, own)
	assert.Equal(t, before, fixture.stored(storedProfiles))
}

// An assign request may repeat the profile's ID in its body, as a JSON string
// or number like every other ID. The path names the profile.
func TestDeviceProfileRoutes_AssignTakesAnIDInEitherForm(t *testing.T) {
	fixture := newDeviceRoutesFixture(t)
	const id = uint64(9007199254740993)
	fixture.saveProfile(t, id, routeTenantA)
	router := fixture.admin(t, routeTenantA)
	target := profileRoutes + "/" + strconv.FormatUint(id, 10)

	for name, profileID := range map[string]string{
		"string":   `"profile_id":"9007199254740993",`,
		"number":   `"profile_id":9007199254740993,`,
		"left out": "",
	} {
		t.Run(name, func(t *testing.T) {
			serial := "EK-" + strings.ReplaceAll(name, " ", "-")
			rec := send(router, http.MethodPost, target+"/assign",
				`{"tenant_id":"`+routeTenantA+`",`+profileID+`"ek_serial":"`+serial+`"}`)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			read := send(router, http.MethodGet, target, "")
			require.Equal(t, http.StatusOK, read.Code, read.Body.String())
			profile := payloadOf[struct {
				ID       string `json:"id"`
				EKSerial string `json:"ek_serial"`
				Assigned bool   `json:"assigned"`
			}](t, read)
			assert.Equal(t, strconv.FormatUint(id, 10), profile.ID)
			assert.Equal(t, serial, profile.EKSerial)
			assert.True(t, profile.Assigned)
		})
	}
	malformed := send(router, http.MethodPost, target+"/assign", `{"profile_id":"seven","ek_serial":"EK-1"}`)
	assert.Equal(t, http.StatusBadRequest, malformed.Code, malformed.Body.String())
}

// The pages and the count of the profiles carry the caller's own only, also
// beside damaged records of others.
func TestDeviceProfileRoutes_PagesAndCountHoldOwnProfilesOnly(t *testing.T) {
	fixture := newDeviceRoutesFixture(t)
	for id := uint64(101); id <= 109; id++ {
		tenantID := routeTenantA
		if id%2 == 0 {
			tenantID = routeTenantB
		}
		fixture.saveProfile(t, id, tenantID)
	}
	fixture.rows.SetData(storedProfiles, 100, []byte(`{"id":100,"tenant_id":"`+routeTenantB+`","name":7}`))
	fixture.rows.SetData(storedProfiles, 110, []byte("not a record"))
	router := fixture.admin(t, routeTenantA)

	var listed []uint64
	for page := 1; page <= 3; page++ {
		rec := send(router, http.MethodGet, profileRoutes+"?page_size=2&page="+strconv.Itoa(page), "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		list := payloadOf[struct {
			Profiles []struct {
				ID       json.Number `json:"id"`
				TenantID string      `json:"tenant_id"`
			} `json:"profiles"`
			Pagination struct {
				Total   int  `json:"total"`
				HasMore bool `json:"has_more"`
			} `json:"pagination"`
		}](t, rec)
		assert.Equal(t, 5, list.Pagination.Total)
		assert.Equal(t, page < 3, list.Pagination.HasMore, "page %d", page)
		for _, profile := range list.Profiles {
			id, err := strconv.ParseUint(profile.ID.String(), 10, 64)
			require.NoError(t, err)
			listed = append(listed, id)
			assert.Equal(t, routeTenantA, profile.TenantID)
		}
	}
	assert.ElementsMatch(t, []uint64{101, 103, 105, 107, 109}, listed)

	rec := send(router, http.MethodGet, profileRoutes+"/count", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, 5, payloadOf[struct {
		Count int `json:"count"`
	}](t, rec).Count)
}

// A profile the store does not return, or that does not decode, is a fault of
// the platform and not a missing profile.
func TestDeviceProfileRoutes_FailedReadIsAFault(t *testing.T) {
	fixture := newDeviceRoutesFixture(t)
	const sound, damaged = uint64(91), uint64(92)
	fixture.saveProfile(t, sound, routeTenantA)
	fixture.rows.SetData(storedProfiles, damaged, []byte(`{"id":92,"tenant_id":"`+routeTenantA+`","name":7}`))
	before := fixture.stored(storedProfiles)
	router := fixture.admin(t, routeTenantA)

	requireFaults := func(id uint64) {
		t.Helper()
		target := profileRoutes + "/" + strconv.FormatUint(id, 10)
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
			rec := send(router, method, target, `{"name":"written","role":"worker"}`)
			assert.Equal(t, http.StatusInternalServerError, rec.Code, "%s: %s", method, rec.Body.String())
		}
		assert.Equal(t, before, fixture.stored(storedProfiles))
	}
	requireFaults(damaged)
	fixture.rows.GetError = errors.New("store does not answer")
	requireFaults(sound)
}
