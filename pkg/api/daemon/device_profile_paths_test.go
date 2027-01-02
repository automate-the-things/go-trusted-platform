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

package daemon

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

const facadeProfilesPath = "/api/v1/platform/devices/profiles"

// Both profile paths of the daemon's REST listener answer a caller with the
// profiles of its own tenant only, whichever path stored them.
func TestDeviceREST_BothProfilePathsStayInTheCallersTenant(t *testing.T) {
	store := newRowsStore(t)
	svcs := store.services(t)
	s := &RESTServer{router: mux.NewRouter(), logger: slog.Default()}
	require.NoError(t, mountRESTDevicePaths(s, svcs))

	// The reply to a created profile names the tenant that holds it.
	created := map[string]string{}
	for token, tenantID := range map[string]string{"system": iamRESTSystemTenant, "tenant": iamRESTTenantA} {
		templateID := createdRecordID(t, sendDeviceRequest(s, token, http.MethodPost, seederTemplatesPath, seederTemplateUpload))
		reply := sendDeviceRequest(s, token, http.MethodPost, seederTemplatesPath+"/"+templateID+"/create-profile",
			`{"hostname":"node-of-`+token+`","role":"iot"}`)
		created[token] = createdRecordID(t, reply)
		var envelope struct {
			Payload struct {
				TenantID string `json:"tenant_id"`
			} `json:"payload"`
		}
		require.NoError(t, json.Unmarshal(reply.Body.Bytes(), &envelope))
		assert.Equal(t, tenantID, envelope.Payload.TenantID)
	}

	for token, other := range map[string]string{"system": "tenant", "tenant": "system"} {
		for _, path := range []string{deviceProfilesPath, facadeProfilesPath} {
			t.Run(token+" "+path, func(t *testing.T) {
				before := store.rows.GetAllData(storedProfiles)
				own := sendDeviceRequest(s, token, http.MethodGet, path+"/"+created[token], "")
				assert.Equal(t, http.StatusOK, own.Code, own.Body.String())
				listed := sendDeviceRequest(s, token, http.MethodGet, path, "")
				require.Equal(t, http.StatusOK, listed.Code, listed.Body.String())
				assert.Contains(t, listed.Body.String(), "node-of-"+token)
				assert.NotContains(t, listed.Body.String(), "node-of-"+other)
				for method, body := range map[string]string{
					http.MethodGet: "", http.MethodPut: `{"name":"written","role":"iot"}`, http.MethodDelete: "",
				} {
					refused := sendDeviceRequest(s, token, method, path+"/"+created[other], body)
					assert.Equal(t, http.StatusNotFound, refused.Code, "%s: %s", method, refused.Body.String())
				}
				assert.Equal(t, before, store.rows.GetAllData(storedProfiles))
			})
		}
	}

	// The facade derives a profile's ID from its name, so the second tenant
	// picks the ID of the first.
	const shared = `{"name":"shared","role":"iot"}`
	require.Equal(t, http.StatusCreated, sendDeviceRequest(s, "system", http.MethodPost, facadeProfilesPath, shared).Code)
	before := store.rows.GetAllData(storedProfiles)
	taken := sendDeviceRequest(s, "tenant", http.MethodPost, facadeProfilesPath, shared)
	assert.Equal(t, http.StatusConflict, taken.Code, taken.Body.String())
	assert.Equal(t, before, store.rows.GetAllData(storedProfiles))
}

// mountRESTDevicePaths mounts the device router and the device facade over one
// profile service, in the order mountRESTCoreRoutes does.
func mountRESTDevicePaths(s *RESTServer, svcs realTemplateServices) error {
	callers := iamRESTTokens{}
	for token, caller := range deviceRecordCallers {
		caller.Scopes = []string{"device:read", "device:write", "device:delete"}
		callers[token] = caller
	}
	guard := restapi.NewScopeGuard(callers, nil, nil)
	if err := s.SetDeviceRouterHandlers(logging.DefaultLogger(), routeTableDeviceService{}, svcs.profiles,
		svcs.templates, nil, guard, iamRESTSystemTenant); err != nil {
		return err
	}
	return s.SetDeviceHandlers(routeTableDevices{}, svcs.profiles, nil, guard, iamRESTSystemTenant)
}
