package device

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// sessionTestPEP allows device:write in the tenant allow.
type sessionTestPEP struct {
	allow string
	err   error
}

func (p sessionTestPEP) Check(_ context.Context, req *iamsdk.CheckRequest) (*iamsdk.CheckResponse, error) {
	if p.err != nil {
		return nil, p.err
	}
	return &iamsdk.CheckResponse{Allowed: req.Subject.ID == "user-1" && req.TenantID == p.allow &&
		req.Resource == "device" && req.Action == "write"}, nil
}

// TestTemplateHandler_CreateProfileFromTemplate_CallerTenant verifies the REST
// answers to a caller of another tenant, and that no reply holds the BMC
// password while the stored profile keeps it. The REST body names no
// destination tenant, and the REST reply carries no BMC settings.
func TestTemplateHandler_CreateProfileFromTemplate_CallerTenant(t *testing.T) {
	const (
		own      = "tenant-a"
		other    = "tenant-b"
		system   = "tenant-system"
		password = "bmc-test-value"
	)
	tests := map[string]struct {
		caller         string
		templateTenant string
		pep            permissionDecider
		want           int
	}{
		"own template":                    {own, own, nil, http.StatusCreated},
		"another tenant's template":       {own, other, sessionTestPEP{allow: other}, http.StatusNotFound},
		"system tenant":                   {system, own, sessionTestPEP{allow: own}, http.StatusCreated},
		"system tenant, no permission":    {system, own, sessionTestPEP{allow: other}, http.StatusNotFound},
		"system tenant, check fails":      {system, own, sessionTestPEP{err: errors.New("user not found")}, http.StatusServiceUnavailable},
		"system tenant, nothing to check": {system, own, nil, http.StatusServiceUnavailable},
		"token without a tenant":          {"", "", sessionTestPEP{}, http.StatusNotFound},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h, templates, profiles := newServiceTemplateHandler(t)
			WithTemplateCaller(SessionTemplateCaller(system, tt.pep))(h)
			ctx := context.Background()
			require.NoError(t, templates.Save(ctx, &entities.DeviceTemplate{
				ID: 7301, TenantID: tt.templateTenant, Name: "bare-metal", Role: entities.DeviceRoleWorker,
				BMC: &entities.BMCConfig{
					Address: "bmc.example.com", Port: 443, Username: "operator", Password: password,
					Protocol: entities.BMCProtocolRedfish,
				},
			}))

			req := httptest.NewRequest(http.MethodPost, "/t/7301/create-profile",
				strings.NewReader(`{"overrides":{"name":"node-01"}}`))
			req = req.WithContext(webiam.SetAuthorizedContext(req.Context(),
				&platformtoken.AuthorizedContext{Subject: "user-1", TenantID: tt.caller}))
			router := mux.NewRouter()
			router.HandleFunc("/t/{id}/create-profile", h.CreateProfileFromTemplate)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			require.Equal(t, tt.want, rec.Code, rec.Body.String())
			assert.NotContains(t, rec.Body.String(), password)
			count, err := profiles.Count(ctx)
			require.NoError(t, err)
			if tt.want != http.StatusCreated {
				assert.Zero(t, count, "a refused create stores nothing")
				return
			}
			assert.Equal(t, 1, count)

			var reply struct {
				ID string `json:"id"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &reply), rec.Body.String())
			id, err := strconv.ParseUint(reply.ID, 10, 64)
			require.NoError(t, err, rec.Body.String())
			stored, err := profiles.Get(ctx, id)
			require.NoError(t, err)
			require.NotNil(t, stored.BMC)
			assert.Equal(t, password, stored.BMC.Password)
		})
	}
}

// TestTemplateHandler_CreateProfileFromTemplate_NoCaller verifies a request
// that carries no token and no session, and a handler with no resolver, use no
// template and store nothing.
func TestTemplateHandler_CreateProfileFromTemplate_NoCaller(t *testing.T) {
	resolvers := map[string]device.TenantAuthorizer{
		"no token or session":                   SessionTemplateCaller("tenant-system", sessionTestPEP{allow: "tenant-a"}),
		"no token, session or operating tenant": SessionTemplateCaller("", nil),
		"no resolver":                           nil,
	}
	for name, resolver := range resolvers {
		t.Run(name, func(t *testing.T) {
			h, templates, profiles := newServiceTemplateHandler(t)
			h.caller = resolver
			ctx := context.Background()
			require.NoError(t, templates.Save(ctx, &entities.DeviceTemplate{
				ID: 7302, TenantID: "tenant-a", Name: "bare-metal", Role: entities.DeviceRoleWorker,
			}))

			rec := serveTemplateRoute(h.CreateProfileFromTemplate, http.MethodPost,
				"/t/{id}/create-profile", "/t/7302/create-profile", `{}`)

			assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
			count, err := profiles.Count(ctx)
			require.NoError(t, err)
			assert.Zero(t, count, "a refused create stores nothing")
		})
	}
}

// TestTemplateHandler_CreateProfileFromTemplate_BMCOverride verifies BMC
// settings in the overrides are refused by name and store nothing, and that a
// null takes the template's.
func TestTemplateHandler_CreateProfileFromTemplate_BMCOverride(t *testing.T) {
	for name, tt := range map[string]struct {
		bmc  string
		want int
	}{
		"settings": {`{"address":"other.example.com"}`, http.StatusBadRequest},
		"null":     {`null`, http.StatusCreated},
	} {
		t.Run(name, func(t *testing.T) {
			h, templates, profiles := newServiceTemplateHandler(t)
			h.caller = func(context.Context, string) error { return nil }
			ctx := context.Background()
			require.NoError(t, templates.Save(ctx, &entities.DeviceTemplate{
				ID: 7303, TenantID: "tenant-a", Name: "bare-metal", Role: entities.DeviceRoleWorker,
				BMC: &entities.BMCConfig{Address: "bmc.example.com", Protocol: entities.BMCProtocolRedfish},
			}))

			rec := serveTemplateRoute(h.CreateProfileFromTemplate, http.MethodPost,
				"/t/{id}/create-profile", "/t/7303/create-profile", `{"overrides":{"name":"node-01","bmc":`+tt.bmc+`}}`)
			require.Equal(t, tt.want, rec.Code, rec.Body.String())
			count, err := profiles.Count(ctx)
			require.NoError(t, err)
			if tt.want == http.StatusBadRequest {
				assert.Contains(t, rec.Body.String(), "overrides.bmc")
				assert.Zero(t, count, "a refused create stores nothing")
				return
			}
			var created ProfileFullResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
			stored, err := profiles.Get(ctx, created.ID.Uint64())
			require.NoError(t, err)
			require.NotNil(t, stored.BMC)
			assert.Equal(t, "bmc.example.com", stored.BMC.Address)
		})
	}
}

// TestTemplateHandler_CreateTemplate_CallerTenant verifies a template created
// without a tenant belongs to the caller's, and that naming another tenant is
// refused.
func TestTemplateHandler_CreateTemplate_CallerTenant(t *testing.T) {
	for name, tt := range map[string]struct{ body, want string }{
		"no tenant":    {`{"name":"edge","role":"worker"}`, "tenant-a"},
		"own tenant":   {`{"name":"edge","role":"worker","tenant_id":"tenant-a"}`, "tenant-a"},
		"named tenant": {`{"name":"edge","role":"worker","tenant_id":"tenant-b"}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h, templates, _ := newServiceTemplateHandler(t)
			WithTemplateCaller(SessionTemplateCaller("tenant-system", sessionTestPEP{allow: "tenant-b"}))(h)
			req := httptest.NewRequest(http.MethodPost, "/t", strings.NewReader(tt.body))
			req = req.WithContext(webiam.SetAuthorizedContext(req.Context(),
				&platformtoken.AuthorizedContext{Subject: "user-1", TenantID: "tenant-a"}))
			rec := httptest.NewRecorder()
			h.CreateTemplate(rec, req)
			if tt.want == "" {
				require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
				count, err := templates.Count(context.Background())
				require.NoError(t, err)
				assert.Zero(t, count, "a refused create stores nothing")
				return
			}
			require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

			var created TemplateResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
			assert.Equal(t, tt.want, created.TenantID)
			stored, err := templates.Get(context.Background(), created.ID.Uint64())
			require.NoError(t, err)
			assert.Equal(t, tt.want, stored.TenantID)
		})
	}
}

// TestHandleServiceErr_ForeignTenantIs403 verifies a refused destination
// tenant is a permission error, not a server fault.
func TestHandleServiceErr_ForeignTenantIs403(t *testing.T) {
	rec := httptest.NewRecorder()
	handleServiceErr(response.NewResponseWriter(logging.DefaultLogger(), nil), rec,
		httptest.NewRequest(http.MethodPost, "/", nil), tenant.ErrTenantForbidden{Requested: "tenant-b"})
	assert.Equal(t, http.StatusForbidden, rec.Code)
}
