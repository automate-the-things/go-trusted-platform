package device

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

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
		want           int
	}{
		"own template":              {own, own, http.StatusCreated},
		"another tenant's template": {own, other, http.StatusNotFound},
		"system tenant":             {system, own, http.StatusCreated},
		"token without a tenant":    {"", "", http.StatusNotFound},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			h, templates, profiles := newServiceTemplateHandler(t)
			WithTemplateCaller(SessionTemplateCaller(system))(h)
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
				&platformtoken.AuthorizedContext{TenantID: tt.caller}))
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
	resolvers := map[string]func(context.Context) device.TemplateCaller{
		"no token or session":                   SessionTemplateCaller("tenant-system"),
		"no token, session or operating tenant": SessionTemplateCaller(""),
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

// TestHandleServiceErr_ForeignTenantIs403 verifies a refused destination
// tenant is a permission error, not a server fault.
func TestHandleServiceErr_ForeignTenantIs403(t *testing.T) {
	rec := httptest.NewRecorder()
	handleServiceErr(response.NewResponseWriter(logging.DefaultLogger(), nil), rec,
		httptest.NewRequest(http.MethodPost, "/", nil), tenant.ErrTenantForbidden{Requested: "tenant-b"})
	assert.Equal(t, http.StatusForbidden, rec.Code)
}
