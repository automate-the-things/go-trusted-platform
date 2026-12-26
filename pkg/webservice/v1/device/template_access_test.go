package device

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
)

const (
	accessTestTenant      = "tenant-a"
	accessTestOtherTenant = "tenant-b"
	accessTestSystem      = "tenant-system"
	accessTestPassword    = "bmc-test-value"
	accessTestTemplateID  = uint64(7303)
)

// accessTestCall is one REST request on the template accessTestTemplateID.
type accessTestCall struct {
	method, target, body string
}

var accessTestCalls = map[string]accessTestCall{
	"get":            {http.MethodGet, "/t/7303", ""},
	"list":           {http.MethodGet, "/t", ""},
	"find":           {http.MethodGet, "/t/name/bare-metal?tenant_id=" + accessTestTenant, ""},
	"update":         {http.MethodPut, "/t/7303", `{"name":"renamed","role":"worker"}`},
	"move":           {http.MethodPut, "/t/7303", `{"name":"renamed","role":"worker","tenant_id":"` + accessTestOtherTenant + `"}`},
	"delete":         {http.MethodDelete, "/t/7303", ""},
	"create profile": {http.MethodPost, "/t/7303/create-profile", `{"overrides":{"name":"node-01"}}`},
}

// serve runs the call against h as user-1 of callerTenant.
func (c accessTestCall) serve(h *TemplateHandler, callerTenant string) *httptest.ResponseRecorder {
	router := mux.NewRouter()
	router.HandleFunc("/t", h.ListTemplates).Methods(http.MethodGet)
	router.HandleFunc("/t/name/{name}", h.FindTemplateByName).Methods(http.MethodGet)
	router.HandleFunc("/t/{id}", h.GetTemplate).Methods(http.MethodGet)
	router.HandleFunc("/t/{id}", h.UpdateTemplate).Methods(http.MethodPut)
	router.HandleFunc("/t/{id}", h.DeleteTemplate).Methods(http.MethodDelete)
	router.HandleFunc("/t/{id}/create-profile", h.CreateProfileFromTemplate).Methods(http.MethodPost)
	req := httptest.NewRequest(c.method, c.target, strings.NewReader(c.body))
	req = req.WithContext(webiam.SetAuthorizedContext(req.Context(),
		&platformtoken.AuthorizedContext{Subject: "user-1", TenantID: callerTenant}))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// tenantsTestPEP allows a check in each of its tenants.
type tenantsTestPEP []string

func (p tenantsTestPEP) Check(_ context.Context, req *iamsdk.CheckRequest) (*iamsdk.CheckResponse, error) {
	for _, tenantID := range p {
		if tenantID == req.TenantID {
			return &iamsdk.CheckResponse{Allowed: true}, nil
		}
	}
	return &iamsdk.CheckResponse{}, nil
}

// TestTemplateHandler_CallerTenant verifies REST serves a stored template to
// its own tenant and to a permitted system tenant only, moves it only for a
// caller of both tenants, and sends no BMC password.
func TestTemplateHandler_CallerTenant(t *testing.T) {
	callers := map[string]struct {
		tenant string
		pep    tenantsTestPEP
		admit  bool
		move   int
	}{
		"own tenant":                   {accessTestTenant, nil, true, http.StatusForbidden},
		"another tenant":               {accessTestOtherTenant, nil, false, http.StatusNotFound},
		"system tenant":                {accessTestSystem, tenantsTestPEP{accessTestTenant, accessTestOtherTenant}, true, http.StatusOK},
		"system tenant, no permission": {accessTestSystem, nil, false, http.StatusNotFound},
		"system tenant, no permission in the new tenant": {accessTestSystem, tenantsTestPEP{accessTestTenant}, true, http.StatusForbidden},
	}
	admitted := map[string]int{"delete": http.StatusNoContent, "create profile": http.StatusCreated}
	for callerName, caller := range callers {
		for callName, call := range accessTestCalls {
			t.Run(callerName+"/"+callName, func(t *testing.T) {
				ctx := context.Background()
				h, templates, _ := newServiceTemplateHandler(t)
				WithTemplateCaller(SessionTemplateCaller(accessTestSystem, caller.pep))(h)
				require.NoError(t, templates.Save(ctx, &entities.DeviceTemplate{
					ID: accessTestTemplateID, TenantID: accessTestTenant, Name: "bare-metal", Role: entities.DeviceRoleWorker,
					BMC: &entities.BMCConfig{Address: "bmc.example.com", Port: 443, Username: "operator",
						Password: accessTestPassword, Protocol: entities.BMCProtocolRedfish},
				}))

				rec := call.serve(h, caller.tenant)
				assert.NotContains(t, rec.Body.String(), accessTestPassword)
				want := http.StatusOK
				switch {
				case callName == "move":
					want = caller.move
				case callName == "list":
					// Another tenant's template is left out of the list.
					assert.Equal(t, caller.admit, strings.Contains(rec.Body.String(), "bare-metal"), rec.Body.String())
				case !caller.admit:
					want = http.StatusNotFound
				case admitted[callName] != 0:
					want = admitted[callName]
				}
				require.Equal(t, want, rec.Code, rec.Body.String())

				stored, err := templates.Get(ctx, accessTestTemplateID)
				if callName == "delete" && caller.admit {
					require.Error(t, err)
					return
				}
				require.NoError(t, err)
				wantName, wantTenant := "bare-metal", accessTestTenant
				if want == http.StatusOK && call.method == http.MethodPut {
					wantName = "renamed"
					if callName == "move" {
						wantTenant = accessTestOtherTenant
					}
				}
				assert.Equal(t, wantName, stored.Name)
				assert.Equal(t, wantTenant, stored.TenantID)
			})
		}
	}
}

// errTemplateStore is what a template store that cannot answer says.
var errTemplateStore = errors.New("store node 7 is unreachable")

// unavailableTemplates is a template service whose store cannot answer.
type unavailableTemplates struct{ device.DeviceTemplateService }

func (unavailableTemplates) Get(context.Context, uint64) (*entities.DeviceTemplate, error) {
	return nil, errTemplateStore
}

func (unavailableTemplates) Page(context.Context, datastore.PageQuery) (datastore.PageResult[*entities.DeviceTemplate], error) {
	return datastore.PageResult[*entities.DeviceTemplate]{}, errTemplateStore
}

func (unavailableTemplates) FindByName(context.Context, string, string) (*entities.DeviceTemplate, error) {
	return nil, errTemplateStore
}

// TestTemplateHandler_StoreErrorText verifies a store that cannot answer is a
// server error whose text the reply leaves out.
func TestTemplateHandler_StoreErrorText(t *testing.T) {
	for name, call := range accessTestCalls {
		t.Run(name, func(t *testing.T) {
			h, _, _ := newServiceTemplateHandler(t)
			h.templateService = unavailableTemplates{}
			rec := call.serve(h, accessTestTenant)
			assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			assert.NotContains(t, rec.Body.String(), errTemplateStore.Error())
		})
	}
}

// deadlinePEP records the deadline of a check and allows it.
type deadlinePEP struct{ deadline *time.Time }

func (p deadlinePEP) Check(ctx context.Context, _ *iamsdk.CheckRequest) (*iamsdk.CheckResponse, error) {
	*p.deadline, _ = ctx.Deadline()
	return &iamsdk.CheckResponse{Allowed: true}, nil
}

// TestSessionTemplateCaller_CheckHasADeadline verifies a decision point that
// does not answer cannot hold a request that has no deadline of its own.
func TestSessionTemplateCaller_CheckHasADeadline(t *testing.T) {
	ctx := webiam.SetAuthorizedContext(context.Background(),
		&platformtoken.AuthorizedContext{Subject: "user-1", TenantID: accessTestSystem})
	var deadline time.Time
	require.NoError(t, SessionTemplateCaller(accessTestSystem, deadlinePEP{&deadline})(ctx, accessTestTenant))
	require.False(t, deadline.IsZero(), "the check had no deadline")
	assert.WithinDuration(t, time.Now().Add(tenantCheckTimeout), deadline, 5*time.Second)
}
