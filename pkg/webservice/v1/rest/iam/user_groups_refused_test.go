package iam

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// TestUserRoutesRefuseGroups: a user request that names a group answers 501
// before IAM is asked. The mock has no user functions set, so a request that
// reached it could not answer 501.
func TestUserRoutesRefuseGroups(t *testing.T) {
	h := NewIAMHandlers(logging.DefaultLogger(), &mockIAMClient{}, &mockPEPClient{}, response.NewResponseWriter(logging.DefaultLogger(), nil))
	router := mux.NewRouter()
	router.HandleFunc("/tenants/{tenant}/users", h.CreateUser).Methods(http.MethodPost)
	router.HandleFunc("/tenants/{tenant}/users", h.ListUsers).Methods(http.MethodGet)
	router.HandleFunc("/tenants/{tenant}/users/{id}", h.UpdateUser).Methods(http.MethodPut)

	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/tenants/acme/users", `{"email":"alice@acme.test","groups":["ops"]}`},
		{http.MethodPut, "/tenants/acme/users/alice", `{"name":"Alice","groups":["ops"]}`},
		{http.MethodGet, "/tenants/acme/users?group=ops", ""},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusNotImplemented, rec.Code, "%s %s: %s", tc.method, tc.path, rec.Body.String())
		assert.Contains(t, rec.Body.String(), ErrGroupsNotSupported.Error(), "%s %s", tc.method, tc.path)
	}
}
