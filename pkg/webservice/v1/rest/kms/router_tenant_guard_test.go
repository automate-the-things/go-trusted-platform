package kms

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// admitAll stands in for the system-tenant session guard in tests that
// drive the handlers, not the guard.
func admitAll(next http.Handler) http.Handler { return next }

// TestKMSRouter_GuardRunsBeforeEveryRoute: the router puts its system-tenant
// guard in front of every KMS route (#2849 Codex P0), so a refused session
// never reaches the daemon's KMS clients, and without a guard every route is
// refused (fail closed).
func TestKMSRouter_GuardRunsBeforeEveryRoute(t *testing.T) {
	refuse := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		})
	}
	for _, tc := range []struct {
		name  string
		guard func(http.Handler) http.Handler
	}{
		{"refusing guard", refuse},
		{"no guard", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := logging.DefaultLogger()
			// The fake wraps a nil crypto client: a handler that runs past the
			// guard panics on its first call, so a pass means none ran.
			crypto := &fakeCryptoClient{}
			parent := mux.NewRouter()
			kr := NewKMSRouter(logger, nil, crypto, nil, nil, response.NewResponseWriter(logger, nil))
			if tc.guard != nil {
				kr.SetSystemTenantGuard(tc.guard)
			}
			kr.RegisterRoutes(parent)

			for _, probe := range []struct{ method, path string }{
				{http.MethodPost, "/kms/data-keys"},
				{http.MethodPost, "/kms/data-keys/wrapped"},
				{http.MethodPut, "/kms/keys/other-tenant-kek/status"},
				{http.MethodPost, "/kms/encrypt/other-tenant-kek"},
			} {
				w := httptest.NewRecorder()
				req := httptest.NewRequest(probe.method, probe.path,
					strings.NewReader(`{"key_id":"other-tenant-kek","wrapping_key_id":"other-tenant-kek","plaintext":"aGk="}`))
				parent.ServeHTTP(w, req)
				if w.Code != http.StatusForbidden {
					t.Fatalf("%s %s: status = %d, want 403", probe.method, probe.path, w.Code)
				}
			}
		})
	}
}
