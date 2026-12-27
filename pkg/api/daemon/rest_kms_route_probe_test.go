package daemon

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDaemonREST_KMSRoutesReachTheirHandlers sends the KMS calls the
// integration REST adapter makes (test/integration/kms/rest_adapter.go)
// through the daemon REST router built with every setter wired, as the
// daemon wires them. The fixture mounts no KMS clients, so each call must
// answer the 503 of its own handler, naming the client that handler needs; an
// unmatched route (404, 405), a refusal by the guard or a panic fails.
func TestDaemonREST_KMSRoutesReachTheirHandlers(t *testing.T) {
	s, _ := daemonRouteTable(t, kmsScopedGuard())
	calls := []struct{ method, path, unavailable string }{
		{http.MethodGet, "/api/v1/kms/keys", "key-management"},
		{http.MethodPost, "/api/v1/kms/keys", "key-management"},
		{http.MethodGet, "/api/v1/kms/keys/k1", "key-management"},
		{http.MethodGet, "/api/v1/kms/keys/k1/metadata", "key-management"},
		{http.MethodPut, "/api/v1/kms/keys/k1/metadata", "key-management"},
		{http.MethodPost, "/api/v1/kms/hash", "crypto"},
		{http.MethodPost, "/api/v1/kms/sign/k1", "crypto"},
		{http.MethodPost, "/api/v1/kms/verify/k1", "crypto"},
		{http.MethodPost, "/api/v1/kms/encrypt/k1", "crypto"},
		{http.MethodPost, "/api/v1/kms/deks", "dek"},
		{http.MethodPost, "/api/v1/kms/secrets", "secrets"},
	}
	for _, c := range calls {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(c.method, c.path, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer t")
			s.Router().ServeHTTP(w, req)
			require.Equal(t, http.StatusServiceUnavailable, w.Code, "body %s", w.Body.String())
			require.Contains(t, w.Body.String(), c.unavailable)
		})
	}
}
