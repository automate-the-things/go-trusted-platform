package iam

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestTokenIssueRevokeRESTAbsent pins #2053: REST serves no token issue or
// revoke route. Tokens are issued by the OIDC login flow (docs/iam/api.md
// §6) and the IAM service has no revocation, so POST /iam/tokens and
// DELETE /iam/tokens/{id} are not registered and answer 404 or 405, never
// a 501 stub.
func TestTokenIssueRevokeRESTAbsent(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{name: "CreateToken", method: http.MethodPost, path: "/api/v1/iam/tokens", body: `{"name":"ci","scopes":["iam:read"]}`},
		{name: "RevokeToken", method: http.MethodDelete, path: "/api/v1/iam/tokens/tok-1"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := tokenVerifyServer(t, nil)
			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, err := http.NewRequest(tc.method, server.URL+tc.path, body)
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			resp, err := server.Client().Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			raw, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			require.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, resp.StatusCode, "body: %s", raw)
		})
	}
}
