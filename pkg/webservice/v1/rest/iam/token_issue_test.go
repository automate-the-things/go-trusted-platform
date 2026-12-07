package iam

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestTokenIssueRevokeREST pins #2053: PlatformIAMService.CreateToken and
// RevokeToken have REST routes, and both answer 501 with the server's
// reason (tokens are issued by the OIDC login flow, docs/iam/api.md §6), so
// the web console can gate its token controls off with that reason.
func TestTokenIssueRevokeREST(t *testing.T) {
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

			require.Equal(t, http.StatusNotImplemented, resp.StatusCode, "body: %s", raw)
			envelope := map[string]any{}
			require.NoError(t, json.Unmarshal(raw, &envelope), "body: %s", raw)
			require.Equal(t, ErrTokenOperationUnimplemented{Op: tc.name}.Error(), envelope["error"])
		})
	}
}
