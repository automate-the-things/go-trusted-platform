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

package response

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

type issuedCredential struct {
	ClientID     string `json:"client_id" yaml:"client_id"`
	ClientSecret string `json:"client_secret,omitempty" yaml:"client_secret,omitempty" secret:"true"`
}

type credentialList struct {
	Items []issuedCredential `json:"items" yaml:"items"`
}

// nestedBeyondDepth wraps leaf in maps nested deeper than maxSecretDepth:
// each level costs a map and an interface level of the walk.
func nestedBeyondDepth(leaf interface{}) interface{} {
	v := leaf
	for i := 0; i <= maxSecretDepth; i++ {
		v = map[string]interface{}{"next": v}
	}
	return v
}

// TestResponseLogWithholdsSecrets: a response that carries a credential
// (a non-empty secret:"true" field, at any depth) reaches the client in
// full, but its body never reaches the log; any other response is logged.
func TestResponseLogWithholdsSecrets(t *testing.T) {
	const secret = "s3cr3t-client-secret"
	cases := map[string]interface{}{
		"pointer payload":        &issuedCredential{ClientID: "app-1", ClientSecret: secret},
		"value payload":          issuedCredential{ClientID: "app-1", ClientSecret: secret},
		"nested payload":         credentialList{Items: []issuedCredential{{ClientID: "app-1", ClientSecret: secret}}},
		"map payload":            map[string]interface{}{"app": &issuedCredential{ClientID: "app-1", ClientSecret: secret}},
		"beyond the depth limit": nestedBeyondDepth(&issuedCredential{ClientID: "app-1", ClientSecret: secret}),
	}
	for name, payload := range cases {
		for _, accept := range []string{"application/json", "application/yaml"} {
			t.Run(name+" "+accept, func(t *testing.T) {
				var logs bytes.Buffer
				writer := NewResponseWriter(logging.NewLogger(slog.LevelDebug, &logs), nil)
				req := httptest.NewRequest(http.MethodPost, "/api/v1/iam/tenants/t/apps/app-1/rotate", nil)
				req.Header.Set("accept", accept)
				rec := httptest.NewRecorder()

				writer.Success200(rec, req, payload)

				assert.Contains(t, rec.Body.String(), secret, "the client gets its secret")
				assert.NotContains(t, logs.String(), secret)
				assert.Contains(t, logs.String(), withheldBody)
			})
		}
	}

	t.Run("a response without a secret is logged", func(t *testing.T) {
		var logs bytes.Buffer
		writer := NewResponseWriter(logging.NewLogger(slog.LevelDebug, &logs), nil)
		rec := httptest.NewRecorder()
		writer.WriteJson(rec, http.StatusOK, &issuedCredential{ClientID: "app-1"})
		assert.Contains(t, logs.String(), "app-1")
		assert.NotContains(t, logs.String(), withheldBody)
	})

	t.Run("a subtree beyond the depth limit is not logged", func(t *testing.T) {
		assert.Equal(t, withheldBody, loggedBody(nestedBeyondDepth("plain"), []byte("body")),
			"an uninspected subtree may hold a credential")
	})
}
