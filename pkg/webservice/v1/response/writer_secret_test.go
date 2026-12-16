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
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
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

// TestResponseLogInspectsOnlyWhenDebugIsOn: the credential walk runs only
// for a response that is logged, so a writer below debug level never walks
// the payload.
func TestResponseLogInspectsOnlyWhenDebugIsOn(t *testing.T) {
	walks := 0
	saved := inspectResponse
	inspectResponse = func(v reflect.Value, depth int) bool {
		walks++
		return saved(v, depth)
	}
	t.Cleanup(func() { inspectResponse = saved })

	for _, tc := range []struct {
		level slog.Level
		walks int
	}{{slog.LevelInfo, 0}, {slog.LevelDebug, 1}} {
		walks = 0
		var logs bytes.Buffer
		writer := NewResponseWriter(logging.NewLogger(tc.level, &logs), nil)
		for _, accept := range []string{"application/json", "application/yaml"} {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/iam/tenants/t/apps", nil)
			req.Header.Set("accept", accept)
			writer.Success200(httptest.NewRecorder(), req, &issuedCredential{ClientID: "app-1"})
		}
		assert.Equal(t, 2*tc.walks, walks, "walks at level %s", tc.level)
	}
}

// secretNode is a recursive type whose credential sits below itself.
type secretNode struct {
	Next  *secretNode `json:"next"`
	Token string      `json:"token" secret:"true"`
}

// plainNode is a recursive type with no tagged field anywhere.
type plainNode struct {
	Next     *plainNode `json:"next"`
	Children []plainNode
	Name     string
}

// TestTypeMayHoldSecret: types that cannot hold a tagged field are skipped
// without visiting their elements; any type that can is still walked.
func TestTypeMayHoldSecret(t *testing.T) {
	cannot := map[string]interface{}{
		"bytes":         []byte("x"),
		"raw message":   json.RawMessage(`{"client_secret":"x"}`),
		"string slice":  []string{"a"},
		"untagged":      struct{ Body []byte }{},
		"recursive":     plainNode{},
		"untagged maps": map[string][]int{},
	}
	for name, v := range cannot {
		assert.False(t, typeMayHoldSecret(reflect.TypeOf(v)), name)
	}
	can := map[string]interface{}{
		"tagged":           issuedCredential{},
		"tagged slice":     []issuedCredential{},
		"interface slice":  []interface{}{},
		"recursive tagged": &secretNode{},
		"interface map":    map[string]interface{}{},
	}
	for name, v := range can {
		assert.True(t, typeMayHoldSecret(reflect.TypeOf(v)), name)
	}

	deep := &secretNode{Next: &secretNode{Next: &secretNode{Token: "x"}}}
	assert.True(t, holdsSecret(reflect.ValueOf(deep), 0), "a recursive type is still walked")

	// A large byte body is skipped by type and the response is logged.
	body := make([]byte, 1<<20)
	assert.Equal(t, "body", loggedBody(struct{ Data []byte }{Data: body}, []byte("body")))
}
