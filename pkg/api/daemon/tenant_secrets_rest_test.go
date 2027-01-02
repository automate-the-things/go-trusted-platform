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

//go:build codec_msgpack

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	sdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	restkms "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/kms"
)

// restCodes names the gRPC code of the HTTP statuses the tests expect.
var restCodes = map[int]codes.Code{
	http.StatusOK:                  codes.OK,
	http.StatusCreated:             codes.OK,
	http.StatusNotFound:            codes.NotFound,
	http.StatusForbidden:           codes.PermissionDenied,
	http.StatusInternalServerError: codes.Internal,
}

// restSecretsTransport serves the REST secret routes over client, which the
// caller has bound to the tenants.
func restSecretsTransport(t *testing.T, client sdk.SecretsClient) secretsTransport {
	logger := logging.DefaultLogger()
	// A name with a relative segment reaches the client as it was sent.
	router := mux.NewRouter().SkipClean(true)
	restkms.NewKMSRouter(logger, nil, nil, nil, client, response.NewResponseWriter(logger, nil)).RegisterRoutes(router)

	call := func(ctx context.Context, method, path string, body, payload any) codes.Code {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequestWithContext(ctx, method, "/kms/secrets"+path, bytes.NewReader(raw)))
		code, known := restCodes[w.Code]
		require.True(t, known, "HTTP status %d: %s", w.Code, w.Body)
		if code == codes.OK && payload != nil {
			envelope := struct {
				Payload any `json:"payload"`
			}{payload}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &envelope))
		}
		return code
	}
	named := func(method, suffix string, body any) func(context.Context, string) codes.Code {
		return func(ctx context.Context, id string) codes.Code {
			return call(ctx, method, "/"+url.PathEscape(id)+suffix, body, nil)
		}
	}
	list := func(ctx context.Context, prefix string) ([]string, codes.Code) {
		var got restkms.ListSecretsResponse
		code := call(ctx, http.MethodGet, "?prefix="+url.QueryEscape(prefix), nil, &got)
		ids := []string{}
		for _, secret := range got.Secrets {
			ids = append(ids, secret.Path)
		}
		return ids, code
	}
	return secretsTransport{
		name: "REST",
		store: func(ctx context.Context, id string, data []byte) codes.Code {
			return call(ctx, http.MethodPost, "", &restkms.StoreSecretRequest{Path: id, Value: data}, nil)
		},
		read: func(ctx context.Context, id string) ([]byte, codes.Code) {
			var got restkms.SecretResponse
			code := call(ctx, http.MethodGet, "/"+url.PathEscape(id), nil, &got)
			return got.Value, code
		},
		version: func(ctx context.Context, id string, version int) ([]byte, codes.Code) {
			var got restkms.SecretVersionResponse
			code := call(ctx, http.MethodGet, "/"+url.PathEscape(id)+"/versions/"+strconv.Itoa(version), nil, &got)
			return got.Value, code
		},
		// The list route takes no limit, so the page is cut here.
		list: func(ctx context.Context, limit int) ([]string, codes.Code) {
			ids, code := list(ctx, "")
			return ids[:min(limit, len(ids))], code
		},
		prefix: list,
		record: func(data string) string {
			raw, err := json.Marshal(map[string][]byte{"value": []byte(data)})
			require.NoError(t, err)
			return string(raw)
		},
		named: []secretVerb{
			{"get version", named(http.MethodGet, "/versions/1", nil)},
			{"list versions", named(http.MethodGet, "/versions", nil)},
			{"get rotation policy", named(http.MethodGet, "/policy", nil)},
			{"set rotation policy", named(http.MethodPut, "/policy", &restkms.RotationPolicyRequest{Enabled: true, IntervalSeconds: 7200})},
			{"rotate", named(http.MethodPost, "/rotate", &restkms.RotateSecretRequest{Value: []byte("rotated")})},
			{"rollback", named(http.MethodPost, "/rollback", &restkms.RollbackSecretRequest{Version: 1})},
			{"update status", named(http.MethodPut, "/status", &restkms.UpdateSecretStatusRequest{Enabled: true})},
			{"delete", named(http.MethodDelete, "", nil)},
		},
	}
}

// TestRESTSecrets_StoreKeepsTheOtherTenantsValue covers the one verb that
// succeeds on a name another tenant holds: the store writes the caller's own.
func TestRESTSecrets_StoreKeepsTheOtherTenantsValue(t *testing.T) {
	f := newSecretsFixture(t)
	for _, tr := range f.transports {
		if tr.name != "REST" {
			continue
		}
		const id = "shared/rest-store"
		held, sent := tr.record("of-a"), "of-b"
		f.put(t, "tenant-a", id, held)

		require.Equal(t, codes.OK, tr.store(tr.caller("tenant-b"), id, []byte(sent)))

		got, err := f.stored("tenant-a", id)
		require.NoError(t, err)
		assert.Equal(t, held, string(got), "the other tenant's stored bytes")
		own, code := tr.read(tr.caller("tenant-b"), id)
		require.Equal(t, codes.OK, code)
		assert.Equal(t, sent, string(own), "the caller's own value")
		return
	}
	t.Fatal("the fixture serves no REST transport")
}

// TestRESTSecrets_VersionStoredByEachTransport checks REST reads back every
// version's bytes, whichever transport stored or rotated the secret.
func TestRESTSecrets_VersionStoredByEachTransport(t *testing.T) {
	f := newSecretsFixture(t)
	rest := f.transports[len(f.transports)-1]
	require.NotNil(t, rest.version, "the fixture's last transport is REST")
	stored := []byte{0, 1, 2, 255}
	for _, tr := range f.transports {
		t.Run(tr.name, func(t *testing.T) {
			id := "versions/" + tr.name
			require.Equal(t, codes.OK, tr.store(tr.caller("tenant-a"), id, stored))
			rotated := false
			for _, verb := range tr.named {
				if verb.name == "rotate" {
					require.Equal(t, codes.OK, verb.call(tr.caller("tenant-a"), id))
					rotated = true
				}
			}
			require.True(t, rotated, "the transport has a rotate verb")

			for version, want := range map[int][]byte{1: stored, 2: []byte("rotated")} {
				got, code := rest.version(rest.caller("tenant-a"), id, version)
				require.Equal(t, codes.OK, code, "version %d", version)
				assert.Equal(t, want, got, "version %d", version)
			}
		})
	}
}

func TestNewTenantSecretsClient_NoClient(t *testing.T) {
	assert.Nil(t, NewTenantSecretsClient(nil, callSystemTenant))
}
