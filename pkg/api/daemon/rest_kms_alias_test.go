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

package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkcrypto "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
)

// kmsAliasServer mounts the daemon's REST routes over the given KMS and
// crypto clients, as the daemon mounts them (MountRESTRoutes).
func kmsAliasServer(t *testing.T, kmsClient quicbaas.KMSClient, cryptoClient quicbaas.CryptoClient, guard *restapi.ScopeGuard) *RESTServer {
	t.Helper()
	s := daemonRouteServer(t)
	src := daemonRESTCoreSources(t)
	src.KMS = newTestPlatformKMSBackend(kmsClient, cryptoClient)
	routes := daemonRESTRoutes(t)
	routes.Core = newRESTCoreRoutes(src)
	require.NoError(t, MountRESTRoutes(s, routes, guard))
	return s
}

func kmsAliasCall(s *RESTServer, method, path, token, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	s.Router().ServeHTTP(w, r)
	return w
}

// kmsRouteForms pairs each bare-path crypto route with its {name} form.
var kmsRouteForms = []struct {
	name, alias, aliasBody, named, namedBody, scope string
}{
	{"encrypt", "/api/v1/kms/encrypt", `{"key_id":"k1","plaintext":"cA=="}`, "/api/v1/kms/encrypt/k1", `{"plaintext":"cA=="}`, "kms:write"},
	{"decrypt", "/api/v1/kms/decrypt", `{"key_id":"k1","ciphertext":"cA=="}`, "/api/v1/kms/decrypt/k1", `{"ciphertext":"cA=="}`, "kms:read"},
	{"sign", "/api/v1/kms/sign", `{"key_id":"k1","message":"cA=="}`, "/api/v1/kms/sign/k1", `{"data":"cA=="}`, "kms:write"},
	{"verify", "/api/v1/kms/verify", `{"key_id":"k1","message":"cA==","signature":"cA=="}`, "/api/v1/kms/verify/k1", `{"data":"cA==","signature":"cA=="}`, "kms:read"},
	{"hmac", "/api/v1/kms/hmac", `{"key_id":"k1","message":"cA=="}`, "/api/v1/kms/hmac/k1", `{"message":"cA==","data":"cA=="}`, "kms:write"},
}

// keyRecordingCrypto records the key ID each crypto operation is sent.
func keyRecordingCrypto(ids *[]string) *platformMockCryptoClient {
	inner := &platformMockCryptoClient{}
	return &platformMockCryptoClient{
		encryptFn: func(ctx context.Context, req *quicbaas.EncryptRequest) (*quicbaas.EncryptResponse, error) {
			*ids = append(*ids, req.KeyID)
			return inner.Encrypt(ctx, req)
		},
		decryptFn: func(ctx context.Context, req *quicbaas.DecryptRequest) (*quicbaas.DecryptResponse, error) {
			*ids = append(*ids, req.KeyID)
			return inner.Decrypt(ctx, req)
		},
		signFn: func(ctx context.Context, req *quicbaas.SignRequest) (*quicbaas.SignResponse, error) {
			*ids = append(*ids, req.KeyID)
			return inner.Sign(ctx, req)
		},
		verifyFn: func(ctx context.Context, req *quicbaas.VerifyRequest) (*quicbaas.VerifyResponse, error) {
			*ids = append(*ids, req.KeyID)
			return inner.Verify(ctx, req)
		},
		rewrapFn: func(ctx context.Context, req *quicbaas.RewrapRequest) (*quicbaas.RewrapResponse, error) {
			*ids = append(*ids, req.KeyID)
			return inner.Rewrap(ctx, req)
		},
		encryptBatchFn: func(ctx context.Context, req *quicbaas.EncryptBatchRequest) (*quicbaas.EncryptBatchResponse, error) {
			*ids = append(*ids, req.KeyID)
			return &quicbaas.EncryptBatchResponse{KeyID: req.KeyID, Results: []sdkcrypto.BatchEncryptResult{{Ciphertext: []byte("c")}}}, nil
		},
		decryptBatchFn: func(ctx context.Context, req *quicbaas.DecryptBatchRequest) (*quicbaas.DecryptBatchResponse, error) {
			*ids = append(*ids, req.KeyID)
			return &quicbaas.DecryptBatchResponse{KeyID: req.KeyID, Results: []sdkcrypto.BatchDecryptResult{{Plaintext: []byte("p")}}}, nil
		},
		generateHMACFn: func(ctx context.Context, req *quicbaas.GenerateHMACRequest) (*quicbaas.GenerateHMACResponse, error) {
			*ids = append(*ids, req.KeyID)
			return inner.GenerateHMAC(ctx, req)
		},
	}
}

// TestKMSRouteForms_NeedTheSamePermission: a verified caller that lacks the
// operation's permission is refused on the {name} form and on the bare path
// alike, and the KMS is never called (PR #1906 review round 10, P0).
func TestKMSRouteForms_NeedTheSamePermission(t *testing.T) {
	other := map[string]string{"kms:read": "kms:write", "kms:write": "kms:read"}
	for _, f := range kmsRouteForms {
		t.Run(f.name, func(t *testing.T) {
			var ids []string
			lacking := kmsAliasServer(t, &platformMockKMSClient{}, keyRecordingCrypto(&ids),
				restapi.NewScopeGuard(scopedTokenValidator{scopes: []string{other[f.scope]}, tenant: "tenant-a"}, nil, nil))
			granted := kmsAliasServer(t, &platformMockKMSClient{}, keyRecordingCrypto(&ids),
				restapi.NewScopeGuard(scopedTokenValidator{scopes: []string{f.scope}, tenant: "tenant-a"}, nil, nil))
			for path, body := range map[string]string{f.alias: f.aliasBody, f.named: f.namedBody} {
				ids = nil
				w := kmsAliasCall(lacking, http.MethodPost, path, "", body)
				require.Equal(t, http.StatusUnauthorized, w.Code, "%s without a credential: %s", path, w.Body.String())
				w = kmsAliasCall(lacking, http.MethodPost, path, "t", body)
				require.Equal(t, http.StatusForbidden, w.Code, "%s without %s: %s", path, f.scope, w.Body.String())
				require.Contains(t, w.Body.String(), f.scope)
				require.Empty(t, ids, "%s: a refused caller reached the KMS", path)

				w = kmsAliasCall(granted, http.MethodPost, path, "t", body)
				require.Equal(t, http.StatusOK, w.Code, "%s with %s: %s", path, f.scope, w.Body.String())
				require.Len(t, ids, 1, path)
			}
		})
	}
}

// TestKMSRouteForms_NameTheCallersTenantsKey: both forms run on the caller's
// own tenant's key, so naming another tenant's stored key ID does not reach
// it; the system tenant names keys as they are stored.
func TestKMSRouteForms_NameTheCallersTenantsKey(t *testing.T) {
	var ids []string
	s := kmsAliasServer(t, &platformMockKMSClient{}, keyRecordingCrypto(&ids), restapi.NewScopeGuard(tenantTokenValidator{}, nil, nil))
	for _, f := range kmsRouteForms {
		for path, body := range map[string]string{f.alias: f.aliasBody, f.named: f.namedBody} {
			ids = nil
			for _, tenant := range []string{"tenant-a", "tenant-b", quicbaas.SystemTenantID} {
				w := kmsAliasCall(s, http.MethodPost, path, tenant, body)
				require.Equal(t, http.StatusOK, w.Code, "%s as %s: %s", path, tenant, w.Body.String())
			}
			require.Equal(t, []string{"tenant/tenant-a/k1", "tenant/tenant-b/k1", "k1"}, ids, path)

			w := kmsAliasCall(s, http.MethodPost, path, "none", body)
			require.Equal(t, http.StatusForbidden, w.Code, "%s without a tenant: %s", path, w.Body.String())
			require.Len(t, ids, 3, "%s: a caller without a tenant reached the KMS", path)
		}
	}

	ids = nil
	w := kmsAliasCall(s, http.MethodPost, "/api/v1/kms/decrypt", "tenant-a", `{"key_id":"tenant/tenant-b/k1","ciphertext":"cA=="}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, []string{"tenant/tenant-a/tenant/tenant-b/k1"}, ids, "tenant-a named tenant-b's stored key")
}

// TestKMSAliases_BatchRewrapAndExportStayInTheCallersTenant covers the routes
// that have no {name} form; each reply names the key as the caller did.
func TestKMSAliases_BatchRewrapAndExportStayInTheCallersTenant(t *testing.T) {
	var ids []string
	kmsClient := &platformMockKMSClient{
		exportKeyFn: func(_ context.Context, req *kms.ExportKeyRequest) (*kms.ExportKeyResponse, error) {
			ids = append(ids, req.KeyID)
			return &kms.ExportKeyResponse{KeyID: req.KeyID, WrappingKeyID: req.WrappingKeyID, WrappedMaterial: []byte("w"), Version: 1}, nil
		},
	}
	s := kmsAliasServer(t, kmsClient, keyRecordingCrypto(&ids), restapi.NewScopeGuard(tenantTokenValidator{}, nil, nil))
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/kms/batch-encrypt", `{"key_id":"k1","items":[{"item_id":"i","plaintext":"cA=="}]}`},
		{http.MethodPost, "/api/v1/kms/batch-decrypt", `{"key_id":"k1","items":[{"item_id":"i","ciphertext":"cA=="}]}`},
		{http.MethodPost, "/api/v1/kms/rewrap", `{"source_key_id":"k1","destination_key_id":"k1","ciphertext":"cA=="}`},
		{http.MethodGet, "/api/v1/kms/keys/k1/export", `{"wrapping_key_id":"w1"}`},
	} {
		ids = nil
		w := kmsAliasCall(s, c.method, c.path, "tenant-a", c.body)
		require.Equal(t, http.StatusOK, w.Code, "%s: %s", c.path, w.Body.String())
		require.Equal(t, []string{"tenant/tenant-a/k1"}, ids, c.path)
		require.NotContains(t, w.Body.String(), "tenant/tenant-a", "%s: the reply names the stored ID", c.path)
	}
}

// TestKMSKeys_BothRequestFormsAnswerOnTheMountedRouter: generate and import
// take the documented key_spec contract and the SDK REST client's flat form on
// one route, each with its own reply shape (docs/kms/api.md).
// TestKMSRewrap_MovesACiphertextToAnotherKeyOnTheDaemon: the daemon answers
// rewrap in its own contract, not the shared KMS router's one-key form, on the
// caller's tenant's keys and only with kms:write.
func TestKMSRewrap_MovesACiphertextToAnotherKeyOnTheDaemon(t *testing.T) {
	const path = "/api/v1/kms/rewrap"
	const body = `{"source_key_id":"k1","destination_key_id":"k2","ciphertext":"cA=="}`
	var ids []string
	s := kmsAliasServer(t, &platformMockKMSClient{}, keyRecordingCrypto(&ids), restapi.NewScopeGuard(tenantTokenValidator{}, nil, nil))
	w := kmsAliasCall(s, http.MethodPost, path, "tenant-a", body)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, []string{"tenant/tenant-a/k1", "tenant/tenant-a/k2"}, ids, "decrypt under the source, encrypt under the destination")
	require.NotContains(t, w.Body.String(), "tenant/tenant-a", "the reply names the stored ID")

	ids = nil
	s = kmsAliasServer(t, &platformMockKMSClient{}, keyRecordingCrypto(&ids),
		restapi.NewScopeGuard(scopedTokenValidator{scopes: []string{"kms:read"}, tenant: "tenant-a"}, nil, nil))
	require.Equal(t, http.StatusUnauthorized, kmsAliasCall(s, http.MethodPost, path, "", body).Code)
	require.Equal(t, http.StatusForbidden, kmsAliasCall(s, http.MethodPost, path, "t", body).Code)
	require.Empty(t, ids, "a refused caller reached the KMS")
}

func TestKMSKeys_BothRequestFormsAnswerOnTheMountedRouter(t *testing.T) {
	var generated []*kms.GenerateKeyRequest
	var imported []*kms.ImportKeyRequest
	var metadataIDs []string
	s := kmsAliasServer(t, &platformMockKMSClient{
		generateKeyFn: func(_ context.Context, req *kms.GenerateKeyRequest) (*kms.GenerateKeyResponse, error) {
			generated = append(generated, req)
			return &kms.GenerateKeyResponse{KeyID: req.Name, Version: 1, Algorithm: req.Algorithm}, nil
		},
		importKeyFn: func(_ context.Context, req *kms.ImportKeyRequest) (*kms.ImportKeyResponse, error) {
			imported = append(imported, req)
			return &kms.ImportKeyResponse{KeyID: req.Name, Version: 1, Algorithm: req.Algorithm}, nil
		},
		updateKeyMetadataFn: func(_ context.Context, req *kms.UpdateKeyMetadataRequest) (*kms.KeyMetadataResponse, error) {
			metadataIDs = append(metadataIDs, req.KeyID)
			return &kms.KeyMetadataResponse{KeyID: req.KeyID, Name: req.KeyID, Description: req.Description, Algorithm: kms.AlgorithmAES256GCM, Version: 1}, nil
		},
	}, &platformMockCryptoClient{}, restapi.NewScopeGuard(tenantTokenValidator{}, nil, nil))

	type platformReply struct {
		Key struct {
			KeyID     string `json:"key_id"`
			Algorithm int32  `json:"algorithm"`
		} `json:"key"`
		Metadata map[string]any `json:"metadata"`
	}
	type flatKey struct {
		KeyID     string `json:"key_id"`
		Algorithm string `json:"algorithm"`
	}
	type flatReply struct {
		Payload flatKey `json:"payload"`
	}

	w := kmsAliasCall(s, http.MethodPost, "/api/v1/kms/keys", "tenant-a",
		`{"name":"k1","description":"d","key_spec":{"algorithm":"AES-256-GCM","usage":["ENCRYPT","DECRYPT"]}}`)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var spec platformReply
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &spec))
	require.Equal(t, "k1", spec.Key.KeyID)
	require.EqualValues(t, 22, spec.Key.Algorithm, "the platform.v1 number")
	require.Equal(t, "d", spec.Metadata["description"])
	require.Equal(t, []string{"tenant/tenant-a/k1"}, metadataIDs, "the metadata is recorded on the key the tenant's generate made")

	w = kmsAliasCall(s, http.MethodPost, "/api/v1/kms/keys", "tenant-a", `{"name":"k2","algorithm":"AES-256-GCM","usage":["ENCRYPT"]}`)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var flat flatReply
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &flat))
	require.Equal(t, flatKey{KeyID: "k2", Algorithm: "AES-256-GCM"}, flat.Payload)

	require.Len(t, generated, 2)
	for i, name := range []string{"k1", "k2"} {
		require.Equal(t, name, generated[i].Name)
		require.Equal(t, kms.AlgorithmAES256GCM, generated[i].Algorithm)
	}

	w = kmsAliasCall(s, http.MethodPost, "/api/v1/kms/keys/import", "tenant-a",
		`{"name":"k3","key_material":"cA==","key_spec":{"algorithm":"AES-256-GCM","usage":["ENCRYPT"]}}`)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	spec = platformReply{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &spec))
	require.Equal(t, "k3", spec.Key.KeyID)
	require.EqualValues(t, 22, spec.Key.Algorithm)

	w = kmsAliasCall(s, http.MethodPost, "/api/v1/kms/keys/import", "tenant-a", `{"name":"k4","key_material":"cA==","algorithm":"AES-256-GCM","usage":["ENCRYPT"]}`)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	flat = flatReply{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &flat))
	require.Equal(t, flatKey{KeyID: "k4", Algorithm: "AES-256-GCM"}, flat.Payload)
	require.Len(t, imported, 2)
}

// TestKMSKeySpecForm_KeepsTheRouteGuard: the key_spec form is not a way
// around the scope of the route, and an oversize body is refused unread.
func TestKMSKeySpecForm_KeepsTheRouteGuard(t *testing.T) {
	called := false
	client := &platformMockKMSClient{generateKeyFn: func(context.Context, *kms.GenerateKeyRequest) (*kms.GenerateKeyResponse, error) {
		called = true
		return nil, errPlatformKMSTest
	}}
	body := `{"name":"k1","key_spec":{"algorithm":"AES-256-GCM","usage":["ENCRYPT"]}}`
	s := kmsAliasServer(t, client, &platformMockCryptoClient{},
		restapi.NewScopeGuard(scopedTokenValidator{scopes: []string{"kms:read"}, tenant: "tenant-a"}, nil, nil))
	w := kmsAliasCall(s, http.MethodPost, "/api/v1/kms/keys", "t", body)
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	s = kmsAliasServer(t, client, &platformMockCryptoClient{}, restapi.NewScopeGuard(tenantTokenValidator{}, nil, nil))
	w = kmsAliasCall(s, http.MethodPost, "/api/v1/kms/keys", "tenant-a", `{"key_spec":"`+strings.Repeat("a", maxKMSKeySpecBodyBytes)+`"}`)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	require.False(t, called, "a refused generate reached the KMS")
}
