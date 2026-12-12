// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.
package rest

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestKMSKeyGeneration_EnumsTravelAsNames pins the three key-generation claims
// to their routes and to bodies that carry algorithms and usages as the names
// the routes decode, never as proto enum numbers (docs/kms/api.md §2, §4).
func TestKMSKeyGeneration_EnumsTravelAsNames(t *testing.T) {
	cases := []struct {
		name       string
		grpcMethod string
		req        proto.Message
		resp       proto.Message
		wantPath   string
		wantBody   map[string]interface{}
	}{
		{
			name:       "GenerateKey",
			grpcMethod: platformv1.KeyManagementService_GenerateKey_FullMethodName,
			req: &platformv1.GenerateKeyRequest{
				Name:        "kek",
				Description: "wraps tenant keys",
				Owner:       "ops",
				Tags:        map[string]string{"env": "prod"},
				KeySpec: &platformv1.KMSKeySpec{
					Algorithm:          platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256,
					Usage:              []platformv1.KeyUsage{platformv1.KeyUsage_KEY_USAGE_ENCRYPT, platformv1.KeyUsage_KEY_USAGE_DECRYPT},
					Exportable:         true,
					DeletionProtection: true,
				},
			},
			resp:     &platformv1.GenerateKeyResponse{},
			wantPath: "/api/v1/kms/keys",
			wantBody: map[string]interface{}{
				"name": "kek", "algorithm": "AES-256-GCM", "usage": []interface{}{"ENCRYPT", "DECRYPT"},
				"description": "wraps tenant keys", "owner": "ops", "tags": map[string]interface{}{"env": "prod"},
				"exportable": true, "deletion_protection": true,
			},
		},
		{
			name:       "GenerateKeyWithoutSpec",
			grpcMethod: platformv1.KeyManagementService_GenerateKey_FullMethodName,
			req:        &platformv1.GenerateKeyRequest{Name: "kek"},
			resp:       &platformv1.GenerateKeyResponse{},
			wantPath:   "/api/v1/kms/keys",
			wantBody:   map[string]interface{}{"name": "kek"},
		},
		{
			name:       "GenerateDataKeyCLIDefault",
			grpcMethod: platformv1.KeyManagementService_GenerateDataKey_FullMethodName,
			req: &platformv1.GenerateDataKeyRequest{KeyId: "kek", KeySize: 256, Context: []byte("aad"),
				Algorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256},
			resp:     &platformv1.GenerateDataKeyResponse{},
			wantPath: "/api/v1/kms/data-keys",
			wantBody: map[string]interface{}{"key_id": "kek", "algorithm": "KMS_KEY_ALGORITHM_AES_256",
				"key_size": float64(256), "context": b64("aad")},
		},
		{
			name:       "GenerateDataKeyWithoutAlgorithm",
			grpcMethod: platformv1.KeyManagementService_GenerateDataKey_FullMethodName,
			req:        &platformv1.GenerateDataKeyRequest{KeyId: "kek"},
			resp:       &platformv1.GenerateDataKeyResponse{},
			wantPath:   "/api/v1/kms/data-keys",
			wantBody:   map[string]interface{}{"key_id": "kek"},
		},
		{
			name:       "GenerateWrappedDataKey",
			grpcMethod: platformv1.KeyManagementService_GenerateWrappedDataKey_FullMethodName,
			req: &platformv1.GenerateWrappedDataKeyRequest{WrappingKeyId: "kek", KeySize: 256,
				KeyAlgorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_CHACHA20_POLY1305},
			resp:     &platformv1.GenerateWrappedDataKeyResponse{},
			wantPath: "/api/v1/kms/data-keys/wrapped",
			wantBody: map[string]interface{}{"wrapping_key_id": "kek",
				"key_algorithm": "KMS_KEY_ALGORITHM_CHACHA20_POLY1305", "key_size": float64(256)},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, captured := kmsAdapter(t, `{}`)
			if err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if captured.method != http.MethodPost || captured.path != tc.wantPath {
				t.Fatalf("route = %s %s, want POST %s", captured.method, captured.path, tc.wantPath)
			}
			if !reflect.DeepEqual(captured.body, tc.wantBody) {
				t.Fatalf("body = %v, want %v", captured.body, tc.wantBody)
			}
		})
	}
}

// TestKMSKeyGeneration_UnsendableEnumsRejectedBeforeTheWire: an enum the route
// cannot carry is refused as InvalidArgument with a typed cause, and nothing
// is sent.
func TestKMSKeyGeneration_UnsendableEnumsRejectedBeforeTheWire(t *testing.T) {
	outOfEnum := platformv1.KMSKeyAlgorithm(99)
	cases := []struct {
		name       string
		grpcMethod string
		req        proto.Message
		resp       proto.Message
		wantErr    interface{}
	}{
		{
			name:       "GenerateKeyAlgorithmTheRouteDoesNotMint",
			grpcMethod: platformv1.KeyManagementService_GenerateKey_FullMethodName,
			req: &platformv1.GenerateKeyRequest{Name: "k",
				KeySpec: &platformv1.KMSKeySpec{Algorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_RSA_3072}},
			resp:    &platformv1.GenerateKeyResponse{},
			wantErr: new(ErrKeyAlgorithmNotSupported),
		},
		{
			name:       "GenerateKeyUsageTheRouteDoesNotTake",
			grpcMethod: platformv1.KeyManagementService_GenerateKey_FullMethodName,
			req: &platformv1.GenerateKeyRequest{Name: "k",
				KeySpec: &platformv1.KMSKeySpec{Usage: []platformv1.KeyUsage{platformv1.KeyUsage_KEY_USAGE_DERIVE}}},
			resp:    &platformv1.GenerateKeyResponse{},
			wantErr: new(ErrKeyUsageNotSupported),
		},
		{
			name:       "GenerateDataKeyAlgorithmOutsideTheEnum",
			grpcMethod: platformv1.KeyManagementService_GenerateDataKey_FullMethodName,
			req:        &platformv1.GenerateDataKeyRequest{KeyId: "kek", Algorithm: outOfEnum},
			resp:       &platformv1.GenerateDataKeyResponse{},
			wantErr:    new(ErrKeyAlgorithmNotSupported),
		},
		{
			name:       "GenerateWrappedDataKeyAlgorithmOutsideTheEnum",
			grpcMethod: platformv1.KeyManagementService_GenerateWrappedDataKey_FullMethodName,
			req:        &platformv1.GenerateWrappedDataKeyRequest{WrappingKeyId: "kek", KeyAlgorithm: outOfEnum},
			resp:       &platformv1.GenerateWrappedDataKeyResponse{},
			wantErr:    new(ErrKeyAlgorithmNotSupported),
		},
		{
			name:       "GenerateWrappedDataKeyWrappingAlgorithm",
			grpcMethod: platformv1.KeyManagementService_GenerateWrappedDataKey_FullMethodName,
			req: &platformv1.GenerateWrappedDataKeyRequest{WrappingKeyId: "kek",
				WrappingAlgorithm: platformv1.WrappingAlgorithm_WRAPPING_ALGORITHM_AES_GCM},
			resp:    &platformv1.GenerateWrappedDataKeyResponse{},
			wantErr: new(ErrWrappingAlgorithmNotSupported),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, captured := kmsAdapter(t, `{}`)
			err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("code = %v, want InvalidArgument (err %v)", status.Code(err), err)
			}
			if captured.method != "" {
				t.Fatalf("request reached the server: %s %s", captured.method, captured.path)
			}
			_, encodeErr := restRequestEncoders[tc.grpcMethod](tc.req)
			if !errors.As(encodeErr, tc.wantErr) {
				t.Fatalf("encoder error = %T (%v), want %T", encodeErr, encodeErr, tc.wantErr)
			}
		})
	}
}

// TestKMSGenerateKey_ReplyFillsHandleAndMetadata: the route's flat reply,
// algorithm named, decodes into the key handle and metadata.
func TestKMSGenerateKey_ReplyFillsHandleAndMetadata(t *testing.T) {
	a, _ := kmsAdapter(t, `{"key_id":"k1","version":3,"algorithm":"ECDSA-P256","exportable":true,"deletion_protection":true}`)
	resp := &platformv1.GenerateKeyResponse{}
	err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_GenerateKey_FullMethodName,
		&platformv1.GenerateKeyRequest{Name: "k1"}, resp)
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	key := resp.GetKey()
	if key.GetKeyId() != "k1" || key.GetVersion() != 3 ||
		key.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P256 {
		t.Fatalf("key = %v", key)
	}
	meta := resp.GetMetadata()
	if !meta.GetExportable() || !meta.GetDeletionProtection() || meta.GetKeyId() != "k1" {
		t.Fatalf("metadata = %v", meta)
	}
}

// TestKMSGenerateKey_UnknownAlgorithmNameAndMalformedReply: an algorithm name
// the SDK does not know decodes as UNSPECIFIED; a reply that is not JSON is an
// error, not an empty key.
func TestKMSGenerateKey_UnknownAlgorithmNameAndMalformedReply(t *testing.T) {
	resp, err := decodeKMSGenerateKey([]byte(`{"key_id":"k1","algorithm":"UNKNOWN"}`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.GetKey().GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED {
		t.Fatalf("algorithm = %v, want UNSPECIFIED", resp.GetKey().GetAlgorithm())
	}

	_, err = decodeKMSGenerateKey([]byte(`not json`))
	var unmarshal ErrUnmarshalFailed
	if !errors.As(err, &unmarshal) {
		t.Fatalf("err = %v, want ErrUnmarshalFailed", err)
	}
}

// kmsAdminSecret is key material whose text must never reach an error.
const kmsAdminSecret = "do-not-leak-this-material"

// TestKMSAdmin_RefusedBeforeTheWire proves each request a key-admin route
// cannot carry is refused with InvalidArgument and no request leaves (#1948).
func TestKMSAdmin_RefusedBeforeTheWire(t *testing.T) {
	material := []byte(kmsAdminSecret)
	cases := []struct {
		name       string
		grpcMethod string
		req        proto.Message
		resp       proto.Message
		wantErr    interface{}
	}{
		{
			name:       "ImportKeyUnnamedAlgorithm",
			grpcMethod: platformv1.KeyManagementService_ImportKey_FullMethodName,
			req: &platformv1.ImportKeyRequest{KeyMaterial: material, Name: "k",
				KeySpec: &platformv1.KMSKeySpec{Algorithm: platformv1.KMSKeyAlgorithm(99)}},
			resp:    &platformv1.ImportKeyResponse{},
			wantErr: new(ErrKeyAlgorithmNotSupported),
		},
		{
			name:       "ImportKeyUnnamedUsage",
			grpcMethod: platformv1.KeyManagementService_ImportKey_FullMethodName,
			req: &platformv1.ImportKeyRequest{KeyMaterial: material, Name: "k",
				KeySpec: &platformv1.KMSKeySpec{Usage: []platformv1.KeyUsage{platformv1.KeyUsage_KEY_USAGE_DERIVE}}},
			resp:    &platformv1.ImportKeyResponse{},
			wantErr: new(ErrKeyUsageNotSupported),
		},
		{
			name:       "ImportKeyExportable",
			grpcMethod: platformv1.KeyManagementService_ImportKey_FullMethodName,
			req: &platformv1.ImportKeyRequest{KeyMaterial: material, Name: "k",
				KeySpec: &platformv1.KMSKeySpec{Exportable: true}},
			resp:    &platformv1.ImportKeyResponse{},
			wantErr: new(ErrImportKeySpecNotSupported),
		},
		{
			name:       "ImportKeyDeletionProtection",
			grpcMethod: platformv1.KeyManagementService_ImportKey_FullMethodName,
			req: &platformv1.ImportKeyRequest{KeyMaterial: material, Name: "k",
				KeySpec: &platformv1.KMSKeySpec{DeletionProtection: true}},
			resp:    &platformv1.ImportKeyResponse{},
			wantErr: new(ErrImportKeySpecNotSupported),
		},
		{
			name:       "UpdateKeyStatusUnspecified",
			grpcMethod: platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName,
			req:        &platformv1.UpdateKeyStatusRequest{KeyId: "kek"},
			resp:       &platformv1.UpdateKeyStatusResponse{},
			wantErr:    new(ErrKeyStatusNotSupported),
		},
		{
			name:       "UpdateKeyStatusPendingImport",
			grpcMethod: platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName,
			req:        &platformv1.UpdateKeyStatusRequest{KeyId: "kek", Status: platformv1.KeyStatus_KEY_STATUS_PENDING_IMPORT},
			resp:       &platformv1.UpdateKeyStatusResponse{},
			wantErr:    new(ErrKeyStatusNotSupported),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, captured := kmsAdapter(t, `{}`)
			err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("code = %v, want InvalidArgument (err %v)", status.Code(err), err)
			}
			if captured.method != "" {
				t.Fatalf("request reached the server: %s %s", captured.method, captured.path)
			}
			if strings.Contains(err.Error(), kmsAdminSecret) {
				t.Fatal("the refusal carries the key material")
			}
			encoder := restRequestEncoders[tc.grpcMethod]
			if route, ok := templatedRouteTable[tc.grpcMethod]; ok && route.encodeBody != nil {
				encoder = route.encodeBody
			}
			if encoder == nil {
				t.Fatalf("%s has no request encoder", tc.grpcMethod)
			}
			_, encodeErr := encoder(tc.req)
			if !errors.As(encodeErr, tc.wantErr) {
				t.Fatalf("encoder error = %T (%v), want %T", encodeErr, encodeErr, tc.wantErr)
			}
		})
	}
}

// TestKMSAdmin_RouteClaims proves the SDK route table claims each key-admin
// route at its path and method (#1948).
func TestKMSAdmin_RouteClaims(t *testing.T) {
	cases := []struct {
		name       string
		grpcMethod string
		req        proto.Message
		resp       proto.Message
		wantMethod string
		wantPath   string
	}{
		{
			name:       "ImportKey",
			grpcMethod: platformv1.KeyManagementService_ImportKey_FullMethodName,
			req:        &platformv1.ImportKeyRequest{KeyMaterial: []byte{1}, Name: "k"},
			resp:       &platformv1.ImportKeyResponse{},
			wantMethod: http.MethodPost,
			wantPath:   "/api/v1/kms/keys/import",
		},
		{
			name:       "BackendStatus",
			grpcMethod: platformv1.KeyManagementService_BackendStatus_FullMethodName,
			req:        &platformv1.BackendStatusRequest{},
			resp:       &platformv1.BackendStatusResponse{},
			wantMethod: http.MethodGet,
			wantPath:   "/api/v1/kms/backend/status",
		},
		{
			name:       "UpdateKeyStatus",
			grpcMethod: platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName,
			req:        &platformv1.UpdateKeyStatusRequest{KeyId: "kek", Status: platformv1.KeyStatus_KEY_STATUS_ENABLED},
			resp:       &platformv1.UpdateKeyStatusResponse{},
			wantMethod: http.MethodPut,
			wantPath:   "/api/v1/kms/keys/kek/status",
		},
		{
			name:       "GetKeyVersions",
			grpcMethod: platformv1.KeyManagementService_GetKeyVersions_FullMethodName,
			req:        &platformv1.GetKeyVersionsRequest{KeyId: "kek"},
			resp:       &platformv1.GetKeyVersionsResponse{},
			wantMethod: http.MethodGet,
			wantPath:   "/api/v1/kms/keys/kek/versions",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, captured := kmsAdapter(t, `{}`)
			if err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if captured.method != tc.wantMethod || captured.path != tc.wantPath {
				t.Fatalf("route = %s %s, want %s %s", captured.method, captured.path, tc.wantMethod, tc.wantPath)
			}
			if len(captured.query) != 0 {
				t.Fatalf("query = %v, want none", captured.query)
			}
			if _, inBody := captured.body["key_id"]; inBody {
				t.Fatalf("body = %v carries key_id", captured.body)
			}
		})
	}
}

// TestKMSAdmin_ImportKey_BodyCarriesTheRouteNames proves the import body
// carries the material and the algorithm and usages as the route's names.
func TestKMSAdmin_ImportKey_BodyCarriesTheRouteNames(t *testing.T) {
	a, captured := kmsAdapter(t, `{}`)
	err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_ImportKey_FullMethodName,
		&platformv1.ImportKeyRequest{
			KeyMaterial:   []byte("material"),
			WrappingKeyId: "wrap",
			Name:          "kek",
			Description:   "imported",
			Tags:          map[string]string{"env": "prod"},
			KeySpec: &platformv1.KMSKeySpec{
				Algorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256,
				Usage:     []platformv1.KeyUsage{platformv1.KeyUsage_KEY_USAGE_ENCRYPT, platformv1.KeyUsage_KEY_USAGE_DECRYPT},
			},
		}, &platformv1.ImportKeyResponse{})
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	want := map[string]interface{}{
		"key_material": b64("material"), "wrapping_key_id": "wrap", "name": "kek", "description": "imported",
		"algorithm": "AES-256-GCM", "usage": []interface{}{"ENCRYPT", "DECRYPT"},
		"tags": map[string]interface{}{"env": "prod"},
	}
	if !reflect.DeepEqual(captured.body, want) {
		t.Fatalf("body = %v, want %v", captured.body, want)
	}

	a, captured = kmsAdapter(t, `{}`)
	if err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_ImportKey_FullMethodName,
		&platformv1.ImportKeyRequest{KeyMaterial: []byte("m"), Name: "kek"}, &platformv1.ImportKeyResponse{}); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if want := (map[string]interface{}{"key_material": b64("m"), "name": "kek"}); !reflect.DeepEqual(captured.body, want) {
		t.Fatalf("minimal body = %v, want %v", captured.body, want)
	}
}

// TestKMSAdmin_ImportKey_ReplyFillsHandleAndMetadata proves the import
// route's reply fills the handle and metadata.
func TestKMSAdmin_ImportKey_ReplyFillsHandleAndMetadata(t *testing.T) {
	a, _ := kmsAdapter(t, `{"key_id":"k1","version":2,"algorithm":"ECDSA-P256"}`)
	resp := &platformv1.ImportKeyResponse{}
	if err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_ImportKey_FullMethodName,
		&platformv1.ImportKeyRequest{KeyMaterial: []byte("m"), Name: "k1"}, resp); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	key, meta := resp.GetKey(), resp.GetMetadata()
	if key.GetKeyId() != "k1" || key.GetVersion() != 2 ||
		key.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P256 {
		t.Fatalf("key = %v", key)
	}
	if meta.GetKeyId() != "k1" || meta.GetVersion() != 2 ||
		meta.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P256 {
		t.Fatalf("metadata = %v", meta)
	}
	if !resp.GetStatus().GetSuccess() {
		t.Fatalf("status = %v", resp.GetStatus())
	}
}

// TestKMSAdmin_UpdateKeyStatus_StatusTravelsAsItsName proves each settable
// status travels as the route's name, following the daemon's
// platformKMSStatusToSDK, and the version is sent only when set.
func TestKMSAdmin_UpdateKeyStatus_StatusTravelsAsItsName(t *testing.T) {
	cases := []struct {
		status  platformv1.KeyStatus
		version uint64
		want    map[string]interface{}
	}{
		{platformv1.KeyStatus_KEY_STATUS_ENABLED, 0, map[string]interface{}{"status": "ENABLED"}},
		{platformv1.KeyStatus_KEY_STATUS_DISABLED, 2, map[string]interface{}{"status": "DISABLED", "version": float64(2)}},
		{platformv1.KeyStatus_KEY_STATUS_PENDING_DELETION, 0, map[string]interface{}{"status": "PENDING_DELETION"}},
		{platformv1.KeyStatus_KEY_STATUS_DESTROYED, 0, map[string]interface{}{"status": "DELETED"}},
	}
	for _, tc := range cases {
		t.Run(tc.status.String(), func(t *testing.T) {
			a, captured := kmsAdapter(t, `{"key_id":"kek","version":0,"status":"ENABLED"}`)
			err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName,
				&platformv1.UpdateKeyStatusRequest{KeyId: "kek", Version: tc.version, Status: tc.status},
				&platformv1.UpdateKeyStatusResponse{})
			if err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if !reflect.DeepEqual(captured.body, tc.want) {
				t.Fatalf("body = %v, want %v", captured.body, tc.want)
			}
		})
	}
}

// TestKMSAdmin_KeyStatus_ReplyNamesFollowTheDaemonMapping proves each status
// name a reply carries reads as the daemon's sdkStatusToPlatformKMS reads it.
func TestKMSAdmin_KeyStatus_ReplyNamesFollowTheDaemonMapping(t *testing.T) {
	cases := map[string]platformv1.KeyStatus{
		"ENABLED":          platformv1.KeyStatus_KEY_STATUS_ENABLED,
		"ROTATING":         platformv1.KeyStatus_KEY_STATUS_ENABLED,
		"DISABLED":         platformv1.KeyStatus_KEY_STATUS_DISABLED,
		"COMPROMISED":      platformv1.KeyStatus_KEY_STATUS_DISABLED,
		"PENDING_DELETION": platformv1.KeyStatus_KEY_STATUS_PENDING_DELETION,
		"DELETED":          platformv1.KeyStatus_KEY_STATUS_DESTROYED,
		"SOMETHING_NEW":    platformv1.KeyStatus_KEY_STATUS_UNSPECIFIED,
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			a, _ := kmsAdapter(t, `{"key_id":"kek","version":4,"status":"`+name+`"}`)
			resp := &platformv1.UpdateKeyStatusResponse{}
			err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName,
				&platformv1.UpdateKeyStatusRequest{KeyId: "kek", Status: platformv1.KeyStatus_KEY_STATUS_ENABLED}, resp)
			if err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if resp.GetKeyStatus() != want || resp.GetKeyId() != "kek" || resp.GetVersion() != 4 ||
				!resp.GetStatus().GetSuccess() {
				t.Fatalf("reply = %v, want key status %v", resp, want)
			}
		})
	}
}

// TestKMSAdmin_GetKeyVersions_ReplyFillsVersionsAndKeyID proves the versions
// reply fills every version, the key id from the request, and one page.
func TestKMSAdmin_GetKeyVersions_ReplyFillsVersionsAndKeyID(t *testing.T) {
	a, _ := kmsAdapter(t, `{"versions":[`+
		`{"version":1,"status":"DISABLED","algorithm":"ECDSA-P256","created_at":"2026-01-02T03:04:05Z","disabled_at":"2026-02-03T04:05:06Z"},`+
		`{"version":2,"status":"ROTATING","algorithm":"ECDSA-P256","created_at":"2026-02-03T04:05:06Z","disabled_at":"0001-01-01T00:00:00Z"}]}`)
	resp := &platformv1.GetKeyVersionsResponse{}
	if err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_GetKeyVersions_FullMethodName,
		&platformv1.GetKeyVersionsRequest{KeyId: "kek"}, resp); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if resp.GetKeyId() != "kek" || resp.GetHasMore() || resp.GetNextCursor() != "" || len(resp.GetVersions()) != 2 {
		t.Fatalf("reply = %v", resp)
	}
	first, second := resp.GetVersions()[0], resp.GetVersions()[1]
	if first.GetVersion() != 1 || first.GetStatus() != platformv1.KeyStatus_KEY_STATUS_DISABLED ||
		first.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P256 ||
		first.GetCreatedAt() != 1767323045 || first.GetDisabledAt() != 1770091506 {
		t.Fatalf("first = %v", first)
	}
	if second.GetVersion() != 2 || second.GetStatus() != platformv1.KeyStatus_KEY_STATUS_ENABLED ||
		second.GetCreatedAt() != 1770091506 || second.GetDisabledAt() != 0 {
		t.Fatalf("second = %v", second)
	}
}

// TestKMSAdmin_GetKeyVersions_ForwardsPaging proves limit and cursor travel
// as query parameters and the reply's next_cursor and has_more come back.
func TestKMSAdmin_GetKeyVersions_ForwardsPaging(t *testing.T) {
	a, captured := kmsAdapter(t, `{"versions":[{"version":2,"status":"ENABLED"}],"next_cursor":"2","has_more":true}`)
	resp := &platformv1.GetKeyVersionsResponse{}
	if err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_GetKeyVersions_FullMethodName,
		&platformv1.GetKeyVersionsRequest{KeyId: "kek", Limit: 1, Cursor: "1"}, resp); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if captured.method != http.MethodGet || captured.path != "/api/v1/kms/keys/kek/versions" {
		t.Fatalf("request = %s %s", captured.method, captured.path)
	}
	if captured.query.Get("limit") != "1" || captured.query.Get("cursor") != "1" {
		t.Fatalf("query = %v, want limit=1 cursor=1", captured.query)
	}
	if !resp.GetHasMore() || resp.GetNextCursor() != "2" || len(resp.GetVersions()) != 1 {
		t.Fatalf("reply = %v", resp)
	}
}

// TestKMSAdmin_GetKeyVersions_MalformedReply proves a reply the decoder
// cannot read is an error, not an empty list.
func TestKMSAdmin_GetKeyVersions_MalformedReply(t *testing.T) {
	a, _ := kmsAdapter(t, `{"versions":"not a list"}`)
	err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_GetKeyVersions_FullMethodName,
		&platformv1.GetKeyVersionsRequest{KeyId: "kek"}, &platformv1.GetKeyVersionsResponse{})
	if err == nil {
		t.Fatal("a malformed versions reply decoded without error")
	}
}
