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

package rest

import (
	"context"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestKMSKeyReads_BothServersShapes pins ListKeys and GetKey to the bodies the
// two servers send for the same paths: the web service's records (names and
// RFC 3339 times, GetKey's bare) and the daemon listener's pb shape.
func TestKMSKeyReads_BothServersShapes(t *testing.T) {
	const (
		listKeys = platformv1.KeyManagementService_ListKeys_FullMethodName
		getKey   = platformv1.KeyManagementService_GetKey_FullMethodName
		record   = `{"key_id":"k1","name":"kek","algorithm":"AES-256-GCM","version":3,` +
			`"usage":["ENCRYPT","DECRYPT"],"created_at":"2026-01-02T03:04:05Z","rotated_at":"0001-01-01T00:00:00Z"}`
		created = int64(1767323045) // 2026-01-02T03:04:05Z
	)
	aes := platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256
	usage := []platformv1.KeyUsage{
		platformv1.KeyUsage_KEY_USAGE_ENCRYPT,
		platformv1.KeyUsage_KEY_USAGE_DECRYPT,
	}

	cases := []struct {
		name     string
		method   string
		req      proto.Message
		resp     proto.Message
		payload  string
		wantPath string
		want     proto.Message
	}{
		{
			name:     "list from the web service",
			method:   listKeys,
			req:      &platformv1.ListKeysRequest{},
			resp:     &platformv1.ListKeysResponse{},
			payload:  `{"keys":[` + record + `]}`,
			wantPath: "/api/v1/kms/keys",
			want: &platformv1.ListKeysResponse{Keys: []*platformv1.KMSKeyHandle{
				{KeyId: "k1", Version: 3, Algorithm: aes, CreatedAt: created},
			}},
		},
		{
			name:     "empty list",
			method:   listKeys,
			req:      &platformv1.ListKeysRequest{},
			resp:     &platformv1.ListKeysResponse{},
			payload:  `{"keys":[]}`,
			wantPath: "/api/v1/kms/keys",
			want:     &platformv1.ListKeysResponse{},
		},
		{
			name:   "list from the daemon listener",
			method: listKeys,
			req:    &platformv1.ListKeysRequest{},
			resp:   &platformv1.ListKeysResponse{},
			payload: `{"keys":[{"key_id":"k1","version":3,"algorithm":22,"status":1,"created_at":1767323045}],` +
				`"next_cursor":"n","has_more":true,"total_count":2,"timestamp":7}`,
			wantPath: "/api/v1/kms/keys",
			want: &platformv1.ListKeysResponse{
				Keys: []*platformv1.KMSKeyHandle{{
					KeyId: "k1", Version: 3, Algorithm: aes,
					Status: platformv1.KeyStatus_KEY_STATUS_ENABLED, CreatedAt: created,
				}},
				NextCursor: "n", HasMore: true, TotalCount: 2, Timestamp: 7,
			},
		},
		{
			name:     "key from the web service",
			method:   getKey,
			req:      &platformv1.GetKeyRequest{KeyId: "kek"},
			resp:     &platformv1.GetKeyResponse{},
			payload:  record,
			wantPath: "/api/v1/kms/keys/kek",
			want: &platformv1.GetKeyResponse{
				Key: &platformv1.KMSKeyHandle{KeyId: "k1", Version: 3, Algorithm: aes, CreatedAt: created},
				Metadata: &platformv1.KMSKeyMetadata{
					KeyId: "k1", Name: "kek", Version: 3, Algorithm: aes, Usage: usage, CreatedAt: created,
				},
			},
		},
		{
			name:   "key from the daemon listener",
			method: getKey,
			req:    &platformv1.GetKeyRequest{KeyId: "kek"},
			resp:   &platformv1.GetKeyResponse{},
			payload: `{"key":{"key_id":"k1","version":3,"algorithm":22,"status":1,"created_at":1767323045},` +
				`"metadata":{"key_id":"k1","name":"kek","algorithm":22,"status":1,"usage":[1,2],"version":3,` +
				`"exportable":false,"deletion_protection":true,"created_at":1767323045},"timestamp":7}`,
			wantPath: "/api/v1/kms/keys/kek",
			want: &platformv1.GetKeyResponse{
				Key: &platformv1.KMSKeyHandle{
					KeyId: "k1", Version: 3, Algorithm: aes,
					Status: platformv1.KeyStatus_KEY_STATUS_ENABLED, CreatedAt: created,
				},
				Metadata: &platformv1.KMSKeyMetadata{
					KeyId: "k1", Name: "kek", Version: 3, Algorithm: aes, Usage: usage,
					Status: platformv1.KeyStatus_KEY_STATUS_ENABLED, DeletionProtection: true, CreatedAt: created,
				},
				Timestamp: 7,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, captured := kmsAdapter(t, tc.payload)
			if err := a.Connection().Invoke(context.Background(), tc.method, tc.req, tc.resp); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if captured.method != http.MethodGet || captured.path != tc.wantPath {
				t.Errorf("request = %s %s, want GET %s", captured.method, captured.path, tc.wantPath)
			}
			if !proto.Equal(tc.resp, tc.want) {
				t.Errorf("reply = %v, want %v", tc.resp, tc.want)
			}
		})
	}
}
