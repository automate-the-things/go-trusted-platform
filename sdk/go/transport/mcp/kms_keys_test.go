// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package mcp

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestKMSKeys_DecodeTheNamesOfTheTools reads the key handles the KMS tools
// send: algorithm and status by name, the time as RFC 3339.
func TestKMSKeys_DecodeTheNamesOfTheTools(t *testing.T) {
	first := map[string]interface{}{
		"key_id": "k1", "version": 3, "algorithm": "AES-256-GCM", "status": "enabled", "created_at": "2026-12-29T00:58:56Z",
	}
	var calls []toolCall
	conn := provisioningTestServer(t, map[string]interface{}{
		"kms_get_key": first,
		"kms_list_keys": map[string]interface{}{
			"keys": []interface{}{first, map[string]interface{}{
				"key_id": "k2", "algorithm": "HMAC-SHA256", "status": "compromised", "created_at": "0001-01-01T00:00:00Z",
			}},
			"total_count": 7, "has_more": true, "next_cursor": "c",
		},
	}, &calls).Connection()

	k1 := &platformv1.KMSKeyHandle{
		KeyId: "k1", Version: 3, CreatedAt: 1798505936,
		Algorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256,
		Status:    platformv1.KeyStatus_KEY_STATUS_ENABLED,
	}
	for _, tc := range []struct {
		method           string
		req, reply, want proto.Message
	}{
		{
			platformv1.KeyManagementService_ListKeys_FullMethodName,
			&platformv1.ListKeysRequest{}, &platformv1.ListKeysResponse{},
			&platformv1.ListKeysResponse{
				Keys: []*platformv1.KMSKeyHandle{k1, {
					KeyId: "k2", Status: platformv1.KeyStatus_KEY_STATUS_DISABLED,
				}},
				TotalCount: 7, HasMore: true, NextCursor: "c",
			},
		},
		{
			platformv1.KeyManagementService_GetKey_FullMethodName,
			&platformv1.GetKeyRequest{KeyId: "k1"}, &platformv1.GetKeyResponse{},
			&platformv1.GetKeyResponse{Key: k1},
		},
	} {
		if err := conn.Invoke(context.Background(), tc.method, tc.req, tc.reply); err != nil {
			t.Errorf("%s: %v", tc.method, err)
			continue
		}
		if !proto.Equal(tc.reply, tc.want) {
			t.Errorf("%s: got  %v\nwant %v", tc.method, tc.reply, tc.want)
		}
	}
}

// TestKMSListKeys_SendsTheCursor asks for two pages: the second call carries
// the cursor of the first reply.
func TestKMSListKeys_SendsTheCursor(t *testing.T) {
	var calls []toolCall
	conn := provisioningTestServer(t, map[string]interface{}{
		"kms_list_keys": map[string]interface{}{"keys": []interface{}{}, "has_more": true, "next_cursor": "2"},
	}, &calls).Connection()

	req := &platformv1.ListKeysRequest{Limit: 2}
	for range 2 {
		var page platformv1.ListKeysResponse
		if err := conn.Invoke(context.Background(), platformv1.KeyManagementService_ListKeys_FullMethodName, req, &page); err != nil {
			t.Fatal(err)
		}
		req.Cursor = page.GetNextCursor()
	}
	if len(calls) != 2 || calls[0].Arguments["cursor"] != nil || calls[1].Arguments["cursor"] != "2" {
		t.Errorf("calls = %v, want the cursor \"2\" in the second alone", calls)
	}
}

func TestKMSKeys_RefuseWhatTheReplyCannotHold(t *testing.T) {
	for _, method := range []string{
		platformv1.KeyManagementService_ListKeys_FullMethodName,
		platformv1.KeyManagementService_GetKey_FullMethodName,
	} {
		var unexpected ErrUnexpectedReplyType
		if err := mcpReplyDecoders[method](map[string]interface{}{}, "reply"); !errors.As(err, &unexpected) || unexpected.Method != method {
			t.Errorf("%s: err = %v, want ErrUnexpectedReplyType", method, err)
		}
	}
	var unmarshal ErrUnmarshalFailed
	if err := decodeKMSListKeysResult(map[string]interface{}{"keys": "many"}, &platformv1.ListKeysResponse{}); !errors.As(err, &unmarshal) {
		t.Errorf("ListKeys: err = %v, want ErrUnmarshalFailed", err)
	}
	if err := decodeKMSGetKeyResult(map[string]interface{}{"version": "x"}, &platformv1.GetKeyResponse{}); !errors.As(err, &unmarshal) {
		t.Errorf("GetKey: err = %v, want ErrUnmarshalFailed", err)
	}
}
