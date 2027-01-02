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
	"encoding/json"
	"strings"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// kmsKeyAlgorithms reads the algorithm names of the KMS tools. As on gRPC, an
// algorithm the platform API does not name is UNSPECIFIED.
var kmsKeyAlgorithms = map[string]platformv1.KMSKeyAlgorithm{
	"AES-256-GCM":       platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256,
	"CHACHA20-POLY1305": platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_CHACHA20_POLY1305,
	"RSA-2048":          platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_RSA_2048,
	"RSA-4096":          platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_RSA_4096,
	"ECDSA-P256":        platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P256,
	"ECDSA-P384":        platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P384,
	"ED25519":           platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ED25519,
}

// kmsKeyStatuses reads the status names of the KMS tools the way the gRPC
// service maps them: a rotating key is enabled, a compromised one disabled.
var kmsKeyStatuses = map[string]platformv1.KeyStatus{
	"ENABLED":          platformv1.KeyStatus_KEY_STATUS_ENABLED,
	"ROTATING":         platformv1.KeyStatus_KEY_STATUS_ENABLED,
	"DISABLED":         platformv1.KeyStatus_KEY_STATUS_DISABLED,
	"COMPROMISED":      platformv1.KeyStatus_KEY_STATUS_DISABLED,
	"PENDING_DELETION": platformv1.KeyStatus_KEY_STATUS_PENDING_DELETION,
	"DELETED":          platformv1.KeyStatus_KEY_STATUS_DESTROYED,
}

// kmsKeyHandleWire is one key as the KMS tools send it: algorithm and status
// by name, the time as RFC 3339.
type kmsKeyHandleWire struct {
	KeyID     string    `json:"key_id"`
	Version   uint64    `json:"version"`
	Algorithm string    `json:"algorithm"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// kmsListKeysWire is the result of the kms_list_keys tool.
type kmsListKeysWire struct {
	Keys       []*kmsKeyHandleWire `json:"keys"`
	NextCursor string              `json:"next_cursor"`
	HasMore    bool                `json:"has_more"`
	TotalCount int32               `json:"total_count"`
}

func init() {
	mcpReplyDecoders[platformv1.KeyManagementService_ListKeys_FullMethodName] = decodeKMSListKeysResult
	mcpReplyDecoders[platformv1.KeyManagementService_GetKey_FullMethodName] = decodeKMSGetKeyResult
}

// decodeKMSListKeysResult reads the kms_list_keys result.
func decodeKMSListKeysResult(result interface{}, reply interface{}) error {
	out, ok := reply.(*platformv1.ListKeysResponse)
	if !ok || out == nil {
		return ErrUnexpectedReplyType{Method: platformv1.KeyManagementService_ListKeys_FullMethodName}
	}
	var wire kmsListKeysWire
	if err := decodeKMSResult(result, &wire); err != nil {
		return err
	}
	out.Reset()
	for _, key := range wire.Keys {
		if key != nil {
			out.Keys = append(out.Keys, key.toProto())
		}
	}
	out.NextCursor = wire.NextCursor
	out.HasMore = wire.HasMore
	out.TotalCount = wire.TotalCount
	return nil
}

// decodeKMSGetKeyResult reads the kms_get_key result, which is the bare key.
func decodeKMSGetKeyResult(result interface{}, reply interface{}) error {
	out, ok := reply.(*platformv1.GetKeyResponse)
	if !ok || out == nil {
		return ErrUnexpectedReplyType{Method: platformv1.KeyManagementService_GetKey_FullMethodName}
	}
	var wire kmsKeyHandleWire
	if err := decodeKMSResult(result, &wire); err != nil {
		return err
	}
	out.Reset()
	out.Key = wire.toProto()
	return nil
}

// decodeKMSResult decodes a tool result into its wire form.
func decodeKMSResult(result interface{}, wire interface{}) error {
	data, err := resultJSON(result)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, wire); err != nil {
		return ErrUnmarshalFailed{Err: err}
	}
	return nil
}

// toProto converts the key to the handle gRPC sends.
func (k *kmsKeyHandleWire) toProto() *platformv1.KMSKeyHandle {
	handle := &platformv1.KMSKeyHandle{
		KeyId:     k.KeyID,
		Version:   k.Version,
		Algorithm: kmsKeyAlgorithms[strings.ToUpper(k.Algorithm)],
		Status:    kmsKeyStatuses[strings.ToUpper(k.Status)],
	}
	if !k.CreatedAt.IsZero() {
		handle.CreatedAt = k.CreatedAt.Unix()
	}
	return handle
}
