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

// Reading KMS keys over REST: ListKeys and GetKey.
//
// Two servers answer the same paths with different bodies. The daemon's REST
// listener (pkg/api/rest) sends the pb shape: enum numbers, Unix seconds, and
// GetKey's key under "key". The web service (pkg/webservice/v1/rest/kms) sends
// key records: the algorithm and usages by name, RFC 3339 times, and GetKey's
// record bare. protojson refuses the times and, with DiscardUnknown, drops the
// bare record without an error, so the web service's records are read here.

import (
	"encoding/json"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// kmsKeyRecord is one key as the web service's key routes send it.
type kmsKeyRecord struct {
	KeyID     string    `json:"key_id"`
	Name      string    `json:"name"`
	Algorithm string    `json:"algorithm"`
	Version   uint64    `json:"version"`
	Usage     []string  `json:"usage"`
	CreatedAt time.Time `json:"created_at"`
}

// kmsKeyUsagesByName is kmsKeyUsageNames inverted, for replies.
var kmsKeyUsagesByName = invertKMSKeyUsageNames()

func init() {
	restResponseDecoders[platformv1.KeyManagementService_ListKeys_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_ListKeys_FullMethodName, decodeKMSListKeys)
	restResponseDecoders[platformv1.KeyManagementService_GetKey_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_GetKey_FullMethodName, decodeKMSGetKey)
}

// decodeKMSListKeys reads either server's list. The web service names the
// algorithm; the daemon's listener sends its number.
func decodeKMSListKeys(raw []byte) (*platformv1.ListKeysResponse, error) {
	var probe struct {
		Keys []struct {
			Algorithm json.RawMessage `json:"algorithm"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	if len(probe.Keys) == 0 || !isJSONString(probe.Keys[0].Algorithm) {
		out := &platformv1.ListKeysResponse{}
		if err := reportJSON.Unmarshal(raw, out); err != nil {
			return nil, ErrUnmarshalFailed{Err: err}
		}
		return out, nil
	}

	var reply struct {
		Keys []kmsKeyRecord `json:"keys"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	out := &platformv1.ListKeysResponse{Keys: make([]*platformv1.KMSKeyHandle, 0, len(reply.Keys))}
	for _, key := range reply.Keys {
		out.Keys = append(out.Keys, key.handle())
	}
	return out, nil
}

// decodeKMSGetKey reads either server's key. The web service sends the record
// bare; the daemon's listener sends the pb shape, with the key under "key".
func decodeKMSGetKey(raw []byte) (*platformv1.GetKeyResponse, error) {
	var probe struct {
		Algorithm json.RawMessage `json:"algorithm"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	if !isJSONString(probe.Algorithm) {
		out := &platformv1.GetKeyResponse{}
		if err := reportJSON.Unmarshal(raw, out); err != nil {
			return nil, ErrUnmarshalFailed{Err: err}
		}
		return out, nil
	}

	var key kmsKeyRecord
	if err := json.Unmarshal(raw, &key); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return &platformv1.GetKeyResponse{Key: key.handle(), Metadata: key.metadata()}, nil
}

// handle is the record as a key handle. The record has no key status, so the
// handle's stays unspecified.
func (k kmsKeyRecord) handle() *platformv1.KMSKeyHandle {
	return &platformv1.KMSKeyHandle{
		KeyId:     k.KeyID,
		Version:   k.Version,
		Algorithm: kmsKeyAlgorithmsByName[k.Algorithm],
		CreatedAt: kmsUnixOrZero(k.CreatedAt),
	}
}

// metadata is the record as key metadata. A usage with no pb value is left
// out.
func (k kmsKeyRecord) metadata() *platformv1.KMSKeyMetadata {
	usages := make([]platformv1.KeyUsage, 0, len(k.Usage))
	for _, name := range k.Usage {
		if usage, ok := kmsKeyUsagesByName[name]; ok {
			usages = append(usages, usage)
		}
	}
	return &platformv1.KMSKeyMetadata{
		KeyId:     k.KeyID,
		Name:      k.Name,
		Algorithm: kmsKeyAlgorithmsByName[k.Algorithm],
		Usage:     usages,
		Version:   k.Version,
		CreatedAt: kmsUnixOrZero(k.CreatedAt),
	}
}

// isJSONString reports whether raw is a JSON string.
func isJSONString(raw json.RawMessage) bool {
	return len(raw) > 0 && raw[0] == '"'
}

func invertKMSKeyUsageNames() map[string]platformv1.KeyUsage {
	byName := make(map[string]platformv1.KeyUsage, len(kmsKeyUsageNames))
	for usage, name := range kmsKeyUsageNames {
		byName[name] = usage
	}
	return byName
}
