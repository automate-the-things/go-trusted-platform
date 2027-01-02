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
	"encoding/json"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/internal/requesttext"
)

// The KMS key-generation routes (docs/kms/api.md §2 and §4) read algorithms
// and usages as names. encoding/json would send the proto enums as numbers,
// which the routes refuse with 400, so these codecs write the names instead.

// kmsKeyAlgorithmNames maps the proto key algorithm onto the names
// POST /api/v1/kms/keys accepts and returns. An algorithm absent here is one
// the route does not mint.
var kmsKeyAlgorithmNames = map[platformv1.KMSKeyAlgorithm]string{
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256:           "AES-256-GCM",
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_CHACHA20_POLY1305: "CHACHA20-POLY1305",
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_RSA_2048:          "RSA-2048",
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_RSA_4096:          "RSA-4096",
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P256:        "ECDSA-P256",
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P384:        "ECDSA-P384",
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ED25519:           "ED25519",
}

// kmsKeyAlgorithmsByName is kmsKeyAlgorithmNames inverted, for replies.
var kmsKeyAlgorithmsByName = invertKMSKeyAlgorithmNames()

// kmsKeyUsageNames maps the proto key usage onto the names
// POST /api/v1/kms/keys accepts.
var kmsKeyUsageNames = map[platformv1.KeyUsage]string{
	platformv1.KeyUsage_KEY_USAGE_ENCRYPT: "ENCRYPT",
	platformv1.KeyUsage_KEY_USAGE_DECRYPT: "DECRYPT",
	platformv1.KeyUsage_KEY_USAGE_SIGN:    "SIGN",
	platformv1.KeyUsage_KEY_USAGE_VERIFY:  "VERIFY",
	platformv1.KeyUsage_KEY_USAGE_WRAP:    "WRAP",
	platformv1.KeyUsage_KEY_USAGE_UNWRAP:  "UNWRAP",
}

// kmsGeneratedKeyReply is the reply shape of POST /api/v1/kms/keys.
type kmsGeneratedKeyReply struct {
	KeyID              string `json:"key_id"`
	Version            uint64 `json:"version"`
	Algorithm          string `json:"algorithm"`
	Exportable         bool   `json:"exportable"`
	DeletionProtection bool   `json:"deletion_protection"`
}

func init() {
	restRequestEncoders[platformv1.KeyManagementService_GenerateKey_FullMethodName] =
		requestEncoder(platformv1.KeyManagementService_GenerateKey_FullMethodName, encodeKMSGenerateKey)
	restRequestEncoders[platformv1.KeyManagementService_GenerateDataKey_FullMethodName] =
		requestEncoder(platformv1.KeyManagementService_GenerateDataKey_FullMethodName, encodeKMSGenerateDataKey)
	restRequestEncoders[platformv1.KeyManagementService_GenerateWrappedDataKey_FullMethodName] =
		requestEncoder(platformv1.KeyManagementService_GenerateWrappedDataKey_FullMethodName, encodeKMSGenerateWrappedDataKey)
	restRequestEncoders[platformv1.KeyManagementService_ImportKey_FullMethodName] =
		requestEncoder(platformv1.KeyManagementService_ImportKey_FullMethodName, encodeKMSImportKey)
	restRequestEncoders[platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName] =
		requestEncoder(platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName, encodeKMSUpdateKeyStatus)

	restResponseDecoders[platformv1.KeyManagementService_GenerateKey_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_GenerateKey_FullMethodName, decodeKMSGenerateKey)
	restResponseDecoders[platformv1.KeyManagementService_ImportKey_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_ImportKey_FullMethodName, decodeKMSImportKey)
	restResponseDecoders[platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName, decodeKMSUpdateKeyStatus)
	restResponseDecoders[platformv1.KeyManagementService_GetKeyVersions_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_GetKeyVersions_FullMethodName, decodeKMSGetKeyVersions)

	restReplyCompleters[platformv1.KeyManagementService_GetKeyVersions_FullMethodName] = completeKMSGetKeyVersions
}

// encodeKMSGenerateKey flattens the key spec onto the route's top-level
// fields, with the algorithm and usages as names. A text that is not valid
// UTF-8 is refused.
func encodeKMSGenerateKey(req *platformv1.GenerateKeyRequest) (map[string]interface{}, error) {
	if err := requesttext.Check(req); err != nil {
		return nil, err
	}
	body := map[string]interface{}{"name": req.GetName()}
	spec := req.GetKeySpec()
	if alg := spec.GetAlgorithm(); alg != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED {
		name, ok := kmsKeyAlgorithmNames[alg]
		if !ok {
			return nil, ErrKeyAlgorithmNotSupported{Algorithm: alg.String()}
		}
		body["algorithm"] = name
	}
	usages := make([]string, 0, len(spec.GetUsage()))
	for _, usage := range spec.GetUsage() {
		name, ok := kmsKeyUsageNames[usage]
		if !ok {
			return nil, ErrKeyUsageNotSupported{Usage: usage.String()}
		}
		usages = append(usages, name)
	}
	if len(usages) > 0 {
		body["usage"] = usages
	}
	if req.GetDescription() != "" {
		body["description"] = req.GetDescription()
	}
	if len(req.GetTags()) > 0 {
		body["tags"] = req.GetTags()
	}
	if req.GetOwner() != "" {
		body["owner"] = req.GetOwner()
	}
	if spec.GetExportable() {
		body["exportable"] = true
	}
	if spec.GetDeletionProtection() {
		body["deletion_protection"] = true
	}
	return body, nil
}

// encodeKMSGenerateDataKey sends the algorithm as its proto name.
func encodeKMSGenerateDataKey(req *platformv1.GenerateDataKeyRequest) (map[string]interface{}, error) {
	body := map[string]interface{}{"key_id": req.GetKeyId()}
	if err := putKMSDataKeyShape(body, "algorithm", req.GetAlgorithm(), req.GetKeySize(), req.GetContext()); err != nil {
		return nil, err
	}
	return body, nil
}

// encodeKMSGenerateWrappedDataKey sends the key algorithm as its proto name.
// The route takes no wrapping algorithm — the KEK's own applies — so a
// request naming one is refused rather than sent and silently ignored.
func encodeKMSGenerateWrappedDataKey(req *platformv1.GenerateWrappedDataKeyRequest) (map[string]interface{}, error) {
	if alg := req.GetWrappingAlgorithm(); alg != platformv1.WrappingAlgorithm_WRAPPING_ALGORITHM_UNSPECIFIED {
		return nil, ErrWrappingAlgorithmNotSupported{Algorithm: alg.String()}
	}
	body := map[string]interface{}{"wrapping_key_id": req.GetWrappingKeyId()}
	if err := putKMSDataKeyShape(body, "key_algorithm", req.GetKeyAlgorithm(), req.GetKeySize(), req.GetContext()); err != nil {
		return nil, err
	}
	return body, nil
}

// putKMSDataKeyShape writes the fields the two data-key routes share. An
// unspecified algorithm is omitted so the size picks it; a value outside the
// proto enum has no name to send and is refused.
func putKMSDataKeyShape(body map[string]interface{}, algorithmField string, alg platformv1.KMSKeyAlgorithm, keySize int32, keyContext []byte) error {
	if alg != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED {
		name, ok := platformv1.KMSKeyAlgorithm_name[int32(alg)]
		if !ok {
			return ErrKeyAlgorithmNotSupported{Algorithm: alg.String()}
		}
		body[algorithmField] = name
	}
	if keySize != 0 {
		body["key_size"] = keySize
	}
	if len(keyContext) > 0 {
		body["context"] = keyContext
	}
	return nil
}

// decodeKMSGenerateKey reads the route's flat reply into the key handle and
// metadata. An algorithm name the SDK does not know decodes as UNSPECIFIED.
func decodeKMSGenerateKey(raw []byte) (*platformv1.GenerateKeyResponse, error) {
	var reply kmsGeneratedKeyReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return &platformv1.GenerateKeyResponse{
		Status: &platformv1.Status{Success: true},
		Key: &platformv1.KMSKeyHandle{
			KeyId:     reply.KeyID,
			Version:   reply.Version,
			Algorithm: kmsKeyAlgorithmsByName[reply.Algorithm],
		},
		Metadata: &platformv1.KMSKeyMetadata{
			KeyId:              reply.KeyID,
			Algorithm:          kmsKeyAlgorithmsByName[reply.Algorithm],
			Version:            reply.Version,
			Exportable:         reply.Exportable,
			DeletionProtection: reply.DeletionProtection,
		},
	}, nil
}

// encodeKMSImportKey shapes an ImportKey request into the webservice import
// route's body: the material (base64 by encoding/json), the wrapping key,
// name, description, tags, and the algorithm and usages as the names the
// route parses. The route's body has no exportable or deletion_protection
// field, so a request that sets either is refused before the wire rather
// than importing a key without the protection asked for. So is a text that is
// not valid UTF-8. No error carries the key material.
func encodeKMSImportKey(req *platformv1.ImportKeyRequest) (map[string]interface{}, error) {
	spec := req.GetKeySpec()
	if spec.GetExportable() {
		return nil, ErrImportKeySpecNotSupported{Field: "exportable"}
	}
	if spec.GetDeletionProtection() {
		return nil, ErrImportKeySpecNotSupported{Field: "deletion_protection"}
	}
	if err := requesttext.Check(req); err != nil {
		return nil, err
	}
	body := map[string]interface{}{
		"key_material": req.GetKeyMaterial(),
		"name":         req.GetName(),
	}
	if alg := spec.GetAlgorithm(); alg != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED {
		name, ok := kmsKeyAlgorithmNames[alg]
		if !ok {
			return nil, ErrKeyAlgorithmNotSupported{Algorithm: alg.String()}
		}
		body["algorithm"] = name
	}
	usages := make([]string, 0, len(spec.GetUsage()))
	for _, usage := range spec.GetUsage() {
		name, ok := kmsKeyUsageNames[usage]
		if !ok {
			return nil, ErrKeyUsageNotSupported{Usage: usage.String()}
		}
		usages = append(usages, name)
	}
	if len(usages) > 0 {
		body["usage"] = usages
	}
	if req.GetWrappingKeyId() != "" {
		body["wrapping_key_id"] = req.GetWrappingKeyId()
	}
	if req.GetDescription() != "" {
		body["description"] = req.GetDescription()
	}
	if len(req.GetTags()) > 0 {
		body["tags"] = req.GetTags()
	}
	return body, nil
}

// decodeKMSImportKey reads the import route's {key_id, version, algorithm}
// reply, the shape GenerateKey's route also answers.
func decodeKMSImportKey(raw []byte) (*platformv1.ImportKeyResponse, error) {
	var reply kmsGeneratedKeyReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	alg := kmsKeyAlgorithmsByName[reply.Algorithm]
	return &platformv1.ImportKeyResponse{
		Status: &platformv1.Status{Success: true},
		Key: &platformv1.KMSKeyHandle{
			KeyId:     reply.KeyID,
			Version:   reply.Version,
			Algorithm: alg,
		},
		Metadata: &platformv1.KMSKeyMetadata{
			KeyId:     reply.KeyID,
			Algorithm: alg,
			Version:   reply.Version,
		},
	}, nil
}

// kmsKeyStatusNames is the status route's name for each platform.v1 key
// status it can set. It follows the daemon's platformKMSStatusToSDK value for
// value: DESTROYED is the route's DELETED, and UNSPECIFIED and PENDING_IMPORT
// have no name, so a request naming them is refused before the wire.
var kmsKeyStatusNames = map[platformv1.KeyStatus]string{
	platformv1.KeyStatus_KEY_STATUS_ENABLED:          "ENABLED",
	platformv1.KeyStatus_KEY_STATUS_DISABLED:         "DISABLED",
	platformv1.KeyStatus_KEY_STATUS_PENDING_DELETION: "PENDING_DELETION",
	platformv1.KeyStatus_KEY_STATUS_DESTROYED:        "DELETED",
}

// kmsKeyStatusByName reads a status name in a KMS route's reply. It follows
// the daemon's sdkStatusToPlatformKMS: ROTATING reads as ENABLED and
// COMPROMISED as DISABLED; a name not listed reads as UNSPECIFIED.
var kmsKeyStatusByName = map[string]platformv1.KeyStatus{
	"ENABLED":          platformv1.KeyStatus_KEY_STATUS_ENABLED,
	"ROTATING":         platformv1.KeyStatus_KEY_STATUS_ENABLED,
	"DISABLED":         platformv1.KeyStatus_KEY_STATUS_DISABLED,
	"COMPROMISED":      platformv1.KeyStatus_KEY_STATUS_DISABLED,
	"PENDING_DELETION": platformv1.KeyStatus_KEY_STATUS_PENDING_DELETION,
	"DELETED":          platformv1.KeyStatus_KEY_STATUS_DESTROYED,
}

// encodeKMSUpdateKeyStatus shapes an UpdateKeyStatus request into the status
// route's body; the key id travels in the path.
func encodeKMSUpdateKeyStatus(req *platformv1.UpdateKeyStatusRequest) (map[string]interface{}, error) {
	name, ok := kmsKeyStatusNames[req.GetStatus()]
	if !ok {
		return nil, ErrKeyStatusNotSupported{Status: req.GetStatus().String()}
	}
	body := map[string]interface{}{"status": name}
	if req.GetVersion() != 0 {
		body["version"] = req.GetVersion()
	}
	return body, nil
}

// kmsKeyStatusReply is the status route's reply.
type kmsKeyStatusReply struct {
	KeyID   string `json:"key_id"`
	Version uint64 `json:"version"`
	Status  string `json:"status"`
}

// decodeKMSUpdateKeyStatus reads the status route's reply.
func decodeKMSUpdateKeyStatus(raw []byte) (*platformv1.UpdateKeyStatusResponse, error) {
	var reply kmsKeyStatusReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return &platformv1.UpdateKeyStatusResponse{
		Status:    &platformv1.Status{Success: true},
		KeyId:     reply.KeyID,
		Version:   reply.Version,
		KeyStatus: kmsKeyStatusByName[reply.Status],
	}, nil
}

// refuseKMSKeyVersionsPaging is the GetKeyVersions route's body encoder: the
// webservice versions route takes no paging and returns every version, so a
// request with limit or cursor is refused (the adapter answers
// InvalidArgument and sends nothing). A request with neither is sent as is.
func refuseKMSKeyVersionsPaging(body interface{}) (interface{}, error) {
	req, ok := body.(*platformv1.GetKeyVersionsRequest)
	if !ok {
		return body, nil
	}
	switch {
	case req.GetLimit() != 0:
		return nil, ErrKeyVersionsPagingNotSupported{Field: "limit"}
	case req.GetCursor() != "":
		return nil, ErrKeyVersionsPagingNotSupported{Field: "cursor"}
	}
	return body, nil
}

// kmsKeyVersionsReply is the versions route's reply.
type kmsKeyVersionsReply struct {
	Versions []struct {
		Version    uint64    `json:"version"`
		Status     string    `json:"status"`
		Algorithm  string    `json:"algorithm"`
		CreatedAt  time.Time `json:"created_at"`
		DisabledAt time.Time `json:"disabled_at"`
	} `json:"versions"`
}

// decodeKMSGetKeyVersions reads the versions route's reply: every version in
// one page, the RFC 3339 times as Unix seconds (the zero time as 0, as the
// daemon's unixOrZero).
func decodeKMSGetKeyVersions(raw []byte) (*platformv1.GetKeyVersionsResponse, error) {
	var reply kmsKeyVersionsReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	out := &platformv1.GetKeyVersionsResponse{Versions: make([]*platformv1.KMSKeyVersionInfo, 0, len(reply.Versions))}
	for _, v := range reply.Versions {
		out.Versions = append(out.Versions, &platformv1.KMSKeyVersionInfo{
			Version:    v.Version,
			Status:     kmsKeyStatusByName[v.Status],
			Algorithm:  kmsKeyAlgorithmsByName[v.Algorithm],
			CreatedAt:  kmsUnixOrZero(v.CreatedAt),
			DisabledAt: kmsUnixOrZero(v.DisabledAt),
		})
	}
	return out, nil
}

// kmsUnixOrZero is t in Unix seconds, or 0 for the zero time.
func kmsUnixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// completeKMSGetKeyVersions sets the reply's key id from the request; the
// versions route's reply does not carry it.
func completeKMSGetKeyVersions(args, reply interface{}) {
	req, ok := args.(*platformv1.GetKeyVersionsRequest)
	resp, ok2 := reply.(*platformv1.GetKeyVersionsResponse)
	if !ok || !ok2 {
		return
	}
	resp.KeyId = req.GetKeyId()
}

func invertKMSKeyAlgorithmNames() map[string]platformv1.KMSKeyAlgorithm {
	byName := make(map[string]platformv1.KMSKeyAlgorithm, len(kmsKeyAlgorithmNames))
	for alg, name := range kmsKeyAlgorithmNames {
		byName[name] = alg
	}
	return byName
}
