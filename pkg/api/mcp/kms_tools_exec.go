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

package mcp

import (
	"context"
	"encoding/base64"
	"fmt"
	"math"
	"strings"
)

// KMS and secrets tool execution.
//
// dispatchKMSTool routes the kms_* and secret_* tools that are not part of
// the legacy switch in ExecuteTool. It uses map-based dispatch for O(1)
// lookup per project conventions and delegates every operation to the
// ServiceProvider, which is backed by the quicbaas service layer.

// kmsToolHandler executes a single KMS or secrets tool.
type kmsToolHandler func(r *ToolRegistry, ctx context.Context, args map[string]interface{}) (interface{}, error)

// kmsToolDispatch maps tool names to their handlers.
var kmsToolDispatch = map[string]kmsToolHandler{
	// Key management
	"kms_generate_key": (*ToolRegistry).executeKMSGenerateKey,
	"kms_get_key":      (*ToolRegistry).executeKMSGetKey,
	"kms_list_keys":    (*ToolRegistry).executeKMSListKeys,
	"kms_delete_key":   (*ToolRegistry).executeKMSDeleteKey,
	"kms_rotate_key":   (*ToolRegistry).executeKMSRotateKey,

	"kms_export_public_key": (*ToolRegistry).executeKMSExportPublicKey,

	// Random generation
	"kms_random": (*ToolRegistry).executeKMSGenerateRandom,

	// Key lifecycle
	"kms_revoke_key":           (*ToolRegistry).executeKMSRevokeKey,
	"kms_get_key_metadata":     (*ToolRegistry).executeKMSGetKeyMetadata,
	"kms_update_key_metadata":  (*ToolRegistry).executeKMSUpdateKeyMetadata,
	"kms_get_key_policy":       (*ToolRegistry).executeKMSGetKeyPolicy,
	"kms_set_key_policy":       (*ToolRegistry).executeKMSSetKeyPolicy,
	"kms_supported_algorithms": (*ToolRegistry).executeKMSSupportedAlgorithms,
	"kms_backend_status":       (*ToolRegistry).executeKMSBackendStatus,

	// Crypto
	"kms_encrypt": (*ToolRegistry).executeKMSEncrypt,
	"kms_decrypt": (*ToolRegistry).executeKMSDecrypt,
	"kms_verify":  (*ToolRegistry).executeKMSVerify,

	// Hash, HMAC and rewrap
	"kms_hash":        (*ToolRegistry).executeKMSHash,
	"kms_hmac":        (*ToolRegistry).executeKMSHMAC,
	"kms_verify_hmac": (*ToolRegistry).executeKMSVerifyHMAC,
	"kms_rewrap":      (*ToolRegistry).executeKMSRewrap,

	"kms_import_key":        (*ToolRegistry).executeKMSImportKey,
	"kms_update_key_status": (*ToolRegistry).executeKMSUpdateKeyStatus,
	"kms_list_key_versions": (*ToolRegistry).executeKMSListKeyVersions,
	"kms_batch_encrypt":     (*ToolRegistry).executeKMSBatchEncrypt,
	"kms_batch_decrypt":     (*ToolRegistry).executeKMSBatchDecrypt,

	// Secrets
	"secret_store":               (*ToolRegistry).executeSecretStore,
	"secret_get":                 (*ToolRegistry).executeSecretGet,
	"secret_list":                (*ToolRegistry).executeSecretList,
	"secret_delete":              (*ToolRegistry).executeSecretDelete,
	"secret_set_rotation_policy": (*ToolRegistry).executeSecretSetRotationPolicy,
	"secret_get_rotation_policy": (*ToolRegistry).executeSecretGetRotationPolicy,
	"secret_get_version":         (*ToolRegistry).executeSecretGetVersion,
	"secret_list_versions":       (*ToolRegistry).executeSecretListVersions,
	"secret_rotate":              (*ToolRegistry).executeSecretRotate,
	"secret_rollback":            (*ToolRegistry).executeSecretRollback,
	"secret_update_status":       (*ToolRegistry).executeSecretUpdateStatus,
	"secret_get_by_prefix":       (*ToolRegistry).executeSecretGetByPrefix,
	"dek_create":                 (*ToolRegistry).executeDEKCreate,
	"dek_list":                   (*ToolRegistry).executeDEKList,
	"dek_get":                    (*ToolRegistry).executeDEKGet,
	"dek_status":                 (*ToolRegistry).executeDEKStatus,
	"dek_rotate":                 (*ToolRegistry).executeDEKRotate,
	"dek_delete":                 (*ToolRegistry).executeDEKDelete,
}

// dispatchKMSTool routes a KMS or secrets tool by name. It returns
// handled=false when the tool name is not a KMS/secrets tool.
func (r *ToolRegistry) dispatchKMSTool(ctx context.Context, name string, args map[string]interface{}) (interface{}, bool, error) {
	fn, ok := kmsToolDispatch[name]
	if !ok {
		return nil, false, nil
	}
	result, err := fn(r, ctx, args)
	return result, true, err
}

// =============================================================================
// Key Management Executors
// =============================================================================

func (r *ToolRegistry) executeKMSGenerateKey(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	name := getString(args, "name")
	if name == "" {
		return nil, ErrKMSKeyNameRequired
	}

	// The SDK MCP transport adapter JSON-encodes the platform.v1 proto
	// GenerateKeyRequest, which nests algorithm, usage, key_size,
	// exportable and deletion_protection inside a key_spec object with
	// numeric enum values. Flat fields take precedence when both forms
	// are present.
	spec := getMap(args, "key_spec")

	algorithm := getString(args, "algorithm")
	if algorithm == "" && spec != nil {
		name, err := kmsKeyAlgorithmName(spec)
		if err != nil {
			return nil, err
		}
		algorithm = name
	}
	if algorithm == "" {
		return nil, ErrKMSAlgorithmRequired
	}

	usage := getStringSlice(args, "usage")
	if len(usage) == 0 && spec != nil {
		names, err := kmsKeyUsageNames(spec)
		if err != nil {
			return nil, err
		}
		usage = names
	}
	if len(usage) == 0 {
		return nil, ErrKMSKeyUsageRequired
	}

	keySize, err := int32Arg(args, "key_size")
	if err != nil {
		return nil, err
	}
	exportable := getBool(args, "exportable")
	deletionProtection := getBool(args, "deletion_protection")
	if spec != nil {
		specKeySize, err := int32Arg(spec, "key_size")
		if err != nil {
			return nil, err
		}
		if keySize == 0 {
			keySize = specKeySize
		}
		exportable = exportable || getBool(spec, "exportable")
		deletionProtection = deletionProtection || getBool(spec, "deletion_protection")
	}

	req := &KMSCreateKeyRequest{
		Name:               name,
		Description:        getString(args, "description"),
		Algorithm:          algorithm,
		KeyUsage:           usage,
		KeySize:            int(keySize),
		Tags:               getStringMap(args, "tags"),
		Exportable:         exportable,
		DeletionProtection: deletionProtection,
		Owner:              getString(args, "owner"),
	}

	result, err := r.service.KMSCreateKey(ctx, req)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

// kmsKeyAlgorithmNames maps platform.v1 KMSKeyAlgorithm enum values to the
// canonical algorithm names accepted by the KMS service layer.
var kmsKeyAlgorithmNames = map[int]string{
	1:  "RSA-2048",
	2:  "RSA-3072",
	3:  "RSA-4096",
	4:  "ECDSA-P256",
	5:  "ECDSA-P384",
	6:  "ECDSA-P521",
	7:  "ED25519",
	8:  "DILITHIUM2",
	9:  "DILITHIUM3",
	10: "DILITHIUM5",
	20: "AES-128-GCM",
	21: "AES-192-GCM",
	22: "AES-256-GCM",
	23: "CHACHA20-POLY1305",
	30: "HMAC-SHA256",
	31: "HMAC-SHA384",
	32: "HMAC-SHA512",
}

// kmsKeyUsageValueNames maps platform.v1 KeyUsage enum values to the usage
// names accepted by the KMS service layer.
var kmsKeyUsageValueNames = map[int]string{
	1: "encrypt",
	2: "decrypt",
	3: "sign",
	4: "verify",
	5: "wrap",
	6: "unwrap",
	7: "derive",
	8: "generate_mac",
}

// kmsKeyAlgorithmName resolves the algorithm from a proto key_spec object,
// accepting either a string name or a numeric platform.v1 KMSKeyAlgorithm
// enum value.
func kmsKeyAlgorithmName(spec map[string]interface{}) (string, error) {
	if name, ok := spec["algorithm"].(string); ok {
		return name, nil
	}
	number, err := int32Arg(spec, "algorithm")
	if err != nil {
		return "", err
	}
	return kmsKeyAlgorithmNames[int(number)], nil
}

// kmsKeyUsageNames resolves the usage list from a proto key_spec object,
// accepting string names or numeric platform.v1 KeyUsage enum values.
func kmsKeyUsageNames(spec map[string]interface{}) ([]string, error) {
	raw, ok := spec["usage"].([]interface{})
	if !ok {
		return nil, nil
	}
	names := make([]string, 0, len(raw))
	for _, item := range raw {
		if name, ok := item.(string); ok {
			names = append(names, name)
			continue
		}
		number, err := kmsKeyUsageNumber(item)
		if err != nil {
			return nil, err
		}
		if name, ok := kmsKeyUsageValueNames[int(number)]; ok {
			names = append(names, name)
		}
	}
	return names, nil
}

// kmsKeyUsageNumber reads one number of a usage list.
func kmsKeyUsageNumber(item interface{}) (int32, error) {
	return int32Arg(map[string]interface{}{"usage": item}, "usage")
}

// executeKMSGenerateRandom handles the kms_random tool, which the SDK MCP
// transport adapter maps to /platform.v1.KeyManagementService/GenerateRandom.
func (r *ToolRegistry) executeKMSGenerateRandom(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	numBytes, err := int32Arg(args, "num_bytes")
	if err != nil {
		return nil, err
	}
	if numBytes == 0 {
		return nil, ErrKMSNumBytesRequired
	}

	data, err := r.service.KMSGenerateRandom(ctx, int(numBytes))
	if err != nil {
		return nil, err
	}
	// random_bytes mirrors the platform.v1 GenerateRandomResponse proto
	// field so the SDK MCP transport adapter can unmarshal the reply.
	return map[string]interface{}{
		"random_bytes": base64.StdEncoding.EncodeToString(data),
		"num_bytes":    numBytes,
	}, nil
}

func (r *ToolRegistry) executeKMSGetKey(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}
	version, err := versionArg(args, "version")
	if err != nil {
		return nil, err
	}

	result, err := r.service.KMSGetKey(ctx, keyID, version)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSListKeys(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	limit, err := listLimitArg(args)
	if err != nil {
		return nil, err
	}

	result, err := r.service.KMSListKeys(ctx, limit, getString(args, "cursor"))
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSDeleteKey(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}

	if err := r.service.KMSDeleteKey(ctx, keyID); err != nil {
		return nil, err
	}
	return map[string]interface{}{"success": true, "key_id": keyID}, nil
}

func (r *ToolRegistry) executeKMSRotateKey(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}

	result, err := r.service.KMSRotateKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSExportPublicKey(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}
	version, err := versionArg(args, "version")
	if err != nil {
		return nil, err
	}

	result, err := r.service.KMSExportPublicKey(ctx, &KMSExportPublicKeyRequest{
		KeyID:   keyID,
		Format:  getString(args, "format"),
		Version: version,
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

// =============================================================================
// Key Lifecycle Executors
// =============================================================================

func (r *ToolRegistry) executeKMSRevokeKey(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}

	result, err := r.service.KMSRevokeKey(ctx, keyID, getString(args, "reason"))
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSGetKeyMetadata(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}

	result, err := r.service.KMSGetKeyMetadata(ctx, keyID)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSUpdateKeyMetadata(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}

	req := &KMSUpdateKeyMetadataRequest{
		KeyID:       keyID,
		Name:        getString(args, "name"),
		Description: getString(args, "description"),
		Tags:        getStringMap(args, "tags"),
		RemoveTags:  getStringSlice(args, "remove_tags"),
	}

	result, err := r.service.KMSUpdateKeyMetadata(ctx, req)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSGetKeyPolicy(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}

	result, err := r.service.KMSGetKeyPolicy(ctx, keyID)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSSetKeyPolicy(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}
	expiresAt, err := uintArgUpTo(args, "expires_at", math.MaxInt64)
	if err != nil {
		return nil, err
	}
	maxUsageCount, err := optionalUint64Arg(args, "max_usage_count")
	if err != nil {
		return nil, err
	}

	req := &KMSSetKeyPolicyRequest{
		KeyID:             keyID,
		AllowedOperations: getStringSlice(args, "allowed_operations"),
		AllowedPrincipals: getStringSlice(args, "allowed_principals"),
		DeniedPrincipals:  getStringSlice(args, "denied_principals"),
		ExpiresAt:         int64(expiresAt),
		RotationRequired:  getBool(args, "rotation_required"),
		MaxUsageCount:     maxUsageCount,
		RequireMFA:        getBool(args, "require_mfa"),
	}

	result, err := r.service.KMSSetKeyPolicy(ctx, req)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSSupportedAlgorithms(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	algorithms, err := r.service.KMSGetSupportedAlgorithms(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{"algorithms": algorithms}, nil
}

func (r *ToolRegistry) executeKMSBackendStatus(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	result, err := r.service.KMSBackendStatus(ctx)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

// =============================================================================
// Crypto Executors
// =============================================================================

func (r *ToolRegistry) executeKMSEncrypt(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}
	plaintext, err := decodeBase64Arg(args, "plaintext", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, ErrKMSPlaintextRequired
	}
	aad, err := decodeBase64Arg(args, "context", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	nonce, err := decodeBase64Arg(args, "nonce", invalidKMSBase64)
	if err != nil {
		return nil, err
	}

	result, err := r.service.KMSEncrypt(ctx, &KMSEncryptRequest{
		KeyID:     keyID,
		Plaintext: plaintext,
		Context:   aad,
		Nonce:     nonce,
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSDecrypt(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}
	ciphertext, err := decodeBase64Arg(args, "ciphertext", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, ErrKMSCiphertextRequired
	}
	aad, err := decodeBase64Arg(args, "context", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	nonce, err := decodeBase64Arg(args, "nonce", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	keyVersion, err := intVersionArg(args, "key_version")
	if err != nil {
		return nil, err
	}

	result, err := r.service.KMSDecrypt(ctx, &KMSDecryptRequest{
		KeyID:      keyID,
		Ciphertext: ciphertext,
		Nonce:      nonce,
		Context:    aad,
		KeyVersion: keyVersion,
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSVerify(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}
	message, err := decodeBase64Arg(args, "message", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	if len(message) == 0 {
		return nil, ErrKMSMessageRequired
	}
	signature, err := decodeBase64Arg(args, "signature", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	if len(signature) == 0 {
		return nil, ErrKMSSignatureRequired
	}

	hashAlgorithm, err := signHashAlgorithmName(args)
	if err != nil {
		return nil, err
	}
	keyVersion, err := intVersionArg(args, "key_version")
	if err != nil {
		return nil, err
	}

	result, err := r.service.KMSVerify(ctx, &KMSVerifyRequest{
		KeyID:         keyID,
		Message:       message,
		Signature:     signature,
		HashAlgorithm: hashAlgorithm,
		KeyVersion:    keyVersion,
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

// =============================================================================
// Secrets Executors
// =============================================================================

func (r *ToolRegistry) executeSecretStore(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	secretID := getString(args, "secret_id")
	if secretID == "" {
		return nil, ErrSecretIDRequired
	}
	data, err := decodeBase64Arg(args, "data", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, ErrSecretDataRequired
	}

	result, err := r.service.SecretStore(ctx, &SecretStoreRequest{
		SecretID: secretID,
		Data:     data,
		Metadata: getStringMap(args, "metadata"),
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeSecretGet(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	secretID := getString(args, "secret_id")
	if secretID == "" {
		return nil, ErrSecretIDRequired
	}
	version, err := versionArg(args, "version")
	if err != nil {
		return nil, err
	}

	result, err := r.service.SecretGet(ctx, secretID, version)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeSecretList(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	limit, err := listLimitArg(args)
	if err != nil {
		return nil, err
	}

	result, err := r.service.SecretList(ctx, limit)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeSecretDelete(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	secretID := getString(args, "secret_id")
	if secretID == "" {
		return nil, ErrSecretIDRequired
	}

	if err := r.service.SecretDelete(ctx, secretID); err != nil {
		return nil, err
	}
	return map[string]interface{}{"success": true, "secret_id": secretID}, nil
}

func (r *ToolRegistry) executeSecretSetRotationPolicy(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	secretID := getString(args, "secret_id")
	if secretID == "" {
		return nil, ErrSecretIDRequired
	}
	intervalSeconds, err := uintArgUpTo(args, "interval_seconds", maxDurationSeconds)
	if err != nil {
		return nil, err
	}
	retainVersions, err := int32Arg(args, "retain_versions")
	if err != nil {
		return nil, err
	}

	result, err := r.service.SecretSetRotationPolicy(ctx, &SecretSetRotationPolicyRequest{
		SecretID:        secretID,
		Enabled:         getBool(args, "enabled"),
		IntervalSeconds: int64(intervalSeconds),
		RetainVersions:  int(retainVersions),
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeSecretGetRotationPolicy(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	secretID := getString(args, "secret_id")
	if secretID == "" {
		return nil, ErrSecretIDRequired
	}

	result, err := r.service.SecretGetRotationPolicy(ctx, secretID)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeSecretGetVersion(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	secretID := getString(args, "secret_id")
	if secretID == "" {
		return nil, ErrSecretIDRequired
	}
	version, err := versionArg(args, "version")
	if err != nil {
		return nil, err
	}
	if version == 0 {
		return nil, ErrSecretVersionRequired
	}

	result, err := r.service.SecretGetVersion(ctx, secretID, version)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeSecretListVersions(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	secretID := getString(args, "secret_id")
	if secretID == "" {
		return nil, ErrSecretIDRequired
	}
	limit, err := int32Arg(args, "limit")
	if err != nil {
		return nil, err
	}

	result, err := r.service.SecretListVersions(ctx, secretID, int(limit))
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeSecretRotate(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	secretID := getString(args, "secret_id")
	if secretID == "" {
		return nil, ErrSecretIDRequired
	}
	newData, err := decodeBase64Arg(args, "new_data", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	if len(newData) == 0 {
		return nil, ErrSecretDataRequired
	}

	result, err := r.service.SecretRotate(ctx, &SecretRotateRequest{
		SecretID: secretID,
		NewData:  newData,
		Metadata: getStringMap(args, "metadata"),
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeSecretRollback(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	secretID := getString(args, "secret_id")
	if secretID == "" {
		return nil, ErrSecretIDRequired
	}
	targetVersion, err := versionArg(args, "target_version")
	if err != nil {
		return nil, err
	}
	if targetVersion == 0 {
		return nil, ErrSecretVersionRequired
	}

	result, err := r.service.SecretRollback(ctx, secretID, targetVersion)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeSecretUpdateStatus(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	secretID := getString(args, "secret_id")
	if secretID == "" {
		return nil, ErrSecretIDRequired
	}
	status := getString(args, "status")
	if status == "" {
		return nil, ErrSecretStatusRequired
	}

	result, err := r.service.SecretUpdateStatus(ctx, secretID, status)
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeSecretGetByPrefix(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	prefix := getString(args, "prefix")
	if prefix == "" {
		return nil, ErrSecretPrefixRequired
	}
	limit, err := int32Arg(args, "limit")
	if err != nil {
		return nil, err
	}

	result, err := r.service.SecretGetByPrefix(ctx, prefix, getBool(args, "include_data"), int(limit), getString(args, "cursor"))
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

// invalidKMSBase64 is the error of a KMS tool argument that is not base64.
func invalidKMSBase64(key string, cause error) error {
	return &KMSError{
		Code:    "KMS_INVALID_BASE64",
		Message: fmt.Sprintf("%s must be base64 encoded: %v", key, cause),
	}
}

// versionArg reads an optional key version argument; zero means absent.
// A negative version is refused with ErrKMSVersionNegative.
func versionArg(args map[string]interface{}, key string) (uint64, error) {
	version, err := optionalUint64Arg(args, key)
	if err != nil {
		if strings.HasPrefix(strings.TrimSpace(fmt.Sprint(args[key])), "-") {
			return 0, ErrInvalidArgument{Msg: key + " must be a non-negative integer", Cause: ErrKMSVersionNegative}
		}
		return 0, err
	}
	return version, nil
}

// intVersionArg is versionArg for a request with an int version field.
func intVersionArg(args map[string]interface{}, key string) (int, error) {
	if _, err := versionArg(args, key); err != nil {
		return 0, err
	}
	version, err := uintArgUpTo(args, key, math.MaxInt)
	return int(version), err
}

// listLimitArg reads the optional page size of a list tool; a missing or zero
// one is 50.
func listLimitArg(args map[string]interface{}) (int, error) {
	limit, err := int32Arg(args, "limit")
	if err != nil {
		return 0, err
	}
	if limit == 0 {
		limit = 50
	}
	return int(limit), nil
}

func (r *ToolRegistry) executeKMSHash(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	data, err := decodeBase64Arg(args, "data", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, ErrKMSDataRequired
	}
	algorithm, err := int32Arg(args, "algorithm")
	if err != nil {
		return nil, err
	}

	result, err := r.service.KMSHash(ctx, &KMSHashRequest{
		Data:          data,
		HashAlgorithm: algorithm,
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSHMAC(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}
	message, err := decodeBase64Arg(args, "message", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	if len(message) == 0 {
		return nil, ErrKMSMessageRequired
	}
	hashAlgorithm, err := int32Arg(args, "hash_algorithm")
	if err != nil {
		return nil, err
	}

	result, err := r.service.KMSHMAC(ctx, &KMSHMACRequest{
		KeyID:         keyID,
		Message:       message,
		HashAlgorithm: hashAlgorithm,
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSVerifyHMAC(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}
	message, err := decodeBase64Arg(args, "message", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	if len(message) == 0 {
		return nil, ErrKMSMessageRequired
	}
	mac, err := decodeBase64Arg(args, "hmac", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	if len(mac) == 0 {
		return nil, ErrKMSHMACRequired
	}
	keyVersion, err := versionArg(args, "key_version")
	if err != nil {
		return nil, err
	}
	hashAlgorithm, err := int32Arg(args, "hash_algorithm")
	if err != nil {
		return nil, err
	}

	result, err := r.service.KMSVerifyHMAC(ctx, &KMSVerifyHMACRequest{
		KeyID:         keyID,
		Message:       message,
		HMAC:          mac,
		HashAlgorithm: hashAlgorithm,
		KeyVersion:    keyVersion,
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSRewrap(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}
	ciphertext, err := decodeBase64Arg(args, "ciphertext", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, ErrKMSCiphertextRequired
	}
	aad, err := decodeBase64Arg(args, "context", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	nonce, err := decodeBase64Arg(args, "nonce", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	sourceVersion, err := versionArg(args, "source_version")
	if err != nil {
		return nil, err
	}

	// A non-zero source_version is passed on so the shared backend refuses
	// it with the same typed error gRPC, QUIC and REST return.
	result, err := r.service.KMSRewrap(ctx, &KMSRewrapRequest{
		KeyID:         keyID,
		Ciphertext:    ciphertext,
		Context:       aad,
		Nonce:         nonce,
		SourceVersion: sourceVersion,
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSImportKey(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	material, err := decodeBase64Arg(args, "key_material", invalidKMSBase64)
	if err != nil {
		return nil, err
	}
	if len(material) == 0 {
		return nil, ErrKMSKeyMaterialRequired
	}
	spec := getMap(args, "key_spec")
	if spec == nil {
		return nil, ErrKMSKeySpecRequired
	}

	algorithm, err := int32Arg(spec, "algorithm")
	if err != nil {
		return nil, err
	}
	keySize, err := int32Arg(spec, "key_size")
	if err != nil {
		return nil, err
	}
	rawUsage, _ := spec["usage"].([]interface{})
	usage := make([]int32, len(rawUsage))
	for i, item := range rawUsage {
		if usage[i], err = kmsKeyUsageNumber(item); err != nil {
			return nil, err
		}
	}

	result, err := r.service.KMSImportKey(ctx, &KMSImportKeyRequest{
		Name:               getString(args, "name"),
		Description:        getString(args, "description"),
		KeyMaterial:        material,
		WrappingKeyID:      getString(args, "wrapping_key_id"),
		Algorithm:          algorithm,
		KeySize:            keySize,
		Usage:              usage,
		Exportable:         getBool(spec, "exportable"),
		DeletionProtection: getBool(spec, "deletion_protection"),
		Tags:               getStringMap(args, "tags"),
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSUpdateKeyStatus(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}
	version, err := versionArg(args, "version")
	if err != nil {
		return nil, err
	}
	keyStatus, err := int32Arg(args, "status")
	if err != nil {
		return nil, err
	}

	// An unknown status number is passed on so the shared backend refuses
	// it with the same typed error gRPC returns.
	result, err := r.service.KMSUpdateKeyStatus(ctx, &KMSUpdateKeyStatusRequest{
		KeyID:   keyID,
		Version: version,
		Status:  keyStatus,
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSListKeyVersions(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return nil, ErrKMSKeyIDRequired
	}
	limit, err := int32Arg(args, "limit")
	if err != nil {
		return nil, err
	}

	result, err := r.service.KMSListKeyVersions(ctx, &KMSListKeyVersionsRequest{
		KeyID:  keyID,
		Limit:  limit,
		Cursor: getString(args, "cursor"),
	})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSBatchEncrypt(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID, rawItems, err := batchArgs(args)
	if err != nil {
		return nil, err
	}

	items := make([]KMSBatchEncryptItem, len(rawItems))
	for i, raw := range rawItems {
		plaintext, err := decodeBase64Arg(raw, "plaintext", invalidKMSBase64)
		if err != nil {
			return nil, err
		}
		aad, err := decodeBase64Arg(raw, "context", invalidKMSBase64)
		if err != nil {
			return nil, err
		}
		nonce, err := decodeBase64Arg(raw, "nonce", invalidKMSBase64)
		if err != nil {
			return nil, err
		}
		items[i] = KMSBatchEncryptItem{
			ItemID:    getString(raw, "item_id"),
			Plaintext: plaintext,
			Context:   aad,
			Nonce:     nonce,
		}
	}

	result, err := r.service.KMSBatchEncrypt(ctx, &KMSBatchEncryptRequest{KeyID: keyID, Items: items})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

func (r *ToolRegistry) executeKMSBatchDecrypt(ctx context.Context, args map[string]interface{}) (interface{}, error) {
	keyID, rawItems, err := batchArgs(args)
	if err != nil {
		return nil, err
	}

	items := make([]KMSBatchDecryptItem, len(rawItems))
	for i, raw := range rawItems {
		ciphertext, err := decodeBase64Arg(raw, "ciphertext", invalidKMSBase64)
		if err != nil {
			return nil, err
		}
		aad, err := decodeBase64Arg(raw, "context", invalidKMSBase64)
		if err != nil {
			return nil, err
		}
		nonce, err := decodeBase64Arg(raw, "nonce", invalidKMSBase64)
		if err != nil {
			return nil, err
		}
		keyVersion, err := versionArg(raw, "key_version")
		if err != nil {
			return nil, err
		}
		items[i] = KMSBatchDecryptItem{
			ItemID:     getString(raw, "item_id"),
			Ciphertext: ciphertext,
			Context:    aad,
			Nonce:      nonce,
			KeyVersion: keyVersion,
		}
	}

	result, err := r.service.KMSBatchDecrypt(ctx, &KMSBatchDecryptRequest{KeyID: keyID, Items: items})
	if err != nil {
		return nil, err
	}
	return marshalResult(result)
}

// batchArgs reads the key_id and items arguments the batch tools share and
// applies the gRPC limits: a key ID, one to kmsMaxBatchItems items, and every
// item an object.
func batchArgs(args map[string]interface{}) (string, []map[string]interface{}, error) {
	keyID := getString(args, "key_id")
	if keyID == "" {
		return "", nil, ErrKMSKeyIDRequired
	}
	rawItems, _ := args["items"].([]interface{})
	if len(rawItems) == 0 {
		return "", nil, ErrKMSBatchItemsRequired
	}
	if len(rawItems) > kmsMaxBatchItems {
		return "", nil, ErrKMSBatchTooLarge
	}
	items := make([]map[string]interface{}, len(rawItems))
	for i, raw := range rawItems {
		item, ok := raw.(map[string]interface{})
		if !ok {
			return "", nil, ErrKMSBatchItemInvalid
		}
		items[i] = item
	}
	return keyID, items, nil
}
