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

//go:build codec_msgpack

package daemon

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// =============================================================================
// KMS Handler Tests - Error Paths and Edge Cases
// =============================================================================

// TestHandleKMSImportKey_DecodingError tests decoding failure path
func TestHandleKMSImportKey_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSImportKey,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSImportKey_ServiceError tests service failure path
func TestHandleKMSImportKey_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("import failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	importReq := KMSImportKeyRequest{
		KeyMaterial: []byte("raw-key-material-32-bytes-long!!"),
		Name:        "imported-key",
	}

	payload, err := quicwire.EncodePayload(importReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSImportKey,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSExportKey_DecodingError tests decoding failure path
func TestHandleKMSExportKey_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSExportKey,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSExportKey_ServiceError tests service failure path
func TestHandleKMSExportKey_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("export failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	exportReq := KMSExportKeyRequest{
		KeyId:             "export-key",
		WrappingKeyId:     "wrapping-key",
		WrappingAlgorithm: int32(platformv1.WrappingAlgorithm_WRAPPING_ALGORITHM_AES_KWP),
		Format:            int32(platformv1.KeyExportFormat_KEY_EXPORT_FORMAT_RAW),
		Version:           1,
	}

	payload, err := quicwire.EncodePayload(exportReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSExportKey,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSDeleteKey_DecodingError tests decoding failure path
func TestHandleKMSDeleteKey_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSDeleteKey,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSDeleteKey_ServiceError tests service failure path
func TestHandleKMSDeleteKey_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("delete failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	deleteReq := KMSDeleteKeyRequest{
		KeyId:             "delete-me",
		PendingWindowDays: 7,
		Force:             true,
	}

	payload, err := quicwire.EncodePayload(deleteReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSDeleteKey,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSRotateKey_DecodingError tests decoding failure path
func TestHandleKMSRotateKey_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSRotateKey,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSRotateKey_ServiceError tests service failure path
func TestHandleKMSRotateKey_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("rotate failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	rotateReq := KMSRotateKeyRequest{
		KeyId:            "rotate-me",
		RetainOldVersion: true,
	}

	payload, err := quicwire.EncodePayload(rotateReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSRotateKey,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSUpdateKeyStatus_DecodingError tests decoding failure path
func TestHandleKMSUpdateKeyStatus_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSUpdateKeyStatus,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSUpdateKeyStatus_ServiceError tests service failure path
func TestHandleKMSUpdateKeyStatus_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("update status failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	updateReq := KMSUpdateKeyStatusRequest{
		KeyId:   "status-key",
		Version: 1,
		Status:  int32(platformv1.KeyStatus_KEY_STATUS_DISABLED),
	}

	payload, err := quicwire.EncodePayload(updateReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSUpdateKeyStatus,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSGenerateRandom_DecodingError tests decoding failure path
func TestHandleKMSGenerateRandom_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGenerateRandom,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSGenerateRandom_ServiceError tests service failure path
func TestHandleKMSGenerateRandom_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("random generation failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	randomReq := KMSGenerateRandomRequest{
		NumBytes: 32,
	}

	payload, err := quicwire.EncodePayload(randomReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGenerateRandom,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSHash_DecodingError tests decoding failure path
func TestHandleKMSHash_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSHash,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSHash_ServiceError tests service failure path
func TestHandleKMSHash_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("hash failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	hashReq := KMSHashRequest{
		Data:      []byte("data to hash"),
		Algorithm: int32(platformv1.HashAlgorithm_HASH_ALGORITHM_SHA256),
	}

	payload, err := quicwire.EncodePayload(hashReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSHash,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSGenerateDataKey_DecodingError tests decoding failure path
func TestHandleKMSGenerateDataKey_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockCrypto := newMockCryptoService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS), WithQUICCryptoService(mockCrypto))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGenerateDataKey,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSGenerateDataKey_ServiceError tests service failure path
func TestHandleKMSGenerateDataKey_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockCrypto := newMockCryptoService()
	mockCrypto.shouldErr = true
	mockCrypto.errToReturn = errors.New("data key generation failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS), WithQUICCryptoService(mockCrypto))
	ctx := context.Background()

	dataKeyReq := KMSGenerateDataKeyQUICRequest{
		KeyId:     "kek-key",
		Algorithm: int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256),
	}

	payload, err := quicwire.EncodePayload(dataKeyReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGenerateDataKey,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSGenerateWrappedDataKey_DecodingError tests decoding failure path
func TestHandleKMSGenerateWrappedDataKey_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockCrypto := newMockCryptoService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS), WithQUICCryptoService(mockCrypto))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGenerateWrappedDataKey,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSGenerateWrappedDataKey_ServiceError tests service failure path
func TestHandleKMSGenerateWrappedDataKey_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockCrypto := newMockCryptoService()
	mockCrypto.shouldErr = true
	mockCrypto.errToReturn = errors.New("wrapped data key generation failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS), WithQUICCryptoService(mockCrypto))
	ctx := context.Background()

	wrappedReq := KMSGenerateWrappedDataKeyQUICRequest{
		WrappingKeyId: "kek-key",
		KeyAlgorithm:  int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256),
	}

	payload, err := quicwire.EncodePayload(wrappedReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGenerateWrappedDataKey,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// =============================================================================
// Additional Edge Case Tests
// =============================================================================

// TestHandleKMSGenerateKey_DecodingError tests decoding failure path
func TestHandleKMSGenerateKey_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGenerateKey,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSGetKey_DecodingError tests decoding failure path
func TestHandleKMSGetKey_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGetKey,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSListKeys_DecodingError tests decoding failure path when payload is present
func TestHandleKMSListKeys_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSListKeys,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSListKeys_ServiceError tests service failure path
func TestHandleKMSListKeys_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("list failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSListKeys,
		Payload: nil,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSGetKeyVersions_DecodingError tests decoding failure path
func TestHandleKMSGetKeyVersions_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGetKeyVersions,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSGetKeyVersions_ServiceError tests service failure path
func TestHandleKMSGetKeyVersions_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("list versions failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	versionsReq := KMSGetKeyVersionsRequest{
		KeyId: "versioned-key",
		Limit: 10,
	}

	payload, err := quicwire.EncodePayload(versionsReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGetKeyVersions,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSEncrypt_DecodingError tests decoding failure path
func TestHandleKMSEncrypt_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSEncrypt,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSEncrypt_ServiceError tests service failure path
func TestHandleKMSEncrypt_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("encrypt failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	encryptReq := KMSEncryptRequest{
		KeyId:     "encrypt-key",
		Plaintext: []byte("secret data"),
	}

	payload, err := quicwire.EncodePayload(encryptReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSEncrypt,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSDecrypt_DecodingError tests decoding failure path
func TestHandleKMSDecrypt_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSDecrypt,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSDecrypt_ServiceError tests service failure path
func TestHandleKMSDecrypt_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("decrypt failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	decryptReq := KMSDecryptRequest{
		KeyId:      "decrypt-key",
		Ciphertext: []byte("encrypted-data"),
	}

	payload, err := quicwire.EncodePayload(decryptReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSDecrypt,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSSign_DecodingError tests decoding failure path
func TestHandleKMSSign_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSSign,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSSign_ServiceError tests service failure path
func TestHandleKMSSign_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("sign failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	signReq := KMSSignRequest{
		KeyId:   "sign-key",
		Message: []byte("message to sign"),
	}

	payload, err := quicwire.EncodePayload(signReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSSign,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSVerify_DecodingError tests decoding failure path
func TestHandleKMSVerify_DecodingError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSVerify,
		Payload: []byte{0xFF, 0xFE, 0xFD}, // Invalid msgpack data
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
}

// TestHandleKMSVerify_ServiceError tests service failure path
func TestHandleKMSVerify_ServiceError(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockKMS.shouldErr = true
	mockKMS.errToReturn = errors.New("verify failed")
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	verifyReq := KMSVerifyRequest{
		KeyId:     "verify-key",
		Message:   []byte("message"),
		Signature: []byte("signature"),
	}

	payload, err := quicwire.EncodePayload(verifyReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSVerify,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInternalError, resp.Status)
}

// TestHandleKMSOperation_UnknownOpcode tests unknown opcode handling
func TestHandleKMSOperation_UnknownOpcode(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	// Use an opcode in the KMS range but not defined
	req := &quicwire.Request{
		Opcode:  0xCF, // Unused KMS opcode
		Payload: nil,
	}
	resp := handler.handleKMSOperation(ctx, req)

	assert.Equal(t, quicwire.StatusNotImplemented, resp.Status)
}
