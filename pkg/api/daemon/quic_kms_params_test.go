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

	pb "github.com/jeremyhahn/go-quicbaas/api/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	kmssdk "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/kms"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// TestHandleKMSImportKey_WithKeySpec tests import with key spec
func TestHandleKMSImportKey_WithKeySpec(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	importReq := KMSImportKeyRequest{
		KeyMaterial:   []byte("raw-key-material-32-bytes-long!!"),
		Name:          "imported-key-with-spec",
		Description:   "Imported with full key spec",
		WrappingKeyId: "wrapping-key-123",
		KeySpec: &KMSKeySpecRequest{
			Algorithm: int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256),
			KeySize:   256,
			Usage: []int32{
				int32(platformv1.KeyUsage_KEY_USAGE_ENCRYPT),
				int32(platformv1.KeyUsage_KEY_USAGE_DECRYPT),
			},
			Exportable:         true,
			DeletionProtection: true,
		},
		Tags: map[string]string{"env": "test"},
	}

	payload, err := quicwire.EncodePayload(importReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSImportKey,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusOK, resp.Status)
}

// TestHandleKMSGenerateRandom_NegativeNumBytes tests negative num_bytes validation
func TestHandleKMSGenerateRandom_NegativeNumBytes(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	randomReq := KMSGenerateRandomRequest{
		NumBytes: -5,
	}

	payload, err := quicwire.EncodePayload(randomReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGenerateRandom,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidArgument, resp.Status)
}

// TestHandleKMSHash_DifferentAlgorithms tests various hash algorithms
func TestHandleKMSHash_DifferentAlgorithms(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	supported := []platformv1.HashAlgorithm{
		platformv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED,
		platformv1.HashAlgorithm_HASH_ALGORITHM_SHA256,
		platformv1.HashAlgorithm_HASH_ALGORITHM_SHA384,
		platformv1.HashAlgorithm_HASH_ALGORITHM_SHA512,
	}

	for _, alg := range supported {
		t.Run("supported_"+alg.String(), func(t *testing.T) {
			hashReq := KMSHashRequest{
				Data:      []byte("data to hash"),
				Algorithm: int32(alg),
			}

			payload, err := quicwire.EncodePayload(hashReq)
			require.NoError(t, err)

			req := &quicwire.Request{
				Opcode:  quicwire.OpKMSHash,
				Payload: payload,
			}
			resp := handler.HandleRequest(ctx, req)

			assert.Equal(t, quicwire.StatusOK, resp.Status)
		})
	}

	unsupported := []platformv1.HashAlgorithm{
		platformv1.HashAlgorithm_HASH_ALGORITHM_SHA1,
		platformv1.HashAlgorithm_HASH_ALGORITHM_SHA3_256,
	}

	for _, alg := range unsupported {
		t.Run("unsupported_"+alg.String(), func(t *testing.T) {
			hashReq := KMSHashRequest{
				Data:      []byte("data to hash"),
				Algorithm: int32(alg),
			}

			payload, err := quicwire.EncodePayload(hashReq)
			require.NoError(t, err)

			req := &quicwire.Request{
				Opcode:  quicwire.OpKMSHash,
				Payload: payload,
			}
			resp := handler.HandleRequest(ctx, req)

			assert.Equal(t, quicwire.StatusInvalidArgument, resp.Status)
		})
	}
}

// TestHandleKMSGenerateDataKey_InvalidAlgorithm tests invalid algorithm error path
func TestHandleKMSGenerateDataKey_InvalidAlgorithm(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockCrypto := newMockCryptoService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS), WithQUICCryptoService(mockCrypto))
	ctx := context.Background()

	dataKeyReq := KMSGenerateDataKeyQUICRequest{
		KeyId:     "kek-key",
		Algorithm: int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_RSA_2048),
	}

	payload, err := quicwire.EncodePayload(dataKeyReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGenerateDataKey,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidArgument, resp.Status)
}

// TestHandleKMSGenerateDataKey_DefaultAlgorithm tests default algorithm when not specified
func TestHandleKMSGenerateDataKey_DefaultAlgorithm(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockCrypto := newMockCryptoService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS), WithQUICCryptoService(mockCrypto))
	ctx := context.Background()

	dataKeyReq := KMSGenerateDataKeyQUICRequest{
		KeyId:     "kek-key",
		Algorithm: int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED), // Defaults to AES-256-GCM
		Context:   []byte("encryption-context"),
	}

	payload, err := quicwire.EncodePayload(dataKeyReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGenerateDataKey,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusOK, resp.Status)
}

// TestHandleKMSGenerateDataKey_AllAlgorithms tests all supported algorithms
func TestHandleKMSGenerateDataKey_AllAlgorithms(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockCrypto := newMockCryptoService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS), WithQUICCryptoService(mockCrypto))
	ctx := context.Background()

	algorithms := []platformv1.KMSKeyAlgorithm{
		platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED,
		platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_128,
		platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_192,
		platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256,
		platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_CHACHA20_POLY1305,
	}

	for _, alg := range algorithms {
		t.Run("algorithm_"+alg.String(), func(t *testing.T) {
			dataKeyReq := KMSGenerateDataKeyQUICRequest{
				KeyId:     "kek-key",
				Algorithm: int32(alg),
			}

			payload, err := quicwire.EncodePayload(dataKeyReq)
			require.NoError(t, err)

			req := &quicwire.Request{
				Opcode:  quicwire.OpKMSGenerateDataKey,
				Payload: payload,
			}
			resp := handler.HandleRequest(ctx, req)

			assert.Equal(t, quicwire.StatusOK, resp.Status)
		})
	}
}

// TestHandleKMSGenerateWrappedDataKey_InvalidAlgorithm tests invalid algorithm error path
func TestHandleKMSGenerateWrappedDataKey_InvalidAlgorithm(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockCrypto := newMockCryptoService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS), WithQUICCryptoService(mockCrypto))
	ctx := context.Background()

	wrappedReq := KMSGenerateWrappedDataKeyQUICRequest{
		WrappingKeyId: "kek-key",
		KeyAlgorithm:  int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_RSA_2048),
	}

	payload, err := quicwire.EncodePayload(wrappedReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGenerateWrappedDataKey,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusInvalidArgument, resp.Status)
}

// TestHandleKMSGenerateWrappedDataKey_DefaultAlgorithm tests default algorithm when not specified
func TestHandleKMSGenerateWrappedDataKey_DefaultAlgorithm(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	mockCrypto := newMockCryptoService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS), WithQUICCryptoService(mockCrypto))
	ctx := context.Background()

	wrappedReq := KMSGenerateWrappedDataKeyQUICRequest{
		WrappingKeyId: "kek-key",
		KeyAlgorithm:  int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED), // Defaults to AES-256-GCM
		Context:       []byte("encryption-context"),
	}

	payload, err := quicwire.EncodePayload(wrappedReq)
	require.NoError(t, err)

	req := &quicwire.Request{
		Opcode:  quicwire.OpKMSGenerateWrappedDataKey,
		Payload: payload,
	}
	resp := handler.HandleRequest(ctx, req)

	assert.Equal(t, quicwire.StatusOK, resp.Status)
}

// TestHandleKMSListKeys_LimitClamping tests limit clamping behavior
func TestHandleKMSListKeys_LimitClamping(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	t.Run("limit_exceeds_max", func(t *testing.T) {
		listReq := KMSListKeysRequest{
			Limit: 5000, // Exceeds kmsMaxLimit of 1000
		}

		payload, err := quicwire.EncodePayload(listReq)
		require.NoError(t, err)

		req := &quicwire.Request{
			Opcode:  quicwire.OpKMSListKeys,
			Payload: payload,
		}
		resp := handler.HandleRequest(ctx, req)

		assert.Equal(t, quicwire.StatusOK, resp.Status)
	})

	t.Run("negative_limit_uses_default", func(t *testing.T) {
		listReq := KMSListKeysRequest{
			Limit: -10,
		}

		payload, err := quicwire.EncodePayload(listReq)
		require.NoError(t, err)

		req := &quicwire.Request{
			Opcode:  quicwire.OpKMSListKeys,
			Payload: payload,
		}
		resp := handler.HandleRequest(ctx, req)

		assert.Equal(t, quicwire.StatusOK, resp.Status)
	})
}

// TestHandleKMSGetKeyVersions_LimitClamping tests limit clamping behavior
func TestHandleKMSGetKeyVersions_LimitClamping(t *testing.T) {
	logger := logging.DefaultLogger()
	mockKMS := newMockKMSService()
	handler := newTestQUICServiceHandler(logger, WithQUICKMSService(mockKMS))
	ctx := context.Background()

	t.Run("limit_exceeds_max", func(t *testing.T) {
		versionsReq := KMSGetKeyVersionsRequest{
			KeyId: "versioned-key",
			Limit: 5000, // Exceeds kmsMaxLimit of 1000
		}

		payload, err := quicwire.EncodePayload(versionsReq)
		require.NoError(t, err)

		req := &quicwire.Request{
			Opcode:  quicwire.OpKMSGetKeyVersions,
			Payload: payload,
		}
		resp := handler.HandleRequest(ctx, req)

		assert.Equal(t, quicwire.StatusOK, resp.Status)
	})

	t.Run("zero_limit_uses_default", func(t *testing.T) {
		versionsReq := KMSGetKeyVersionsRequest{
			KeyId: "versioned-key",
			Limit: 0,
		}

		payload, err := quicwire.EncodePayload(versionsReq)
		require.NoError(t, err)

		req := &quicwire.Request{
			Opcode:  quicwire.OpKMSGetKeyVersions,
			Payload: payload,
		}
		resp := handler.HandleRequest(ctx, req)

		assert.Equal(t, quicwire.StatusOK, resp.Status)
	})
}

// =============================================================================
// Conversion Helper Edge Cases
// =============================================================================

// TestConvertKeyMetadataToQUIC_MinimalFields tests conversion of a metadata
// message with only the identifying fields populated.
func TestConvertKeyMetadataToQUIC_MinimalFields(t *testing.T) {
	meta := &pb.KeyMetadata{
		KeyId:       "key-123",
		Name:        "test-key",
		Description: "Test key",
	}
	result := convertKeyMetadataToQUIC(meta)
	require.NotNil(t, result)
	assert.Equal(t, "key-123", result.KeyId)
	assert.Equal(t, "test-key", result.Name)
	assert.Equal(t, int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED), result.Algorithm)
	assert.Equal(t, int32(platformv1.KeyStatus_KEY_STATUS_UNSPECIFIED), result.Status)
}

// TestStringToKeyUsage_AlternateFormats tests alternate input formats
func TestStringToKeyUsage_AlternateFormats(t *testing.T) {
	testCases := []struct {
		input    string
		expected pb.KeyUsage
	}{
		{"key_usage_encrypt", pb.KeyUsage_KEY_USAGE_ENCRYPT},
		{"key_usage_decrypt", pb.KeyUsage_KEY_USAGE_DECRYPT},
		{"key_usage_sign", pb.KeyUsage_KEY_USAGE_SIGN},
		{"key_usage_verify", pb.KeyUsage_KEY_USAGE_VERIFY},
		{"wrap_key", pb.KeyUsage_KEY_USAGE_WRAP_KEY},
		{"key_usage_wrap_key", pb.KeyUsage_KEY_USAGE_WRAP_KEY},
		{"derive_key", pb.KeyUsage_KEY_USAGE_DERIVE_KEY},
		{"key_usage_derive_key", pb.KeyUsage_KEY_USAGE_DERIVE_KEY},
		{"generate_mac", pb.KeyUsage_KEY_USAGE_GENERATE_MAC},
		{"key_usage_generate_mac", pb.KeyUsage_KEY_USAGE_GENERATE_MAC},
		{"key_usage_verify_mac", pb.KeyUsage_KEY_USAGE_VERIFY_MAC},
	}

	for _, tc := range testCases {
		t.Run(tc.input, func(t *testing.T) {
			result := stringToKeyUsage(tc.input)
			assert.Equal(t, tc.expected, result)
		})
	}
}

// TestBuildDataKeySpecForQUIC_KeySize verifies the requested key size is
// propagated into the pb key spec.
func TestBuildDataKeySpecForQUIC_KeySize(t *testing.T) {
	spec, err := buildDataKeySpecForQUIC(int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_128), 128)
	require.NoError(t, err)
	assert.Equal(t, pb.KeyAlgorithm_KEY_ALG_AES_128_GCM, spec.Algorithm)
	assert.Equal(t, int32(128), spec.KeySize)
}

// TestBuildDataKeySpecForQUIC_KeySizeIsBits: before, an unspecified
// algorithm with key_size 128 asked quicbaas for AES-256-GCM, and a byte
// count or a size contradicting the algorithm went through unchecked.
func TestBuildDataKeySpecForQUIC_KeySizeIsBits(t *testing.T) {
	spec, err := buildDataKeySpecForQUIC(int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED), 128)
	require.NoError(t, err)
	assert.Equal(t, pb.KeyAlgorithm_KEY_ALG_AES_128_GCM, spec.Algorithm)
	assert.Equal(t, int32(128), spec.KeySize)

	for _, tc := range []struct {
		algorithm platformv1.KMSKeyAlgorithm
		keySize   int32
	}{
		{platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED, 32},
		{platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_128, 256},
	} {
		_, err := buildDataKeySpecForQUIC(int32(tc.algorithm), tc.keySize)
		var sizeErr *kmssdk.ErrInvalidDataKeySize
		assert.True(t, errors.As(err, &sizeErr), "%s with %d bits: err = %v", tc.algorithm, tc.keySize, err)
	}
}
