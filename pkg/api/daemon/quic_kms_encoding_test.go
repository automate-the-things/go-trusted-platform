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

//go:build codec_msgpack || codec_json

package daemon

import (
	"testing"
	"time"

	"github.com/jeremyhahn/go-codec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

func init() {
	// Set the default codec to MsgPack for encoding/decoding QUIC payloads
	// Fall back to JSON if MsgPack is not available
	if codec.IsSupported(codec.MsgPack) {
		_ = quicwire.SetDefaultCodecType(codec.MsgPack)
	} else if codec.IsSupported(codec.JSON) {
		_ = quicwire.SetDefaultCodecType(codec.JSON)
	}
}

// QUIC KMS Request/Response encoding tests
func TestQUICKMS_RequestResponse_Encoding(t *testing.T) {
	t.Run("KMSGenerateKeyRequest roundtrip", func(t *testing.T) {
		original := &KMSGenerateKeyRequest{
			KeySpec: &KMSKeySpecRequest{
				Algorithm: int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256),
				KeySize:   256,
				Usage: []int32{
					int32(platformv1.KeyUsage_KEY_USAGE_ENCRYPT),
					int32(platformv1.KeyUsage_KEY_USAGE_DECRYPT),
				},
			},
			Name:        "test-key",
			Description: "test description",
			Tags:        map[string]string{"env": "test"},
			Owner:       "test-owner",
		}

		encoded, err := quicwire.EncodePayload(original)
		require.NoError(t, err)

		var decoded KMSGenerateKeyRequest
		err = quicwire.DecodePayload(encoded, &decoded)
		require.NoError(t, err)

		assert.Equal(t, original.Name, decoded.Name)
		assert.Equal(t, original.Description, decoded.Description)
		assert.Equal(t, original.Owner, decoded.Owner)
		assert.Equal(t, original.KeySpec.Algorithm, decoded.KeySpec.Algorithm)
	})

	t.Run("KMSGenerateKeyResponse roundtrip", func(t *testing.T) {
		original := &KMSGenerateKeyResponse{
			Key: &KMSKeyHandleResponse{
				KeyId:     "key-123",
				Version:   1,
				Algorithm: int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256),
				Status:    int32(platformv1.KeyStatus_KEY_STATUS_ENABLED),
				CreatedAt: time.Now().Unix(),
			},
			Metadata: &KMSKeyMetadataResponse{
				KeyId:       "key-123",
				Name:        "test-key",
				Description: "test",
				Algorithm:   int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256),
				Status:      int32(platformv1.KeyStatus_KEY_STATUS_ENABLED),
			},
			Timestamp: time.Now().Unix(),
		}

		encoded, err := quicwire.EncodePayload(original)
		require.NoError(t, err)

		var decoded KMSGenerateKeyResponse
		err = quicwire.DecodePayload(encoded, &decoded)
		require.NoError(t, err)

		assert.Equal(t, original.Key.KeyId, decoded.Key.KeyId)
		assert.Equal(t, original.Metadata.Name, decoded.Metadata.Name)
	})

	t.Run("KMSEncryptRequest roundtrip", func(t *testing.T) {
		original := &KMSEncryptRequest{
			KeyId:     "key-123",
			Plaintext: []byte("secret message"),
			Context:   []byte("context"),
			Nonce:     []byte("nonce"),
		}

		encoded, err := quicwire.EncodePayload(original)
		require.NoError(t, err)

		var decoded KMSEncryptRequest
		err = quicwire.DecodePayload(encoded, &decoded)
		require.NoError(t, err)

		assert.Equal(t, original.KeyId, decoded.KeyId)
		assert.Equal(t, original.Plaintext, decoded.Plaintext)
	})

	t.Run("KMSSignRequest roundtrip", func(t *testing.T) {
		original := &KMSSignRequest{
			KeyId:         "key-123",
			Message:       []byte("message to sign"),
			HashAlgorithm: int32(platformv1.HashAlgorithm_HASH_ALGORITHM_SHA256),
		}

		encoded, err := quicwire.EncodePayload(original)
		require.NoError(t, err)

		var decoded KMSSignRequest
		err = quicwire.DecodePayload(encoded, &decoded)
		require.NoError(t, err)

		assert.Equal(t, original.KeyId, decoded.KeyId)
		assert.Equal(t, original.Message, decoded.Message)
		assert.Equal(t, original.HashAlgorithm, decoded.HashAlgorithm)
	})
}
