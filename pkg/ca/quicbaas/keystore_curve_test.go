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

package caquicbaas

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

// The CA records the KeyAttributes it issued a key with and rebuilds them at
// revocation; types.ParseCurve on an empty curve failed RevokeCertificate on
// every transport (#2735). GenerateECDSA and Signer must leave the key's
// curve on attrs when the request named only the ECDSA algorithm.
func TestQuicBaaSKeyStore_RecordsTheKeyCurve(t *testing.T) {
	priv, err := testGenerateECDSAKey(t)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)

	mockKMS := &mockSDKKMSClient{
		generateKeyFunc: func(ctx context.Context, req *kms.GenerateKeyRequest) (*kms.GenerateKeyResponse, error) {
			return &kms.GenerateKeyResponse{KeyID: "k", Algorithm: kms.AlgorithmECDSAP256, Version: 1}, nil
		},
		getKeyFunc: func(ctx context.Context, keyID string) (*kms.KeyInfo, error) {
			return &kms.KeyInfo{KeyID: keyID, Algorithm: kms.AlgorithmECDSAP256}, nil
		},
		getPublicKeyFunc: func(ctx context.Context, keyID string) (*kms.GetPublicKeyResponse, error) {
			return &kms.GetPublicKeyResponse{KeyID: keyID, PublicKey: pubDER, Algorithm: kms.AlgorithmECDSAP256}, nil
		},
	}
	ks, err := NewQuicBaaSKeyStore(&QuicBaaSKeyStoreConfig{KMS: mockKMS, Crypto: &mockSDKCryptoClient{}})
	require.NoError(t, err)

	requireCurve := func(t *testing.T, attrs *xkmssdk.KeyAttributes) {
		t.Helper()
		require.NotNil(t, attrs.ECCAttributes, "the key's curve must be recorded on attrs")
		require.Equal(t, elliptic.P256(), attrs.ECCAttributes.Curve)
		curve, err := types.ParseCurve(types.CurveName(attrs.ECCAttributes.Curve))
		require.NoError(t, err)
		require.Equal(t, elliptic.P256(), curve)
	}

	t.Run("GenerateECDSA", func(t *testing.T) {
		attrs := &xkmssdk.KeyAttributes{CN: "leaf.example.com", KeyAlgorithm: x509.ECDSA}
		_, err := ks.GenerateECDSA(context.Background(), attrs)
		require.NoError(t, err)
		requireCurve(t, attrs)
	})

	t.Run("Signer", func(t *testing.T) {
		attrs := &xkmssdk.KeyAttributes{CN: "leaf.example.com", KeyAlgorithm: x509.ECDSA}
		_, err := ks.Signer(context.Background(), attrs)
		require.NoError(t, err)
		requireCurve(t, attrs)
	})

	t.Run("a named curve is kept", func(t *testing.T) {
		attrs := &xkmssdk.KeyAttributes{
			CN:            "leaf.example.com",
			KeyAlgorithm:  x509.ECDSA,
			ECCAttributes: &xkmssdk.ECCAttributes{Curve: elliptic.P384()},
		}
		fillECCCurve(attrs, &priv.PublicKey)
		require.Equal(t, elliptic.P384(), attrs.ECCAttributes.Curve)
	})

	t.Run("a non-ECDSA key adds nothing", func(t *testing.T) {
		attrs := &xkmssdk.KeyAttributes{CN: "leaf.example.com", KeyAlgorithm: x509.RSA}
		fillECCCurve(attrs, nil)
		require.Nil(t, attrs.ECCAttributes)
	})
}
