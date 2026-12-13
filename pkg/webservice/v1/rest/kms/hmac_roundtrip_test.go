// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.
package kms

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"testing"

	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// keyedMACCrypto computes a real HMAC under one fixed secret per key name
// and verifies by recomputing, as a KMS that holds the key material does.
type keyedMACCrypto struct {
	fakeCryptoClient
}

func keyedMAC(keyID string, alg cryptoclient.HashAlgorithm, msg []byte) []byte {
	newHash := map[cryptoclient.HashAlgorithm]func() hash.Hash{
		cryptoclient.HashSHA384: sha512.New384,
		cryptoclient.HashSHA512: sha512.New,
	}[alg]
	if newHash == nil {
		newHash = sha256.New
	}
	// At least 112 bits even for a short key ID: FIPS 140-only mode
	// refuses shorter HMAC keys (crypto/hmac panics).
	mac := hmac.New(newHash, []byte("round-trip-test-secret-of-"+keyID))
	mac.Write(msg)
	return mac.Sum(nil)
}

func (keyedMACCrypto) GenerateHMAC(_ context.Context, req *cryptoclient.GenerateHMACRequest) (*cryptoclient.GenerateHMACResponse, error) {
	return &cryptoclient.GenerateHMACResponse{KeyID: req.KeyID, KeyVersion: 1, HashAlg: req.HashAlg,
		HMAC: keyedMAC(req.KeyID, req.HashAlg, req.Message)}, nil
}

func (keyedMACCrypto) VerifyHMAC(_ context.Context, req *cryptoclient.VerifyHMACRequest) (*cryptoclient.VerifyHMACResponse, error) {
	return &cryptoclient.VerifyHMACResponse{Valid: hmac.Equal(keyedMAC(req.KeyID, req.HashAlg, req.Message), req.HMAC)}, nil
}

// TestSDKRoundTrip_HMACComputeThenVerify: the tag, key and hash the compute
// route answers with, sent back to the verify route unchanged, verify as
// valid; a tampered tag does not. This is the real-server E2E's sequence
// (kms-crypto-tools.spec.ts), through the REST routes and the SDK.
func TestSDKRoundTrip_HMACComputeThenVerify(t *testing.T) {
	for _, alg := range []platformv1.HashAlgorithm{
		platformv1.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED,
		platformv1.HashAlgorithm_HASH_ALGORITHM_SHA256,
		platformv1.HashAlgorithm_HASH_ALGORITHM_SHA384,
		platformv1.HashAlgorithm_HASH_ALGORITHM_SHA512,
	} {
		t.Run(alg.String(), func(t *testing.T) {
			client := kmsOverSDK(t, nil, &keyedMACCrypto{})
			ctx := context.Background()
			msg := []byte("real-server crypto tools")

			mac, err := client.HMAC(ctx, &platformv1.HMACRequest{KeyId: "mac", Message: msg, HashAlgorithm: alg})
			if err != nil {
				t.Fatalf("HMAC: %v", err)
			}
			verify := func(tag []byte) bool {
				t.Helper()
				resp, err := client.VerifyHMAC(ctx, &platformv1.VerifyHMACRequest{KeyId: mac.GetKeyId(),
					Message: msg, Hmac: tag, HashAlgorithm: mac.GetHashAlgorithm()})
				if err != nil {
					t.Fatalf("VerifyHMAC: %v", err)
				}
				return resp.GetValid()
			}
			if !verify(mac.GetHmac()) {
				t.Fatalf("the tag the compute route returned (%x) does not verify", mac.GetHmac())
			}
			tampered := append([]byte(nil), mac.GetHmac()...)
			tampered[0] ^= 0xff
			if verify(tampered) {
				t.Fatal("a tampered tag verifies")
			}
		})
	}
}
