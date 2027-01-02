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

package dns

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"

	"github.com/miekg/dns"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoverage_ExtractPublicKey(t *testing.T) {
	rsaKey, err := sharedRSAKey()
	require.NoError(t, err)
	pub, err := extractPublicKey(rsaKey)
	require.NoError(t, err)
	assert.IsType(t, &rsa.PublicKey{}, pub)

	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub, err = extractPublicKey(ecdsaKey)
	require.NoError(t, err)
	assert.IsType(t, &ecdsa.PublicKey{}, pub)

	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pub, err = extractPublicKey(ed25519Key)
	require.NoError(t, err)
	assert.IsType(t, ed25519.PublicKey{}, pub)

	_, err = extractPublicKey("not-a-key")
	assert.Error(t, err)
}

func TestCoverage_ExtractPublicKey_CryptoSigner(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	var signer crypto.Signer = ecdsaKey
	pub, err := extractPublicKey(signer)
	require.NoError(t, err)
	assert.NotNil(t, pub)
}

func TestCoverage_PublicKeyToDNSSECAlgorithm(t *testing.T) {
	rsaKey, err := sharedRSAKey()
	require.NoError(t, err)
	alg, err := publicKeyToDNSSECAlgorithm(&rsaKey.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, dns.RSASHA256, alg)

	ecdsaP256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	alg, err = publicKeyToDNSSECAlgorithm(&ecdsaP256Key.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, dns.ECDSAP256SHA256, alg)

	ecdsaP384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	alg, err = publicKeyToDNSSECAlgorithm(&ecdsaP384Key.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, dns.ECDSAP384SHA384, alg)

	ed25519Pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	alg, err = publicKeyToDNSSECAlgorithm(ed25519Pub)
	require.NoError(t, err)
	assert.Equal(t, dns.ED25519, alg)

	ecdsaP521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	_, err = publicKeyToDNSSECAlgorithm(&ecdsaP521Key.PublicKey)
	assert.Error(t, err)

	_, err = publicKeyToDNSSECAlgorithm("not-a-key")
	assert.Error(t, err)
}

func TestCoverage_NewSDKKeyStore(t *testing.T) {
	store := NewSDKKeyStore()
	assert.NotNil(t, store)
	assert.Equal(t, defaultBackend, store.backend)
}

func TestCoverage_NewSDKKeyStoreWithBackend(t *testing.T) {
	store := NewSDKKeyStoreWithBackend("tpm")
	assert.NotNil(t, store)
	assert.Equal(t, "tpm", store.backend)

	store = NewSDKKeyStoreWithBackend("")
	assert.Equal(t, defaultBackend, store.backend)
}

func TestCoverage_SDKKeyStore_BuildKeyAttributes(t *testing.T) {
	store := NewSDKKeyStore()

	tests := []struct {
		name      string
		algorithm uint8
		wantAlg   x509.PublicKeyAlgorithm
		wantErr   bool
	}{
		{"RSASHA256", dns.RSASHA256, x509.RSA, false},
		{"RSASHA512", dns.RSASHA512, x509.RSA, false},
		{"ECDSAP256SHA256", dns.ECDSAP256SHA256, x509.ECDSA, false},
		{"ECDSAP384SHA384", dns.ECDSAP384SHA384, x509.ECDSA, false},
		{"ED25519", dns.ED25519, x509.Ed25519, false},
		{"unsupported", 0, 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attrs, err := store.buildKeyAttributes("test-key", tt.algorithm)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.wantAlg, attrs.KeyAlgorithm)
				assert.Equal(t, "test-key", attrs.CN)
			}
		})
	}
}
