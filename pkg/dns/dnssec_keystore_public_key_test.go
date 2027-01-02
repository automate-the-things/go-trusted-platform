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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sharedRSAKey generates one RSA-2048 key for the whole package run. Every
// test that needs an RSA key only reads its public half, and 2048-bit
// generation dominated the package's test time.
var sharedRSAKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

func TestCoverage_RsaPublicKeyToBase64_LargeExponent(t *testing.T) {
	key := &rsa.PublicKey{
		N: big.NewInt(1),
		E: 65537,
	}
	encoded := rsaPublicKeyToBase64(key)
	assert.NotEmpty(t, encoded)
}

func TestCoverage_ParsePublicKeyFromPEM_Ed25519RawBytes(t *testing.T) {
	rawKey := make([]byte, ed25519.PublicKeySize)
	for i := range rawKey {
		rawKey[i] = byte(i)
	}

	block := &pem.Block{Type: "PUBLIC KEY", Bytes: rawKey}
	pemData := string(pem.EncodeToMemory(block))

	parsed, err := parsePublicKeyFromPEM(pemData, "ED25519")
	require.NoError(t, err)
	assert.IsType(t, ed25519.PublicKey{}, parsed)
}

func TestCoverage_ParsePublicKeyFromPEM_PKCS1RSA(t *testing.T) {
	rsaKey, err := sharedRSAKey()
	require.NoError(t, err)

	pkcs1Bytes := x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)
	block := &pem.Block{Type: "RSA PUBLIC KEY", Bytes: pkcs1Bytes}
	pemData := string(pem.EncodeToMemory(block))

	parsed, err := parsePublicKeyFromPEM(pemData, "RSA")
	require.NoError(t, err)
	assert.IsType(t, &rsa.PublicKey{}, parsed)
}

func TestCoverage_ParsePublicKeyFromPEM_InvalidBytes(t *testing.T) {
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: []byte{0x01, 0x02, 0x03}}
	pemData := string(pem.EncodeToMemory(block))

	_, err := parsePublicKeyFromPEM(pemData, "RSA")
	assert.Error(t, err)
}

func TestCoverage_ParsePublicKeyFromXKMS_InvalidAlgorithm(t *testing.T) {
	_, err := parsePublicKeyFromXKMS([]byte{0x01}, "UNKNOWN")
	assert.Error(t, err)
}

// xkmsSigner.Public coverage
func TestCoverage_XkmsSigner_Public(t *testing.T) {
	rsaKey, err := sharedRSAKey()
	require.NoError(t, err)

	signer := &xkmsSigner{publicKey: &rsaKey.PublicKey}
	assert.Equal(t, &rsaKey.PublicKey, signer.Public())
}
