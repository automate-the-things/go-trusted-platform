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

package webservice

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// generateTestCertificate creates a self-signed test certificate
func generateTestCertificate(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "test-cert",
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert, privateKey
}

func TestNewSigner(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	cert, _ := generateTestCertificate(t)

	t.Run("creates signer with all fields", func(t *testing.T) {
		signer := NewSigner(context.Background(), logger, nil, cert, "test-cn", []byte("password"))

		assert.NotNil(t, signer)
		assert.Equal(t, logger, signer.logger)
		assert.Nil(t, signer.ca) // CA is nil in this test
		assert.Equal(t, cert, signer.cert)
		assert.Equal(t, "test-cn", signer.cn)
		assert.Equal(t, []byte("password"), signer.password)
	})

	t.Run("creates signer with nil password", func(t *testing.T) {
		signer := NewSigner(context.Background(), logger, nil, cert, "test-cn", nil)

		assert.NotNil(t, signer)
		assert.Nil(t, signer.password)
	})

	t.Run("creates signer with empty cn", func(t *testing.T) {
		signer := NewSigner(context.Background(), logger, nil, cert, "", []byte("password"))

		assert.NotNil(t, signer)
		assert.Equal(t, "", signer.cn)
	})

	t.Run("creates signer with nil cert", func(t *testing.T) {
		signer := NewSigner(context.Background(), logger, nil, nil, "test-cn", nil)

		assert.NotNil(t, signer)
		assert.Nil(t, signer.cert)
	})
}

func TestSignerPublic(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	cert, _ := generateTestCertificate(t)

	t.Run("returns certificate public key", func(t *testing.T) {
		signer := NewSigner(context.Background(), logger, nil, cert, "test-cn", nil)

		publicKey := signer.Public()

		assert.NotNil(t, publicKey)
		assert.Equal(t, cert.PublicKey, publicKey)
	})

	t.Run("returns ECDSA public key type", func(t *testing.T) {
		signer := NewSigner(context.Background(), logger, nil, cert, "test-cn", nil)

		publicKey := signer.Public()

		_, ok := publicKey.(*ecdsa.PublicKey)
		assert.True(t, ok, "expected *ecdsa.PublicKey")
	})
}

func TestSignerImplementsCryptoSigner(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	cert, _ := generateTestCertificate(t)

	t.Run("implements crypto.Signer interface", func(t *testing.T) {
		signer := NewSigner(context.Background(), logger, nil, cert, "test-cn", nil)

		// Verify that Signer implements crypto.Signer
		var _ crypto.Signer = signer
	})
}

// Signer.Sign test with mock CA

type mockCASigner struct {
	signFunc func(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)
}

func (m *mockCASigner) Sign(randReader io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if m.signFunc != nil {
		return m.signFunc(randReader, digest, opts)
	}
	return []byte("signed-data"), nil
}

func (m *mockCASigner) Public() crypto.PublicKey {
	return nil
}

func createTestSigner(t *testing.T) (*Signer, *mockCASigner) {
	t.Helper()
	logger := logging.DefaultLogger()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	caSigner := &mockCASigner{}

	signer := &Signer{
		logger: logger,
		cert:   cert,
		cn:     "test",
	}

	return signer, caSigner
}

func TestSigner_Sign_Success(t *testing.T) {
	signer, caSigner := createTestSigner(t)

	signer.ca = &mockCAForSigner{
		signer: caSigner,
	}

	digest := []byte("test-digest-data")
	signature, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
	require.NoError(t, err)
	assert.Equal(t, []byte("signed-data"), signature)
}

func TestSigner_Sign_CASignerError(t *testing.T) {
	signer, _ := createTestSigner(t)

	signer.ca = &mockCAForSigner{
		signerErr: errors.New("ca signer unavailable"),
	}

	digest := []byte("test-digest-data")
	_, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "ca signer unavailable")
}
