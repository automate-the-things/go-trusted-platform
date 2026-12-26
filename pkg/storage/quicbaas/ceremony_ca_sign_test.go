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

package quicbaas

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"
	"time"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ceremonyUserOptions returns valid sign options for a tenant user.
func ceremonyUserOptions(validityDays int) *quicbaas.QRDBCeremonySignCSROptions {
	return &quicbaas.QRDBCeremonySignCSROptions{
		TenantID:     "tenant-a",
		Username:     "bob",
		Profile:      "user",
		ValidityDays: validityDays,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
}

// ceremonyCSRDER returns a DER CSR signed by key.
func ceremonyCSRDER(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "bob"},
	}, key)
	require.NoError(t, err)
	return der
}

// ceremonyCSRPEM returns a PEM CSR signed by key.
func ceremonyCSRPEM(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: ceremonyCSRDER(t, key)})
}

// expiredCeremonyCA is a platform CA whose own certificate has expired.
type expiredCeremonyCA struct {
	xkmssdk.TrustedCA
}

func (c expiredCeremonyCA) CACertificate() (*x509.Certificate, error) {
	cert, err := c.TrustedCA.CACertificate()
	if err != nil {
		return nil, err
	}
	expired := *cert
	expired.NotAfter = time.Now().Add(-time.Hour)
	return &expired, nil
}

func TestCeremonyCAAdapter_SignCSRKeyStrength(t *testing.T) {
	ca := newSoftwareCeremonyCA(t)
	adapter := NewCeremonyCAAdapter(func() xkmssdk.TrustedCA { return ca })

	rsaKey := func(bits int) crypto.Signer {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		require.NoError(t, err)
		return key
	}
	ecKey := func(curve elliptic.Curve) crypto.Signer {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.NoError(t, err)
		return key
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name    string
		key     crypto.Signer
		wantErr string
	}{
		{name: "rsa 1024", key: rsaKey(1024), wantErr: "RSA key of 1024 bits is below 2048"},
		{name: "p-224", key: ecKey(elliptic.P224()), wantErr: "curve P-224 is below P-256"},
		{name: "rsa 2048", key: rsaKey(2048)},
		{name: "p-256", key: ecKey(elliptic.P256())},
		{name: "ed25519", key: edKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert, err := adapter.SignCSR(context.Background(), ceremonyCSRPEM(t, tt.key), ceremonyUserOptions(90))
			if tt.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, tt.key.Public(), cert.PublicKey)
				return
			}
			var signErr errCeremonySignCSR
			require.ErrorAs(t, err, &signErr)
			assert.Contains(t, signErr.Reason, tt.wantErr)
			assert.Nil(t, cert)
		})
	}
}

func TestCeremonyCAAdapter_SignCSRRejectsBadSignature(t *testing.T) {
	ca := newSoftwareCeremonyCA(t)
	adapter := NewCeremonyCAAdapter(func() xkmssdk.TrustedCA { return ca })
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der := ceremonyCSRDER(t, key)
	der[len(der)-1] ^= 0x01

	cert, err := adapter.SignCSR(context.Background(), der, ceremonyUserOptions(90))
	var signErr errCeremonySignCSR
	require.ErrorAs(t, err, &signErr)
	assert.Contains(t, signErr.Reason, "CSR signature")
	assert.Nil(t, cert)
}

func TestCeremonyCAAdapter_SignCSRNeverOutlivesCA(t *testing.T) {
	ca := newSoftwareCeremonyCA(t)
	caCert, err := ca.CACertificate()
	require.NoError(t, err)
	csrPEM, _ := newCeremonyRSACSR(t, "bob")

	adapter := NewCeremonyCAAdapter(func() xkmssdk.TrustedCA { return ca })
	cert, err := adapter.SignCSR(context.Background(), csrPEM, ceremonyUserOptions(3650))
	require.NoError(t, err)
	assert.True(t, cert.NotAfter.Equal(caCert.NotAfter), "got %s, CA ends %s", cert.NotAfter, caCert.NotAfter)

	expired := NewCeremonyCAAdapter(func() xkmssdk.TrustedCA { return expiredCeremonyCA{ca} })
	cert, err = expired.SignCSR(context.Background(), csrPEM, ceremonyUserOptions(90))
	require.ErrorAs(t, err, new(errCeremonySignCSR))
	assert.Nil(t, cert)
}

// The CA does not issue the ceremony certificate itself, but its revocation
// store is keyed by serial, so the serial can still be revoked.
func TestCeremonyCAAdapter_SignedSerialCanBeRevoked(t *testing.T) {
	ca := newSoftwareCeremonyCA(t)
	adapter := NewCeremonyCAAdapter(func() xkmssdk.TrustedCA { return ca })
	csrPEM, _ := newCeremonyRSACSR(t, "bob")
	cert, err := adapter.SignCSR(context.Background(), csrPEM, ceremonyUserOptions(90))
	require.NoError(t, err)

	revoked, err := ca.IsRevoked(cert.SerialNumber)
	require.NoError(t, err)
	require.False(t, revoked)

	const reasonKeyCompromise = 1
	require.NoError(t, ca.Revoke(context.Background(), cert.SerialNumber, reasonKeyCompromise))

	revoked, err = ca.IsRevoked(cert.SerialNumber)
	require.NoError(t, err)
	assert.True(t, revoked)

	crlDER, err := ca.GenerateCRL(context.Background())
	require.NoError(t, err)
	crl, err := x509.ParseRevocationList(crlDER)
	require.NoError(t, err)
	serials := make([]string, 0, len(crl.RevokedCertificateEntries))
	for _, entry := range crl.RevokedCertificateEntries {
		serials = append(serials, entry.SerialNumber.String())
	}
	assert.Contains(t, serials, cert.SerialNumber.String())
}
