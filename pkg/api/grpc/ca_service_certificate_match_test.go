package grpc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cov964Cert returns a self-signed in-memory certificate built from tmpl.
func cov964Cert(t *testing.T, tmpl *x509.Certificate) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestCov964_CertMatchesIdentifier(t *testing.T) {
	cert := cov964Cert(t, &x509.Certificate{
		SerialNumber: big.NewInt(0xBEEF),
		Subject:      pkix.Name{CommonName: "node-01.example.com"},
	})
	s := &CAGRPCService{}

	tests := []struct {
		name       string
		identifier string
		want       bool
	}{
		{"hex serial", hex.EncodeToString(big.NewInt(0xBEEF).Bytes()), true},
		{"common name, other case", "NODE-01.Example.com", true},
		{"unrelated serial", "dead", false},
		{"unrelated name", "node-02.example.com", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, s.certMatchesIdentifier(cert, tt.identifier))
		})
	}
}
