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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	xkmsbackend "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/backend"
	xkmsca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	xkmscertstore "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/certstore"
)

// =============================================================================
// Adapter resolution path tests
//
// These exercise the "no provider" / "provider yields nil" branches without
// requiring a full xkmssdk.TrustedCA implementation. Calls that actually
// reach the underlying CA are covered end-to-end by the barrier-gate
// integration test which boots a real platformd against a real platform CA.
// =============================================================================

// TestCeremonyCAAdapter_NoProviderReturnsTypedError verifies the adapter
// returns ErrCeremonyCANotAvailable on every method when no provider has
// been installed (the pre-LoadCA() startup window).
func TestCeremonyCAAdapter_NoProviderReturnsTypedError(t *testing.T) {
	a := NewCeremonyCAAdapter(nil)

	_, err := a.CACertificate()
	require.Error(t, err)
	var notAvail ErrCeremonyCANotAvailable
	assert.ErrorAs(t, err, &notAvail)

	_, err = a.CABundle()
	require.Error(t, err)

	_, err = a.SignCSR(context.Background(), []byte("dummy"), nil)
	require.Error(t, err)

	_, err = a.IssueCertificate(context.Background(), &quicbaas.QRDBCeremonyIssueCertRequest{CommonName: "x"})
	require.Error(t, err)
}

// TestCeremonyCAAdapter_ProviderYieldsNilReturnsTypedError verifies the
// adapter surfaces ErrCeremonyCANotAvailable when the provider is set but
// returns nil (CA has not been loaded yet).
func TestCeremonyCAAdapter_ProviderYieldsNilReturnsTypedError(t *testing.T) {
	a := NewCeremonyCAAdapter(func() xkmssdk.TrustedCA { return nil })

	_, err := a.CACertificate()
	require.Error(t, err)

	_, err = a.SignCSR(context.Background(), []byte("dummy"), nil)
	require.Error(t, err)

	_, err = a.IssueCertificate(context.Background(), &quicbaas.QRDBCeremonyIssueCertRequest{CommonName: "x"})
	require.Error(t, err)
}

// TestCeremonyCAAdapter_SetProviderNilDisables verifies SetProvider(nil)
// detaches the underlying CA reference so subsequent calls return
// ErrCeremonyCANotAvailable.
func TestCeremonyCAAdapter_SetProviderNilDisables(t *testing.T) {
	a := NewCeremonyCAAdapter(func() xkmssdk.TrustedCA { return nil })
	a.SetProvider(nil)

	_, err := a.CACertificate()
	require.Error(t, err)
}

// TestCeremonyCAAdapter_SetProviderRebinds verifies SetProvider swaps the
// provider atomically. We can't supply a real CA without the heavy go-xkms
// stack, but we can verify the provider FUNCTION is replaced — the second
// provider is the one that gets called by the next resolve attempt.
func TestCeremonyCAAdapter_SetProviderRebinds(t *testing.T) {
	calls := 0
	a := NewCeremonyCAAdapter(func() xkmssdk.TrustedCA {
		calls++
		return nil
	})
	_, _ = a.CACertificate()
	require.Equal(t, 1, calls, "first provider should have been called once")

	second := 0
	a.SetProvider(func() xkmssdk.TrustedCA {
		second++
		return nil
	})
	_, _ = a.CACertificate()
	assert.Equal(t, 1, calls, "first provider must not be invoked after swap")
	assert.Equal(t, 1, second, "second provider must be invoked after swap")
}

// TestCeremonyCAAdapter_NilReceiverSafe verifies the adapter tolerates a
// nil receiver (defensive: if a higher-level wiring step accidentally
// passes nil the adapter must not panic).
func TestCeremonyCAAdapter_NilReceiverSafe(t *testing.T) {
	var a *CeremonyCAAdapter
	_, err := a.CACertificate()
	require.Error(t, err)

	// SetProvider on a nil receiver is a no-op (no panic).
	a.SetProvider(func() xkmssdk.TrustedCA { return nil })
}

// TestCeremonyCAAdapter_SignCSRWithCeremonyRoleOptions signs a CSR through a
// real go-xkms CA with the options go-qrdb's ceremony passes for each role
// and checks the certificate is the one go-qrdb's checkIssuedSubject
// accepts: raw subject CN=Username, OU=[TenantID, Profile] one RDN each, no
// SAN, the CSR's public key, a leaf with exactly the requested key usages,
// signed by the CA. The CSR's own subject (CN only, or a forged one) is
// ignored.
func TestCeremonyCAAdapter_SignCSRWithCeremonyRoleOptions(t *testing.T) {
	ca := newSoftwareCeremonyCA(t)
	caCert, err := ca.CACertificate()
	require.NoError(t, err)
	adapter := NewCeremonyCAAdapter(func() xkmssdk.TrustedCA { return ca })

	roles := map[string]*quicbaas.QRDBCeremonySignCSROptions{
		"admin": {
			TenantID:     "system",
			Username:     "alice",
			Profile:      "administrator",
			ValidityDays: 365,
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		},
		"so": {
			TenantID:     "system",
			Username:     "officer-so",
			Profile:      "security-officer",
			ValidityDays: 365,
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		},
		"user": {
			TenantID:     "tenant-a",
			Username:     "bob",
			Profile:      "user",
			ValidityDays: 90,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		},
	}
	for role, opts := range roles {
		t.Run(role, func(t *testing.T) {
			csrPEM, pub := newCeremonyRSACSR(t, "forged-"+role)
			before := time.Now()
			cert, err := adapter.SignCSR(context.Background(), csrPEM, opts)
			require.NoError(t, err)

			wantRaw, err := opts.RawSubject()
			require.NoError(t, err)
			assert.Equal(t, wantRaw, cert.RawSubject)
			assert.Equal(t, opts.Username, cert.Subject.CommonName)
			assert.Equal(t, []string{opts.TenantID, opts.Profile}, cert.Subject.OrganizationalUnit)
			assert.Empty(t, cert.DNSNames)
			assert.Empty(t, cert.EmailAddresses)
			assert.Empty(t, cert.IPAddresses)
			assert.Empty(t, cert.URIs)
			assert.True(t, pub.Equal(cert.PublicKey), "certificate must carry the CSR's public key")
			assert.False(t, cert.IsCA)
			assert.Equal(t, opts.KeyUsage, cert.KeyUsage)
			assert.Equal(t, opts.ExtKeyUsage, cert.ExtKeyUsage)
			require.NoError(t, cert.CheckSignatureFrom(caCert))
			wantNotAfter := before.AddDate(0, 0, opts.ValidityDays)
			assert.WithinDuration(t, wantNotAfter, cert.NotAfter, time.Minute)
		})
	}
}

// TestCeremonyCAAdapter_SignCSRRequiresOptions checks a ceremony CSR is
// never signed without the identity the ceremony states.
func TestCeremonyCAAdapter_SignCSRRequiresOptions(t *testing.T) {
	ca := newSoftwareCeremonyCA(t)
	adapter := NewCeremonyCAAdapter(func() xkmssdk.TrustedCA { return ca })
	csrPEM, _ := newCeremonyRSACSR(t, "alice")

	_, err := adapter.SignCSR(context.Background(), csrPEM, nil)
	var signErr errCeremonySignCSR
	require.ErrorAs(t, err, &signErr)

	_, err = adapter.SignCSR(context.Background(), csrPEM, &quicbaas.QRDBCeremonySignCSROptions{Profile: "administrator", ValidityDays: 1})
	require.Error(t, err, "a missing tenant or username must be refused")
}

// TestCeremonyCAAdapter_SignCSRRejectsMalformedCSR checks the adapter returns
// the CA's refusal for a CSR that does not parse, rather than a certificate.
func TestCeremonyCAAdapter_SignCSRRejectsMalformedCSR(t *testing.T) {
	ca := newSoftwareCeremonyCA(t)
	adapter := NewCeremonyCAAdapter(func() xkmssdk.TrustedCA { return ca })

	cert, err := adapter.SignCSR(context.Background(), []byte("not a csr"), &quicbaas.QRDBCeremonySignCSROptions{
		TenantID:     "system",
		Username:     "alice",
		Profile:      "administrator",
		ValidityDays: 365,
	})
	require.Error(t, err)
	assert.Nil(t, cert)
}

// newSoftwareCeremonyCA builds a real go-xkms root CA over in-memory stores:
// the software keystore and certificate store the bootstrap CA factory uses
// in the test environment.
func newSoftwareCeremonyCA(t *testing.T) xkmssdk.TrustedCA {
	t.Helper()
	backends := map[string]xkmsbackend.Backend{}
	newBackend := func(cn string) (xkmsbackend.Backend, error) {
		if b, ok := backends[cn]; ok {
			return b, nil
		}
		pkcs8, err := xkmssdk.NewPKCS8Backend(&xkmssdk.PKCS8BackendConfig{
			KeyStorage:         xkmssdk.NewStorageMemory(),
			AllowPlaintextKeys: true,
		})
		if err != nil {
			return nil, err
		}
		b, err := xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{
			Backend:     pkcs8,
			CertStorage: xkmssdk.NewStorageMemory(),
		})
		if err != nil {
			return nil, err
		}
		backends[cn] = b
		return b, nil
	}
	root, _, err := xkmsca.NewCA(context.Background(), &xkmsca.Params{
		Identity: []xkmsca.CAIdentity{{
			Subject: xkmsca.CASubject{CommonName: "ceremony-test-root", Organization: "Test Org", Country: "US"},
			Valid:   1,
			Keys: []*xkmssdk.KeyConfig{{
				KeyAlgorithm:       "RSA",
				Hash:               "SHA-256",
				SignatureAlgorithm: "SHA256-RSAPSS",
				RSAConfig:          &xkmssdk.KeyRSAConfig{KeySize: 2048},
			}},
			IsRoot: true,
		}},
		KeyStoreFactory: newBackend,
		BackendForStore: func(cn string, _ xkmssdk.StoreType) (xkmsbackend.Backend, error) {
			return newBackend(cn)
		},
		RevocationStore: xkmssdk.NewStorageMemory(),
		CertStoreFactory: func(string) (xkmscertstore.CertStore, error) {
			return xkmssdk.NewCertStore(&xkmssdk.CertStoreConfig{
				CertStorage: xkmssdk.NewStorageCertAdapter(xkmssdk.NewStorageMemory()),
			})
		},
	})
	require.NoError(t, err)
	require.NotNil(t, root)
	return root
}

// newCeremonyRSACSR returns a PEM CSR for commonName signed by a fresh RSA
// key, as the ceremony integration test registers alice, and the key's
// public half.
func newCeremonyRSACSR(t *testing.T, commonName string) ([]byte, *rsa.PublicKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), &key.PublicKey
}

// TestTranslateIssueCertRequest_NilIsNil verifies the helper short-circuits
// on nil input.
func TestTranslateIssueCertRequest_NilIsNil(t *testing.T) {
	assert.Nil(t, translateIssueCertRequest(nil))
}

// TestTranslateIssueCertRequest_PartitionsSANs verifies the helper splits
// the qrdb-side flat SAN slice into DNS, IP and email buckets the way
// the go-xkms CertificateRequest expects.
func TestTranslateIssueCertRequest_PartitionsSANs(t *testing.T) {
	in := &quicbaas.QRDBCeremonyIssueCertRequest{
		CommonName:   "cp.test",
		SANs:         []string{"cp.test", "127.0.0.1", "::1", "admin@cp.test"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ValidityDays: 365,
	}
	out := translateIssueCertRequest(in)
	require.NotNil(t, out)
	assert.Equal(t, "cp.test", out.Subject.CommonName)
	assert.Equal(t, 365, out.Valid)
	assert.Equal(t, in.KeyUsage, out.KeyUsage)
	assert.Equal(t, in.ExtKeyUsage, out.ExtKeyUsage)

	require.NotNil(t, out.SANS)
	assert.Equal(t, []string{"cp.test"}, out.SANS.DNS)
	assert.Equal(t, []string{"127.0.0.1", "::1"}, out.SANS.IPs)
	assert.Equal(t, []string{"admin@cp.test"}, out.SANS.Email)
}

// TestTranslateIssueCertRequest_NoSANsKeepsSANSNil verifies the helper does
// not allocate an empty SANS struct when the input has no SANs (matches
// the upstream CA behaviour of "no SANs means no SAN extension").
func TestTranslateIssueCertRequest_NoSANsKeepsSANSNil(t *testing.T) {
	in := &quicbaas.QRDBCeremonyIssueCertRequest{
		CommonName:   "cp.test",
		ValidityDays: 30,
	}
	out := translateIssueCertRequest(in)
	require.NotNil(t, out)
	assert.Nil(t, out.SANS)
}

// =============================================================================
// SAN classification predicate
// =============================================================================

// TestIsEmailSAN covers the corner cases the ceremony's SAN translation
// can hit when the operator submits an arbitrary SAN set.
func TestIsEmailSAN(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"plain dns", "cp.test", false},
		{"email", "admin@cp.test", true},
		{"leading at", "@cp.test", false},
		{"trailing at", "admin@", false},
		{"empty", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isEmailSAN(tc.in))
		})
	}
}

// =============================================================================
// Error type assertions
// =============================================================================

// TestErrCeremonyCANotAvailable_HasMessage verifies the typed error renders
// a non-empty diagnostic string suitable for log scraping.
func TestErrCeremonyCANotAvailable_HasMessage(t *testing.T) {
	e := ErrCeremonyCANotAvailable{}
	assert.NotEmpty(t, e.Error())
	assert.Contains(t, e.Error(), "ceremony CA")
}
