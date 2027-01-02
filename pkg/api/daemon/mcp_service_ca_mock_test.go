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

package daemon

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"time"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	xkmsbackend "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/backend"
	xkmsca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// =============================================================================
// Mock CertStore for testing MCP service provider success paths
// =============================================================================

// mockCertStoreForMCPCoverage implements xkmssdk.CertStore for testing
type mockCertStoreForMCPCoverage struct {
	certs  map[string]*x509.Certificate
	chains map[string][]*x509.Certificate
	crls   map[string]*x509.RevocationList
}

func newMockCertStoreForMCPCoverage() *mockCertStoreForMCPCoverage {
	return &mockCertStoreForMCPCoverage{
		certs:  make(map[string]*x509.Certificate),
		chains: make(map[string][]*x509.Certificate),
		crls:   make(map[string]*x509.RevocationList),
	}
}

func (s *mockCertStoreForMCPCoverage) StoreCertificate(cert *x509.Certificate) error {
	// The real store is keyed by CN: a new certificate replaces the old one.
	if err := s.DeleteCertificate(cert.Subject.CommonName); err != nil {
		return err
	}
	serial := hex.EncodeToString(cert.SerialNumber.Bytes())
	s.certs[serial] = cert
	return nil
}

func (s *mockCertStoreForMCPCoverage) GetCertificate(serial string) (*x509.Certificate, error) {
	if cert, ok := s.certs[serial]; ok {
		return cert, nil
	}
	for _, cert := range s.certs {
		if cert.Subject.CommonName == serial {
			return cert, nil
		}
	}
	return nil, errors.New("certificate not found")
}

func (s *mockCertStoreForMCPCoverage) ListCertificates() ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, cert := range s.certs {
		certs = append(certs, cert)
	}
	return certs, nil
}

func (s *mockCertStoreForMCPCoverage) DeleteCertificate(cn string) error {
	for serial, cert := range s.certs {
		if serial == cn || cert.Subject.CommonName == cn {
			delete(s.certs, serial)
		}
	}
	return nil
}

func (s *mockCertStoreForMCPCoverage) StoreCertificateChain(chain []*x509.Certificate) error {
	return nil
}

func (s *mockCertStoreForMCPCoverage) GetCertificateChain(cn string) ([]*x509.Certificate, error) {
	if chain, ok := s.chains[cn]; ok {
		return chain, nil
	}
	return nil, errors.New("chain not found")
}

func (s *mockCertStoreForMCPCoverage) StoreCRL(crl *x509.RevocationList) error {
	return nil
}

func (s *mockCertStoreForMCPCoverage) GetCRL(issuer string) (*x509.RevocationList, error) {
	if crl, ok := s.crls[issuer]; ok {
		return crl, nil
	}
	return nil, errors.New("CRL not found")
}

func (s *mockCertStoreForMCPCoverage) VerifyCertificate(cert *x509.Certificate, roots *x509.CertPool) error {
	return nil
}

func (s *mockCertStoreForMCPCoverage) IsRevoked(cert *x509.Certificate) (bool, error) {
	return false, nil
}

func (s *mockCertStoreForMCPCoverage) Close() error {
	return nil
}

// =============================================================================
// Mock CA for testing MCP service provider success paths
// =============================================================================

// mockCAForMCPCoverage implements ca.TCGCA for testing success paths.
type mockCAForMCPCoverage struct {
	baseMockCA
	initialized      bool
	identity         string
	rootCert         *x509.Certificate
	intermCert       *x509.Certificate
	defaultKeyAlg    x509.PublicKeyAlgorithm
	defaultSigAlg    x509.SignatureAlgorithm
	validity         int
	privateKey       *ecdsa.PrivateKey
	certStore        xkmssdk.CertStore
	issuedCerts      []*x509.Certificate
	revokedCerts     []*x509.Certificate
	generateCRLErr   error
	crlData          []byte
	bundleData       []byte
	bundleErr        error
	issueCertErr     error
	revokeErr        error
	verifyChainsResp [][]*x509.Certificate
	verifyChainsErr  error
}

func newMockCAForMCPCoverage() *mockCAForMCPCoverage {
	privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootCert := generateTestCertificateForMCPCoverage("Test Root CA", true, nil, privateKey)
	intermCert := generateTestCertificateForMCPCoverage("Test Intermediate CA", true, rootCert, privateKey)

	return &mockCAForMCPCoverage{
		initialized:   true,
		identity:      "Test CA",
		rootCert:      rootCert,
		intermCert:    intermCert,
		defaultKeyAlg: x509.ECDSA,
		defaultSigAlg: x509.ECDSAWithSHA256,
		validity:      365,
		privateKey:    privateKey,
		certStore:     newMockCertStoreForMCPCoverage(),
	}
}

func generateTestCertificateForMCPCoverage(cn string, isCA bool, parent *x509.Certificate, key *ecdsa.PrivateKey) *x509.Certificate {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Test Org"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
	}

	if isCA {
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		template.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}

	parentCert := template
	if parent != nil {
		parentCert = parent
	}

	certDER, _ := x509.CreateCertificate(rand.Reader, template, parentCert, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(certDER)
	return cert
}

// Implement crypto.Signer interface
func (m *mockCAForMCPCoverage) Public() crypto.PublicKey { return &m.privateKey.PublicKey }

func (m *mockCAForMCPCoverage) Sign(r io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	return ecdsa.SignASN1(r, m.privateKey, digest)
}

func (m *mockCAForMCPCoverage) IsInitialized() bool { return m.initialized }

func (m *mockCAForMCPCoverage) Identity() string { return m.identity }

func (m *mockCAForMCPCoverage) DefaultKeyAlgorithm() x509.PublicKeyAlgorithm { return m.defaultKeyAlg }

func (m *mockCAForMCPCoverage) DefaultSignatureAlgorithm() x509.SignatureAlgorithm {
	return m.defaultSigAlg
}

func (m *mockCAForMCPCoverage) DefaultValidityPeriod() int { return m.validity }

func (m *mockCAForMCPCoverage) TrustedRoot() (*x509.Certificate, error) { return m.rootCert, nil }

func (m *mockCAForMCPCoverage) TrustedIntermediate() (*x509.Certificate, error) {
	return m.intermCert, nil
}

func (m *mockCAForMCPCoverage) CertStore() xkmssdk.CertStore { return m.certStore }

func (m *mockCAForMCPCoverage) KeyStore() xkmsbackend.Backend { return &rotatingKeyStore{} }

func (m *mockCAForMCPCoverage) Signer(_ context.Context) (crypto.Signer, error) { return m, nil }

func (m *mockCAForMCPCoverage) CASigner(_ context.Context, _ xkmssdk.StoreType, _ x509.PublicKeyAlgorithm) (crypto.Signer, error) {
	return m, nil
}

func (m *mockCAForMCPCoverage) IssueCertificate(_ context.Context, req *xkmsca.CACertificateRequest) (*xkmsca.IssuedCertificate, error) {
	if m.issueCertErr != nil {
		return nil, m.issueCertErr
	}
	cert := generateTestCertificateForMCPCoverage(req.Subject.CommonName, req.IsCA, m.intermCert, m.privateKey)
	m.issuedCerts = append(m.issuedCerts, cert)
	if m.certStore != nil {
		m.certStore.StoreCertificate(cert)
	}
	return &xkmsca.IssuedCertificate{Certificate: cert}, nil
}

func (m *mockCAForMCPCoverage) RevokeCert(_ context.Context, cert *x509.Certificate, _ xkmsca.RevokeOptions) error {
	if m.revokeErr != nil {
		return m.revokeErr
	}
	m.revokedCerts = append(m.revokedCerts, cert)
	return nil
}

func (m *mockCAForMCPCoverage) Verify(certificate *x509.Certificate, _ ...crypto.Signer) ([][]*x509.Certificate, error) {
	if m.verifyChainsErr != nil {
		return nil, m.verifyChainsErr
	}
	if m.verifyChainsResp != nil {
		return m.verifyChainsResp, nil
	}
	return [][]*x509.Certificate{{certificate, m.intermCert, m.rootCert}}, nil
}

func (m *mockCAForMCPCoverage) CABundle() ([]byte, error) {
	if m.bundleErr != nil {
		return nil, m.bundleErr
	}
	if m.bundleData != nil {
		return m.bundleData, nil
	}
	return m.rootCert.Raw, nil
}

func (m *mockCAForMCPCoverage) CABundleFiltered(_ xkmssdk.StoreType, _ x509.PublicKeyAlgorithm) ([]byte, error) {
	if m.bundleErr != nil {
		return nil, m.bundleErr
	}
	if m.bundleData != nil {
		return m.bundleData, nil
	}
	return m.rootCert.Raw, nil
}

func (m *mockCAForMCPCoverage) ParseBundle(bundle []byte) ([]*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(bundle)
	if err != nil {
		return nil, err
	}
	return []*x509.Certificate{cert}, nil
}

func (m *mockCAForMCPCoverage) RootCertificate(_ *x509.Certificate) (*x509.Certificate, error) {
	return m.rootCert, nil
}

func (m *mockCAForMCPCoverage) GenerateCRL(_ context.Context) ([]byte, error) {
	if m.generateCRLErr != nil {
		return nil, m.generateCRLErr
	}
	if m.crlData != nil {
		return m.crlData, nil
	}
	template := &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(24 * time.Hour),
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, template, m.rootCert, m.privateKey)
	if err != nil {
		return nil, err
	}
	return crlDER, nil
}

// =============================================================================
// Helper to create CAGRPCService with mock CA
// =============================================================================

func createCAGRPCServiceForMCPCoverage(mockCA *mockCAForMCPCoverage) *CAGRPCService {
	logger := logging.DefaultLogger()
	return NewCAGRPCService(logger, mockCA, nil)
}
