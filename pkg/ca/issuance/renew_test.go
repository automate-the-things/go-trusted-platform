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

package issuance

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	xkmsbackend "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/backend"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
)

// renewKeyStore records the keys a renewal rotates.
type renewKeyStore struct {
	xkmsbackend.Backend
	rotated   []*xkmssdk.KeyAttributes
	rotateErr error
}

func (k *renewKeyStore) RotateKey(_ context.Context, attrs *xkmssdk.KeyAttributes) (crypto.PrivateKey, error) {
	if k.rotateErr != nil {
		return nil, k.rotateErr
	}
	k.rotated = append(k.rotated, attrs)
	return nil, nil
}

// renewCertStore records the certificates a renewal removes and holds the one
// a renewal leaves in it.
type renewCertStore struct {
	xkmssdk.CertStore
	deleted  []string
	held     *x509.Certificate
	storeErr error
}

func (s *renewCertStore) DeleteCertificate(cn string) error {
	s.deleted = append(s.deleted, cn)
	s.held = nil
	return nil
}

func (s *renewCertStore) StoreCertificate(cert *x509.Certificate) error {
	if s.storeErr != nil {
		return s.storeErr
	}
	if s.held != nil {
		return errors.New("the store already holds a certificate of this name")
	}
	s.held = cert
	return nil
}

// renewCA is the CA surface a renewal reaches; the steps record what they saw.
type renewCA struct {
	quicbaasca.CACertificateAuthority
	keyStore    *renewKeyStore
	certStore   *renewCertStore
	revokeOpts  []quicbaasca.RevokeOptions
	issued      []*quicbaasca.CACertificateRequest
	issueErr    error
	renewedCert *x509.Certificate
	// revokeErr fails a revocation; revokeSticks makes the failed one count.
	revokeErr    error
	revokeSticks bool
	revoked      bool
	revokedErr   error
	// issuedAtRevoke is how many certificates were issued before the revoke.
	issuedAtRevoke int
}

func newRenewCA() *renewCA {
	return &renewCA{
		keyStore:    &renewKeyStore{},
		certStore:   &renewCertStore{},
		renewedCert: &x509.Certificate{SerialNumber: big.NewInt(2)},
	}
}

func (c *renewCA) KeyStore() xkmsbackend.Backend {
	if c.keyStore == nil {
		return nil
	}
	return c.keyStore
}

func (c *renewCA) CertStore() xkmssdk.CertStore {
	if c.certStore == nil {
		return nil
	}
	return c.certStore
}

func (c *renewCA) RevokeCert(_ context.Context, _ *x509.Certificate, opts quicbaasca.RevokeOptions) error {
	c.revokeOpts = append(c.revokeOpts, opts)
	c.issuedAtRevoke = len(c.issued)
	if c.revokeErr != nil {
		c.revoked = c.revokeSticks
		return c.revokeErr
	}
	return nil
}

func (c *renewCA) IsRevoked(*big.Int) (bool, error) { return c.revoked, c.revokedErr }

func (c *renewCA) IssueCertificate(_ context.Context, req *quicbaasca.CACertificateRequest) (*quicbaasca.IssuedCertificate, error) {
	c.issued = append(c.issued, req)
	if c.issueErr != nil {
		return nil, c.issueErr
	}
	if err := c.certStore.StoreCertificate(c.renewedCert); err != nil {
		return nil, err
	}
	return &quicbaasca.IssuedCertificate{Certificate: c.renewedCert}, nil
}

func renewableCert() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: "svc.example.com", Organization: []string{"Example"}},
		PublicKeyAlgorithm: x509.ECDSA,
		DNSNames:           []string{"svc.example.com"},
		IPAddresses:        []net.IP{net.ParseIP("192.0.2.10")},
		KeyUsage:           x509.KeyUsageDigitalSignature,
	}
}

// Renewal re-keys under the same name (docs/ca/user.md "Renewing"): rotate
// the key, remove the old certificate, issue, and revoke the old one last
// without deleting the key.
func TestRenew_RotatesTheKeyAndIssuesOnIt(t *testing.T) {
	ca := newRenewCA()
	existing := renewableCert()

	renewed, err := Renew(context.Background(), ca, existing, RenewOptions{ValidDays: 90, PreserveSANs: true})

	require.NoError(t, err)
	assert.Same(t, ca.renewedCert, renewed)
	require.Len(t, ca.revokeOpts, 1)
	assert.Equal(t, 1, ca.issuedAtRevoke, "the old certificate is revoked once the new one is issued")
	assert.False(t, ca.revokeOpts[0].DeleteKeys, "a renewal keeps its key's name")
	require.Len(t, ca.keyStore.rotated, 1)
	assert.Equal(t, "svc.example.com", ca.keyStore.rotated[0].CN)
	assert.Equal(t, x509.ECDSA, ca.keyStore.rotated[0].KeyAlgorithm)
	assert.Equal(t, []string{"svc.example.com"}, ca.certStore.deleted)

	require.Len(t, ca.issued, 1)
	req := ca.issued[0]
	assert.Equal(t, 90, req.Valid)
	assert.Equal(t, "svc.example.com", req.Subject.CommonName)
	assert.Equal(t, "Example", req.Subject.Organization)
	assert.Equal(t, x509.KeyUsageDigitalSignature, req.KeyUsage)
	require.NotNil(t, req.SANS)
	assert.Equal(t, []string{"svc.example.com"}, req.SANS.DNS)
	assert.Equal(t, []string{"192.0.2.10"}, req.SANS.IPs)
	assert.Equal(t, xkmssdk.StoreSoftware, req.KeyAttributes.StoreType)
}

func TestRenew_NewSANsReplaceTheOldOnesAndNoFlagDropsThem(t *testing.T) {
	ca := newRenewCA()
	newSANs := &quicbaasca.CASubjectAlternativeNames{DNS: []string{"new.example.com"}}

	_, err := Renew(context.Background(), ca, renewableCert(), RenewOptions{ValidDays: 30, PreserveSANs: true, NewSANs: newSANs})
	require.NoError(t, err)
	_, err = Renew(context.Background(), ca, renewableCert(), RenewOptions{ValidDays: 30})
	require.NoError(t, err)

	require.Len(t, ca.issued, 2)
	assert.Same(t, newSANs, ca.issued[0].SANS)
	assert.Nil(t, ca.issued[1].SANS)
}

func TestRenew_RefusesACAWithoutItsStores(t *testing.T) {
	ca := newRenewCA()
	ca.keyStore = nil

	_, err := Renew(context.Background(), ca, renewableCert(), RenewOptions{ValidDays: 30})

	var storesErr *RenewStoresUnavailableError
	require.ErrorAs(t, err, &storesErr)
	assert.Empty(t, ca.revokeOpts, "nothing is revoked when the renewal cannot finish")
}

func TestRenew_AFailedRotationIssuesNothing(t *testing.T) {
	ca := newRenewCA()
	ca.keyStore.rotateErr = errors.New("rotation refused")

	_, err := Renew(context.Background(), ca, renewableCert(), RenewOptions{ValidDays: 30})

	var renewErr *RenewError
	require.ErrorAs(t, err, &renewErr)
	assert.Equal(t, "rotate the key", renewErr.Step)
	assert.ErrorIs(t, err, ca.keyStore.rotateErr)
	assert.Empty(t, ca.issued)
}

func TestRenew_AFailedIssueIsARenewError(t *testing.T) {
	ca := newRenewCA()
	ca.issueErr = errors.New("issuer down")

	_, err := Renew(context.Background(), ca, renewableCert(), RenewOptions{ValidDays: 30})

	var renewErr *RenewError
	require.ErrorAs(t, err, &renewErr)
	assert.Equal(t, "issue the renewed certificate", renewErr.Step)
	assert.EqualError(t, err, "failed to issue the renewed certificate: issuer down")
}

// A renewal that fails before the new certificate is issued leaves the holder
// with the old one: still valid, and still in the store.
func TestRenew_AFailureKeepsTheOldCertificate(t *testing.T) {
	failure := errors.New("the CA is down")
	for name, fail := range map[string]func(*renewCA){
		"rotation": func(ca *renewCA) { ca.keyStore.rotateErr = failure },
		"issue":    func(ca *renewCA) { ca.issueErr = failure },
	} {
		t.Run(name, func(t *testing.T) {
			ca := newRenewCA()
			existing := renewableCert()
			ca.certStore.held = existing
			fail(ca)

			_, err := Renew(context.Background(), ca, existing, RenewOptions{ValidDays: 30})

			require.ErrorIs(t, err, failure)
			assert.Empty(t, ca.revokeOpts, "the old certificate stays valid")
			assert.Same(t, existing, ca.certStore.held, "the old certificate stays in the store")
		})
	}
}

func TestRenew_ReportsAnOldCertificateItCannotPutBack(t *testing.T) {
	ca := newRenewCA()
	ca.issueErr = errors.New("issuer down")
	ca.certStore.storeErr = errors.New("store down")

	_, err := Renew(context.Background(), ca, renewableCert(), RenewOptions{ValidDays: 30})

	var renewErr *RenewError
	require.ErrorAs(t, err, &renewErr)
	assert.Equal(t, "issue the renewed certificate", renewErr.Step)
	require.ErrorIs(t, err, ca.issueErr)
	require.ErrorIs(t, err, ca.certStore.storeErr)
}

// A revocation that fails is an error, and the store holds the certificate
// that is valid: the old one, or the new one when the CA counts the old one as
// revoked or cannot say.
func TestRenew_AFailedRevocationLeavesAValidCertificateInTheStore(t *testing.T) {
	for name, tc := range map[string]struct {
		sticks  bool
		keepNew bool
	}{
		"the old one is not revoked": {},
		"the old one is revoked":     {sticks: true, keepNew: true},
	} {
		t.Run(name, func(t *testing.T) {
			ca := newRenewCA()
			existing := renewableCert()
			ca.certStore.held = existing
			ca.revokeErr = errors.New("revocation store down")
			ca.revokeSticks = tc.sticks

			_, err := Renew(context.Background(), ca, existing, RenewOptions{ValidDays: 30})

			var renewErr *RenewError
			require.ErrorAs(t, err, &renewErr)
			assert.Equal(t, "revoke the old certificate", renewErr.Step)
			require.ErrorIs(t, err, ca.revokeErr)
			want := existing
			if tc.keepNew {
				want = ca.renewedCert
			}
			assert.Same(t, want, ca.certStore.held)
		})
	}
}

// A revoked certificate is refused before its key or its entry is touched, and
// so is one whose revocation the CA cannot read.
func TestRenew_RefusesARevokedCertificate(t *testing.T) {
	outage := errors.New("revocation list unreachable")
	for name, tc := range map[string]struct {
		revoked bool
		err     error
	}{
		"revoked": {revoked: true},
		"unknown": {err: outage},
	} {
		t.Run(name, func(t *testing.T) {
			ca := newRenewCA()
			ca.revoked, ca.revokedErr = tc.revoked, tc.err

			_, err := Renew(context.Background(), ca, renewableCert(), RenewOptions{ValidDays: 30})

			var renewErr *RenewError
			require.ErrorAs(t, err, &renewErr)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			}
			assert.Empty(t, ca.keyStore.rotated)
			assert.Empty(t, ca.certStore.deleted)
			assert.Empty(t, ca.issued)
		})
	}
}
