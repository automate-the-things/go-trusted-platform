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
	"crypto/x509"
	"errors"
	"sync"
	"time"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
)

// errAlreadyRevoked refuses the renewal of a revoked certificate.
var errAlreadyRevoked = errors.New("the certificate is already revoked")

// errSuperseded refuses the renewal of a certificate that is no longer the one
// the store holds under its common name.
var errSuperseded = errors.New("the certificate store holds another certificate of this name")

// settleTimeout bounds the steps that follow the issue. They run to their end
// when the caller is gone, so that one certificate of the two stays valid.
const settleTimeout = 30 * time.Second

// renewals holds the lock of each common name being renewed in this process.
var renewals = nameLocks{held: make(map[string]*nameLock)}

// nameLocks is one lock per name; a name nobody holds or waits for takes no
// memory.
type nameLocks struct {
	mu   sync.Mutex
	held map[string]*nameLock
}

type nameLock struct {
	sync.Mutex
	users int
}

// lock takes name's lock and returns its release.
func (l *nameLocks) lock(name string) func() {
	l.mu.Lock()
	entry := l.held[name]
	if entry == nil {
		entry = &nameLock{}
		l.held[name] = entry
	}
	entry.users++
	l.mu.Unlock()

	entry.Lock()
	return func() {
		entry.Unlock()
		l.mu.Lock()
		defer l.mu.Unlock()
		if entry.users--; entry.users == 0 {
			delete(l.held, name)
		}
	}
}

// RenewOptions is what a renewal changes about the certificate it replaces.
type RenewOptions struct {
	// ValidDays is the renewed certificate's validity.
	ValidDays int
	// PreserveSANs carries the old certificate's subject alternative names.
	PreserveSANs bool
	// NewSANs replaces the subject alternative names; it wins over PreserveSANs.
	NewSANs *quicbaasca.CASubjectAlternativeNames
}

// Renew replaces existing with a certificate on re-keyed material, as
// docs/ca/user.md "Renewing" describes: it rotates the old certificate's key to
// new material under the same key name, issues the new certificate on that key,
// and revokes the old certificate last. A step that fails before then leaves
// the old certificate valid and in the certificate store, though not the key's
// earlier material current. A failed last step leaves the new certificate in the
// store unless the CA revoked it and the old one is valid. Renewals of one
// common name run one after the other, and a certificate that is revoked, or
// that the store no longer holds, is refused.
// The key keeps its name because the SDK KMS keeps a deleted key's name
// reserved: a revoke with DeleteKeys followed by a fresh generation under the
// same CN fails with already_exists. Every transport renews through here.
func Renew(ctx context.Context, ca quicbaasca.CACertificateAuthority, existing *x509.Certificate, opts RenewOptions) (*x509.Certificate, error) {
	keyStore := ca.KeyStore()
	certStore := ca.CertStore()
	if keyStore == nil || certStore == nil {
		return nil, &RenewStoresUnavailableError{}
	}

	name := existing.Subject.CommonName
	defer renewals.lock(name)()

	stored, err := certStore.GetCertificate(name)
	if err != nil {
		return nil, &RenewError{Step: "read the old certificate from the store", Err: err}
	}
	if stored == nil || stored.SerialNumber.Cmp(existing.SerialNumber) != 0 {
		return nil, &RenewError{Step: "replace the old certificate", Err: errSuperseded}
	}
	revoked, err := IsRevoked(ctx, ca, nil, existing.SerialNumber)
	if err != nil {
		return nil, &RenewError{Step: "read the old certificate's revocation", Err: err}
	}
	if revoked {
		return nil, &RenewError{Step: "revoke the old certificate", Err: errAlreadyRevoked}
	}

	rotateAttrs := &xkmssdk.KeyAttributes{
		CN:           existing.Subject.CommonName,
		KeyAlgorithm: existing.PublicKeyAlgorithm,
	}
	if _, err := keyStore.RotateKey(ctx, rotateAttrs); err != nil {
		return nil, &RenewError{Step: "rotate the key", Err: err}
	}

	// IssueCertificate refuses a CN the certificate store still holds.
	if err := certStore.DeleteCertificate(existing.Subject.CommonName); err != nil {
		return nil, &RenewError{Step: "remove the old certificate", Err: err}
	}

	issued, err := ca.IssueCertificate(ctx, renewalRequest(existing, opts))
	if err != nil {
		return nil, &RenewError{Step: "issue the renewed certificate", Err: putBack(certStore, existing, err)}
	}

	settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
	defer cancel()
	if err := ca.RevokeCert(settleCtx, existing, quicbaasca.RevokeOptions{}); err != nil {
		err = backOut(settleCtx, ca, existing, issued.Certificate, err)
		return nil, &RenewError{Step: "revoke the old certificate", Err: err}
	}
	return issued.Certificate, nil
}

// backOut puts existing back in place of issued after cause kept the CA from
// revoking existing, and returns cause with what else failed. The new
// certificate leaves the store only once the CA has revoked it: a valid
// certificate outside the store cannot be found to be revoked. It also stays
// when existing is revoked, or may be.
func backOut(ctx context.Context, ca quicbaasca.CACertificateAuthority, existing, issued *x509.Certificate, cause error) error {
	revoked, err := IsRevoked(ctx, ca, nil, existing.SerialNumber)
	if err != nil {
		return errors.Join(cause, err)
	}
	if revoked {
		return cause
	}
	if err := ca.RevokeCert(ctx, issued, quicbaasca.RevokeOptions{}); err != nil {
		return errors.Join(cause, &RenewError{Step: "revoke the renewed certificate", Err: err})
	}
	if err := ca.CertStore().DeleteCertificate(existing.Subject.CommonName); err != nil {
		return errors.Join(cause, &RenewError{Step: "remove the renewed certificate", Err: err})
	}
	return putBack(ca.CertStore(), existing, cause)
}

// putBack stores the old certificate again after cause ended its renewal, and
// returns cause, joined with the store's error when that fails too.
func putBack(certStore xkmssdk.CertStore, existing *x509.Certificate, cause error) error {
	if err := certStore.StoreCertificate(existing); err != nil {
		return errors.Join(cause, &RenewError{Step: "put the old certificate back in the store", Err: err})
	}
	return cause
}

// renewalRequest is the issue request for existing's renewal: its subject,
// constraints and usages, the validity and names opts selects, on the
// software-store TLS key that carries its common name.
func renewalRequest(existing *x509.Certificate, opts RenewOptions) *quicbaasca.CACertificateRequest {
	req := &quicbaasca.CACertificateRequest{
		Subject: quicbaasca.CASubject{
			CommonName:         existing.Subject.CommonName,
			Organization:       firstOrEmpty(existing.Subject.Organization),
			OrganizationalUnit: firstOrEmpty(existing.Subject.OrganizationalUnit),
			Country:            firstOrEmpty(existing.Subject.Country),
			Province:           firstOrEmpty(existing.Subject.Province),
			Locality:           firstOrEmpty(existing.Subject.Locality),
			Address:            firstOrEmpty(existing.Subject.StreetAddress),
			PostalCode:         firstOrEmpty(existing.Subject.PostalCode),
		},
		Valid:       opts.ValidDays,
		IsCA:        existing.IsCA,
		MaxPathLen:  existing.MaxPathLen,
		KeyUsage:    existing.KeyUsage,
		ExtKeyUsage: existing.ExtKeyUsage,
		KeyAttributes: &xkmssdk.KeyAttributes{
			CN:           existing.Subject.CommonName,
			KeyAlgorithm: existing.PublicKeyAlgorithm,
			StoreType:    xkmssdk.StoreSoftware,
			KeyType:      xkmssdk.KeyTypeTLS,
		},
	}

	switch {
	case opts.NewSANs != nil:
		req.SANS = opts.NewSANs
	case opts.PreserveSANs:
		req.SANS = existingSANs(existing)
	}
	return req
}

// existingSANs is existing's subject alternative names, or nil when it has none.
func existingSANs(existing *x509.Certificate) *quicbaasca.CASubjectAlternativeNames {
	if len(existing.DNSNames) == 0 && len(existing.IPAddresses) == 0 &&
		len(existing.EmailAddresses) == 0 && len(existing.URIs) == 0 {
		return nil
	}
	sans := &quicbaasca.CASubjectAlternativeNames{
		DNS:   existing.DNSNames,
		Email: existing.EmailAddresses,
	}
	for _, ip := range existing.IPAddresses {
		sans.IPs = append(sans.IPs, ip.String())
	}
	for _, uri := range existing.URIs {
		sans.URIs = append(sans.URIs, uri.String())
	}
	return sans
}

func firstOrEmpty(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}
