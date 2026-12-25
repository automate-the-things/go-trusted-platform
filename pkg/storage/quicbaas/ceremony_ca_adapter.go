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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"sync/atomic"
	"time"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	xkmsca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
)

// ErrCeremonyCANotAvailable indicates the ceremony CA backend (the platform
// CA injected via SetCA) has not been wired yet. This typically means the
// caller invoked a ceremony operation before App.LoadCA() / App.InitCA()
// completed.
type ErrCeremonyCANotAvailable struct{}

// Error implements the error interface.
func (ErrCeremonyCANotAvailable) Error() string {
	return "ceremony CA backend not available (platform CA has not been loaded yet)"
}

// The weakest CSR keys the ceremony CA certifies.
const (
	minCeremonyRSABits   = 2048
	minCeremonyCurveBits = 256
)

// errCeremonySignCSR reports a ceremony CSR the adapter cannot certify.
type errCeremonySignCSR struct {
	Reason string
}

// Error implements the error interface.
func (e errCeremonySignCSR) Error() string {
	return "ceremony CA: sign CSR: " + e.Reason
}

// CeremonyCAProvider is the lazy accessor the adapter consults on every
// call to fetch the live platform CA. It returns nil when the CA has not
// been wired yet so the adapter can surface a typed error instead of
// dereferencing a nil receiver.
type CeremonyCAProvider func() xkmssdk.TrustedCA

// CeremonyCAAdapter satisfies the qrdb-side ceremony.CeremonyCA contract by
// delegating each call to the platform's go-xkms TrustedCA. It resolves the
// underlying CA lazily through a CeremonyCAProvider so the qrdb embedded
// transport can be wired at SDK-construction time (before the platform CA
// is loaded) and start dispatching as soon as the CA becomes available.
//
// Thread-safe: the provider is read via atomic load on every call so
// SetProvider can be invoked concurrently with in-flight ceremony
// operations. The underlying TrustedCA is responsible for its own
// concurrency guarantees (the contract documents them as safe).
type CeremonyCAAdapter struct {
	provider atomic.Pointer[CeremonyCAProvider]
}

// Compile-time check that the adapter satisfies the qrdb interface.
var _ quicbaas.QRDBCeremonyCA = (*CeremonyCAAdapter)(nil)

// NewCeremonyCAAdapter constructs an adapter bound to the supplied provider.
// Passing a nil provider is allowed and yields ErrCeremonyCANotAvailable on
// every method call until SetProvider installs one.
func NewCeremonyCAAdapter(provider CeremonyCAProvider) *CeremonyCAAdapter {
	a := &CeremonyCAAdapter{}
	if provider != nil {
		a.provider.Store(&provider)
	}
	return a
}

// SetProvider atomically swaps the underlying CA provider. Calls in flight
// against the previous provider complete normally; calls made after the
// swap see the new provider. Passing nil clears the provider so subsequent
// calls return ErrCeremonyCANotAvailable.
func (a *CeremonyCAAdapter) SetProvider(provider CeremonyCAProvider) {
	if a == nil {
		return
	}
	if provider == nil {
		a.provider.Store(nil)
		return
	}
	a.provider.Store(&provider)
}

// resolve fetches the current TrustedCA from the provider, returning a
// typed error when the provider is unset or yields nil.
func (a *CeremonyCAAdapter) resolve() (xkmssdk.TrustedCA, error) {
	if a == nil {
		return nil, ErrCeremonyCANotAvailable{}
	}
	provPtr := a.provider.Load()
	if provPtr == nil {
		return nil, ErrCeremonyCANotAvailable{}
	}
	prov := *provPtr
	if prov == nil {
		return nil, ErrCeremonyCANotAvailable{}
	}
	ca := prov()
	if ca == nil {
		return nil, ErrCeremonyCANotAvailable{}
	}
	return ca, nil
}

// SignCSR issues the ceremony certificate under the platform CA. The
// certificate is built here, not by the CA's SignCSR: the ceremony fixes the
// whole identity (RawSubject: CN=Username, OU=[TenantID, Profile], one RDN
// each), allows no SAN and states the exact key usages, and go-xkms
// SignOptions cannot express a two-OU subject. The CSR contributes only its
// public key and proof of possession; the CA contributes its certificate
// and signing key. A key below the strength floor is refused, and the
// certificate never outlives the CA certificate.
func (a *CeremonyCAAdapter) SignCSR(_ context.Context, csrPEM []byte, opts *quicbaas.QRDBCeremonySignCSROptions) (*x509.Certificate, error) {
	ca, err := a.resolve()
	if err != nil {
		return nil, err
	}
	if opts == nil {
		return nil, errCeremonySignCSR{Reason: "sign options are required"}
	}
	rawSubject, err := opts.RawSubject()
	if err != nil {
		return nil, err
	}
	der := csrPEM
	if block, _ := pem.Decode(csrPEM); block != nil {
		der = block.Bytes
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, errCeremonySignCSR{Reason: "parse CSR: " + err.Error()}
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, errCeremonySignCSR{Reason: "CSR signature: " + err.Error()}
	}
	if err := checkCeremonyKeyStrength(csr.PublicKey); err != nil {
		return nil, err
	}
	caCert, err := ca.CACertificate()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	notAfter := now.AddDate(0, 0, opts.ValidityDays)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}
	if !notAfter.After(now) {
		return nil, errCeremonySignCSR{Reason: "the certificate would already be expired"}
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		RawSubject:            rawSubject,
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              opts.KeyUsage,
		ExtKeyUsage:           opts.ExtKeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, ca)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(certDER)
}

// checkCeremonyKeyStrength refuses a CSR key below RSA-2048 or P-256, and any
// key type other than RSA, ECDSA and Ed25519.
func checkCeremonyKeyStrength(pub crypto.PublicKey) error {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if bits := key.N.BitLen(); bits < minCeremonyRSABits {
			return errCeremonySignCSR{Reason: fmt.Sprintf("RSA key of %d bits is below %d", bits, minCeremonyRSABits)}
		}
	case *ecdsa.PublicKey:
		if params := key.Curve.Params(); params.BitSize < minCeremonyCurveBits {
			return errCeremonySignCSR{Reason: "curve " + params.Name + " is below P-256"}
		}
	case ed25519.PublicKey:
	default:
		return errCeremonySignCSR{Reason: fmt.Sprintf("unsupported key type %T", pub)}
	}
	return nil
}

// CACertificate returns the platform CA's own certificate.
func (a *CeremonyCAAdapter) CACertificate() (*x509.Certificate, error) {
	ca, err := a.resolve()
	if err != nil {
		return nil, err
	}
	return ca.CACertificate()
}

// CABundle returns the PEM-encoded CA certificate chain.
func (a *CeremonyCAAdapter) CABundle() ([]byte, error) {
	ca, err := a.resolve()
	if err != nil {
		return nil, err
	}
	return ca.CABundle()
}

// IssueCertificate generates a new key pair and issues a certificate via the
// platform CA. The qrdb-side request is translated into a go-xkms
// CertificateRequest and the resulting IssuedCertificate is rendered back
// as the qrdb-side IssuedCert (cert/key PEM bytes plus parsed cert).
//
// The platform CA stores the generated key in its keystore as a side
// effect; the qrdb ceremony only needs the PEM bytes returned here so the
// share envelope it builds carries the private key out to the operator.
func (a *CeremonyCAAdapter) IssueCertificate(ctx context.Context, req *quicbaas.QRDBCeremonyIssueCertRequest) (*quicbaas.QRDBCeremonyIssuedCert, error) {
	ca, err := a.resolve()
	if err != nil {
		return nil, err
	}
	xkmsReq := translateIssueCertRequest(req)
	issued, err := ca.IssueCertificate(ctx, xkmsReq)
	if err != nil {
		return nil, err
	}
	out := &quicbaas.QRDBCeremonyIssuedCert{
		Certificate: issued.Certificate,
		CertPEM:     issued.CertificatePEM,
		KeyPEM:      issued.PrivateKeyPEM,
	}
	// Some keystore backends (TPM2 / PKCS11) intentionally withhold the
	// PEM key bytes so the key stays on the hardware boundary. The qrdb
	// ceremony tolerates a nil KeyPEM (it just won't deliver the key to
	// the operator); we do not synthesize one here.
	if out.CertPEM == nil && issued.Certificate != nil {
		out.CertPEM = pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: issued.Certificate.Raw,
		})
	}
	return out, nil
}

// translateIssueCertRequest converts the qrdb ceremony IssueCertRequest
// into the go-xkms CertificateRequest. SANs are partitioned into DNS,
// email, IP and URI buckets using net.ParseIP and a literal-IP test so a
// caller can pass mixed-form SANs and have them routed correctly.
func translateIssueCertRequest(req *quicbaas.QRDBCeremonyIssueCertRequest) *xkmsca.CACertificateRequest {
	if req == nil {
		return nil
	}
	out := &xkmsca.CACertificateRequest{
		Subject: xkmsca.CASubject{
			CommonName: req.CommonName,
		},
		Valid:       req.ValidityDays,
		KeyUsage:    req.KeyUsage,
		ExtKeyUsage: req.ExtKeyUsage,
	}
	if len(req.SANs) > 0 {
		sans := &xkmsca.CASubjectAlternativeNames{}
		for _, s := range req.SANs {
			if ip := net.ParseIP(s); ip != nil {
				sans.IPs = append(sans.IPs, ip.String())
				continue
			}
			// Naïve email vs DNS split: presence of an '@' implies an
			// email SAN; everything else is treated as a DNS SAN. The
			// qrdb ceremony only emits hostnames and IPs in practice,
			// so this fallback is mostly defensive.
			if isEmailSAN(s) {
				sans.Email = append(sans.Email, s)
				continue
			}
			sans.DNS = append(sans.DNS, s)
		}
		out.SANS = sans
	}
	return out
}

// isEmailSAN reports whether s looks like an email SAN. It avoids importing
// net/mail to keep the dependency surface small — an '@' followed by any
// non-empty user/domain segment is a sufficient signal for the ceremony's
// fixed SAN set.
func isEmailSAN(s string) bool {
	at := -1
	for i := 0; i < len(s); i++ {
		if s[i] == '@' {
			at = i
			break
		}
	}
	return at > 0 && at < len(s)-1
}
