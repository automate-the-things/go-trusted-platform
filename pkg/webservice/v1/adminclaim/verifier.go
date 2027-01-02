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

package adminclaim

import (
	"crypto/tls"
	"crypto/x509"
)

// CertificateVerifier recognises the system administrator's client
// certificate on a TLS connection. It applies the identity rules of the claim
// ceremony: the certificate chains to the admin trust anchor and names the
// administrator in the operating tenant.
type CertificateVerifier struct {
	anchors       *x509.CertPool
	adminUsername string
	tenantID      string
}

// NewCertificateVerifier returns a verifier for the administrator
// adminUsername of tenantID under anchors. A missing anchor or tenant refuses
// every connection.
func NewCertificateVerifier(anchors *x509.CertPool, adminUsername, tenantID string) *CertificateVerifier {
	return &CertificateVerifier{anchors: anchors, adminUsername: adminUsername, tenantID: tenantID}
}

// AdminUsername is the administrator the verifier recognises.
func (v *CertificateVerifier) AdminUsername() string { return v.adminUsername }

// TenantID is the tenant the administrator belongs to.
func (v *CertificateVerifier) TenantID() string { return v.tenantID }

// VerifyConnection returns nil when the peer of state holds the
// administrator's certificate. Only the leaf of a chain the handshake verified
// counts: the peer proved possession of that key and of no other certificate
// it sent.
func (v *CertificateVerifier) VerifyConnection(state *tls.ConnectionState) error {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return ErrCertificateInvalid{Reason: "the connection carries no verified client certificate"}
	}
	return verifyAdminCertificate(state.VerifiedChains[0][0], v.anchors, v.adminUsername, v.tenantID)
}
