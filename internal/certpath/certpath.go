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

// Package certpath holds the rule for where a certificate path ends.
package certpath

import (
	"bytes"
	"crypto/x509"
)

// SelfSigned reports whether cert is signed with its own key, so that no
// certificate comes above it in a path. Equal issuer and subject names alone
// do not say that: a CA that changes its key issues a certificate for its new
// key under its own name, signed with the old one (RFC 5280, section 3.2,
// calls it self-issued), and the path goes on from there.
//
// It states how the certificate is made, not whether it is trusted.
func SelfSigned(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}
