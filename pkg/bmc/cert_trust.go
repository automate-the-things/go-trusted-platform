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

package bmc

import (
	"context"
	"crypto/x509"
	"fmt"
)

// Stages of a web certificate trust transition, named in
// ErrCertTrustTransition.
const (
	// CertTrustStageBefore is the step before the BMC is given the new
	// certificate (pre-publishing its DANE-EE record); a failure leaves
	// the BMC untouched.
	CertTrustStageBefore = "before"
	// CertTrustStageAfter is the step after the BMC serves the new
	// certificate (moving the SPKI pin, re-publishing TLSA, updating the
	// enrollment); a failure leaves the BMC on the new certificate with
	// trust still naming the old one.
	CertTrustStageAfter = "after"
)

// CertTrustTransition moves the trust the platform holds for a BMC's web
// certificate (SPKI pin, DANE TLSA records, device enrollment) from the old
// certificate to a replacement. Service.ReplaceWebCertificate refuses to run
// without one, so a replace never strands that trust.
type CertTrustTransition interface {
	// BeforeReplace runs before the BMC is given leaf. An error aborts
	// the replace.
	BeforeReplace(ctx context.Context, profileID uint64, cfg *Config, leaf *x509.Certificate) error
	// AfterReplace runs once the BMC has accepted leaf.
	AfterReplace(ctx context.Context, profileID uint64, cfg *Config, leaf *x509.Certificate) error
}

// ErrCertTrustTransitionUnavailable is returned by a web certificate
// replace on a Service built without a CertTrustTransition.
type ErrCertTrustTransitionUnavailable struct {
	ProfileID uint64
}

func (e ErrCertTrustTransitionUnavailable) Error() string {
	return fmt.Sprintf("bmc: profile %d: web certificate replace refused: no trust transition is configured to move the pin, TLSA records and enrollment", e.ProfileID)
}

// ErrCertTrustTransition reports a failed stage of a web certificate trust
// transition.
type ErrCertTrustTransition struct {
	ProfileID uint64
	Stage     string
	Cause     error
}

func (e ErrCertTrustTransition) Error() string {
	if e.Stage == CertTrustStageAfter {
		return fmt.Sprintf("bmc: profile %d: web certificate replaced but its trust was not moved: %v", e.ProfileID, e.Cause)
	}
	return fmt.Sprintf("bmc: profile %d: web certificate replace aborted before the BMC was changed: %v", e.ProfileID, e.Cause)
}

func (e ErrCertTrustTransition) Unwrap() error { return e.Cause }

// ErrInvalidCertificatePEM is returned when a replacement certificate is not
// a PEM bundle starting with a parseable CERTIFICATE block.
type ErrInvalidCertificatePEM struct {
	Reason string
}

func (e ErrInvalidCertificatePEM) Error() string {
	return "bmc: invalid certificate PEM: " + e.Reason
}
