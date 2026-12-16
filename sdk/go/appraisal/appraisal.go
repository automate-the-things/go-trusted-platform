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

// Package appraisal re-exports the go-xkms attestation Verifier appraisal
// through the go-trusted-platform SDK (SPEC row sdk-attestation-appraisal).
//
// Every name here is a type alias of, or a function forwarding to, the go-xkms
// SDK symbol it names, so evidence appraised through this package returns the
// same Verdict, per-check results and failure class as go-xkms directly: there
// is no second implementation to drift.
//
// A Verifier renders a Verdict on a peer's TPM quote evidence under a
// provisioned Policy. The Verdict says whether the evidence passed, which of
// the eight checks held (Checks), and the class of a negative verdict
// (FailureAbsence: nothing was proven; FailureCryptographic: the evidence was
// wrong). Verify fails closed: every question about the evidence is answered
// in the Verdict, and an error is returned only for an unusable Policy
// (*PolicyError) or a done context (*ContextError).
package appraisal

import (
	"crypto/tls"
	"time"

	xkms "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

// Verifier renders a Verdict on a peer's attestation evidence under a policy.
// Implementations are safe for concurrent use.
type Verifier = xkms.PeerAttestationVerifier

// VerifierOption configures a Verifier built by NewVerifier.
type VerifierOption = xkms.PeerVerifierOption

// Evidence is what the attested peer reports: its attestation key
// certificate, the TPM quote and signature, the reported PCR values and when
// the evidence was collected.
type Evidence = xkms.PeerEvidence

// Policy is what the verifier already knows and demands: trust anchors, the
// PCR baseline, required registers, maximum evidence age and the channel
// binding. It is provisioned, never learned from the peer.
type Policy = xkms.PeerPolicy

// Verdict is the attestation result: Passed, the per-check outcome (Checks),
// the failure class of a negative verdict, the joined reasons, and the proven
// PCR values.
type Verdict = xkms.PeerVerdict

// Checks reports each verification step individually; a field is true when
// the check ran and held.
type Checks = xkms.PeerChecks

// ClockInfo is the TPM clock information carried by a quote.
type ClockInfo = xkms.PeerClockInfo

// FailureClass says what kind of failure a negative verdict is.
type FailureClass = xkms.PeerFailureClass

// Failure classes of a Verdict.
const (
	// FailureNone means the verdict passed.
	FailureNone = xkms.PeerFailureNone
	// FailureAbsence means a check could not run: nothing was proven about
	// the peer's state, but it is denied.
	FailureAbsence = xkms.PeerFailureAbsence
	// FailureCryptographic means a check ran and the evidence was wrong.
	FailureCryptographic = xkms.PeerFailureCryptographic
)

// Errors returned by Verify and the helpers below.
type (
	// PolicyError reports an unusable Policy.
	PolicyError = xkms.PeerPolicyError
	// ContextError reports that the context ended before the verdict.
	ContextError = xkms.PeerContextError
	// ChannelBindingError reports that a TLS channel binding could not be
	// derived.
	ChannelBindingError = xkms.PeerChannelBindingError
)

// NewVerifier returns the go-xkms peer attestation Verifier.
//
// It and the helpers below are functions that forward to go-xkms, not
// variables bound to it, so no importing package can replace them for every
// SDK caller in the process.
func NewVerifier(opts ...VerifierOption) Verifier {
	return xkms.NewPeerAttestationVerifier(opts...)
}

// WithClock sets the clock the Verifier judges validity and freshness by.
func WithClock(now func() time.Time) VerifierOption {
	return xkms.WithPeerVerifierClock(now)
}

// ChannelBinding derives the TLS exporter value a quote is bound to.
func ChannelBinding(state *tls.ConnectionState) ([]byte, error) {
	return xkms.PeerChannelBinding(state)
}

// QualifyingData returns the qualifying data a quote must carry for a nonce
// and channel binding.
func QualifyingData(nonce, channelBinding []byte) []byte {
	return xkms.PeerQualifyingData(nonce, channelBinding)
}
