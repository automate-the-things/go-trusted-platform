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

package ca

// The ACME client names below are re-exported from the go-quicbaas SDK, the
// narrowest upstream package that exports all of them. Every type is an
// alias and every constant is bound to the upstream value, so a value
// crosses the boundary without conversion. They are the client's types: the
// platform's own ACME server is described in docs/ca/acme.md.

import upstream "github.com/jeremyhahn/go-quicbaas/sdk/go"

// ACMEClient is the ACME protocol client that orders, issues and renews
// certificates.
type ACMEClient = upstream.ACMEClient

// ACMEClientConfig is the connection configuration of an ACMEClient: the
// directory URL, timeouts, retries and trusted roots.
type ACMEClientConfig = upstream.ACMEClientConfig

// ACMEClientParams are the parameters NewACMEClient takes: the account
// signer and email, the ACMEClientConfig, the logger and the storage.
type ACMEClientParams = upstream.ACMEClientParams

// ACMECertificateRequest describes a certificate the ACME client issues,
// renews or cross-signs.
type ACMECertificateRequest = upstream.ACMECertificateRequest

// ACMEEnrollmentConfig configures a TPM device enrolment through ACME: the
// challenge type, the address and port of the challenge exchange, the common
// name and the PCR selection of a device-attest-01 challenge.
type ACMEEnrollmentConfig = upstream.ACMEEnrollmentConfig

// ACMEOrder is an ACME order resource (RFC 8555 §7.1.3).
type ACMEOrder = upstream.ACMEOrder

// ACMEOrderIdentifier is an identifier of an ACMEOrder, such as a DNS name
// or an IP address.
type ACMEOrderIdentifier = upstream.ACMEOrderIdentifier

// ACMEOrderStatus is the status code of an ACMEOrder.
type ACMEOrderStatus = upstream.ACMEOrderStatus

// NewACMEClient creates an ACMEClient from ACMEClientParams. It refuses nil
// params with ACMEErrInvalidConfiguration, and params without an account
// signer or account storage with an error of its own.
func NewACMEClient(params *ACMEClientParams) (*ACMEClient, error) {
	return upstream.NewACMEClient(params)
}

// ACMEErrInvalidConfiguration is the error NewACMEClient returns for nil or
// invalid ACMEClientParams.
var ACMEErrInvalidConfiguration = upstream.ACMEErrInvalidConfiguration

// ACME challenge types.
const (
	// ACMEChallengeTypeHTTP01 is the http-01 challenge (RFC 8555 §8.3).
	ACMEChallengeTypeHTTP01 = upstream.ACMEChallengeTypeHTTP01
	// ACMEChallengeTypeDNS01 is the dns-01 challenge (RFC 8555 §8.4).
	ACMEChallengeTypeDNS01 = upstream.ACMEChallengeTypeDNS01
	// ACMEChallengeTypeDeviceAttest01 is the device-attest-01 challenge, by
	// which a device proves its identity with an attestation statement.
	ACMEChallengeTypeDeviceAttest01 = upstream.ACMEChallengeTypeDeviceAttest01
	// ACMEChallengeTypeEnroll01 is the enroll-01 challenge, a TCG TPM
	// enrolment.
	ACMEChallengeTypeEnroll01 = upstream.ACMEChallengeTypeEnroll01
	// ACMEChallengeTypeEndorse01 is the endorse-01 challenge, a TPM
	// endorsement key proof.
	ACMEChallengeTypeEndorse01 = upstream.ACMEChallengeTypeEndorse01
)

// ACME resource status values (RFC 8555 §7.1.6).
const (
	// ACMEStatusValid is the "valid" status.
	ACMEStatusValid = upstream.ACMEStatusValid
	// ACMEStatusPending is the "pending" status.
	ACMEStatusPending = upstream.ACMEStatusPending
	// ACMEStatusProcessing is the "processing" status.
	ACMEStatusProcessing = upstream.ACMEStatusProcessing
	// ACMEStatusReady is the "ready" status.
	ACMEStatusReady = upstream.ACMEStatusReady
	// ACMEStatusInvalid is the "invalid" status.
	ACMEStatusInvalid = upstream.ACMEStatusInvalid
	// ACMEStatusDeactivated is the "deactivated" status.
	ACMEStatusDeactivated = upstream.ACMEStatusDeactivated
	// ACMEStatusExpired is the "expired" status.
	ACMEStatusExpired = upstream.ACMEStatusExpired
	// ACMEStatusRevoked is the "revoked" status.
	ACMEStatusRevoked = upstream.ACMEStatusRevoked
)
