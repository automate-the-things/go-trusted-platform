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

// Package vm provides VM attestation capabilities using vTPM (virtual Trusted
// Platform Module) for quote generation and verification.
//
// The vm package enables attestation of virtual machines running on trusted
// hosts. It supports:
//   - vTPM-based AIK/AK quote generation
//   - Quote signature verification
//   - EK certificate validation (EK profile, signed by Platform CA)
//   - PCR value matching against expected state
//
// Key components:
//   - VMAttestor: Generates TPM quotes from a VM's vTPM
//   - VMVerifier: Verifies quotes and validates attestation claims
//
// VM Identity:
//
// A VM is identified by the instance ID its caller gives the attestor
// (AttestorConfig.VMID) together with its vTPM EK certificate. The certificate
// subject is not parsed. The verifier attributes evidence to a VM ID only when
// the quote's AIK and the EK are the keys enrolled for it, which
// VerifierConfig.LookupEnrollment returns; without a lookup no quote is
// verified.
//
// Host Binding:
//
// A VM quote does not prove which host the VM runs beside, so one relayed
// through another host looks the same. Until the host's binding quote can be
// appraised with it, VerifyQuote and VerifyAttestation refuse every quote with
// ErrHostBindingUnavailable; the result's fields say which checks passed.
//
// Quote Generation Process:
//  1. Load AIK/AK from vTPM
//  2. Read specified PCR values
//  3. Generate TPM quote signed by AIK/AK
//  4. Include nonce for freshness
//  5. Return signed quote with PCR values
//
// Quote Verification Process:
//  1. Verify AIK/AK signature on quote
//  2. Validate EK certificate (must chain to Platform CA and carry
//     tcg-kp-EKCertificate, so another certificate of that CA is refused)
//  3. Match the AIK and the EK with the keys enrolled for the VM ID
//  4. Compare PCR values against expected state
//  5. Verify nonce matches expected value
package vm
