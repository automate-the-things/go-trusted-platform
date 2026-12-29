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
//   - EK certificate chain validation (signed by Platform CA)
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
// subject is not parsed: this package does not check which host runs the VM.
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
//  2. Validate EK certificate chain (must chain to Platform CA) and that the
//     certificate is marked as an EK certificate (tcg-kp-EKCertificate)
//  3. Compare PCR values against expected state
//  4. Verify nonce matches expected value
//  5. Verify the age of the quote, when a maximum age is configured
//
// What a verified status does not say:
//
// The verifier does not vouch for the VM ID of an identity. The ID is what the
// attesting side was configured with; a verified status says only that the
// quote, the certificate chain, the nonce, the PCR values and the age are good.
// The verifier does not check that the quote key belongs to the EK certificate
// either. A caller must not select a policy, a baseline or a credential by the
// VM ID.
package vm
