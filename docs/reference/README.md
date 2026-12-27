# Reference standards

> **Status: REFERENCE** · Scope: the documents in this folder · Last verified: 2026-12-23
> One entry per document: its title and revision, and the packages that implement it.

The standards are copied verbatim and never edited; a new revision replaces its file. "Not cited by number" means that no Go file names the document; where a package uses the algorithm it specifies, the entry says so.

## ACME

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [acme/rfc8555.txt](acme/rfc8555.txt) | Automatic Certificate Management Environment (ACME) | RFC 8555, March 2019 | `pkg/acme/`; `pkg/webservice/v1/`; `pkg/cli/commands/acme/` |
| [acme/draft-ietf-acme-device-attest-10.txt](acme/draft-ietf-acme-device-attest-10.txt) | Automatic Certificate Management Environment (ACME) Device Attestation Extension | draft, pinned at revision -10, 10 August 2026 | `pkg/firmware/avr/attestation/`; `pkg/webservice/v1/`; `pkg/bootstrap/`; `pkg/daemon/commands/`; `pkg/cli/commands/acme/` |

## BGP

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [bgp/rfc4724.txt](bgp/rfc4724.txt) | Graceful Restart Mechanism for BGP | RFC 4724, January 2007 | `pkg/sdn/bgp/`; see [bgp/README.md](bgp/README.md) |

## Container storage

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [csi/spec.md](csi/spec.md) | Container Storage Interface (CSI) | v1.14.0, 17 November 2026 | planned, row `kubernetes-csi`; see [csi/README.md](csi/README.md) |

## Remote attestation

[rats/README.md](rats/README.md) gives the detail of each package's part.

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [rats/rfc9334.txt](rats/rfc9334.txt) | Remote ATtestation procedureS (RATS) Architecture | RFC 9334, January 2023 | `pkg/attestation/`; `pkg/policy/opa/policies/`; `pkg/sdn/policy/` |
| [rats/rfc9683.txt](rats/rfc9683.txt) | Remote Integrity Verification of Network Devices Containing Trusted Platform Modules | RFC 9683, December 2024 | `pkg/sdn/policy/`; the enrollment paths in [rats/README.md](rats/README.md) |
| [rats/rfc9711.txt](rats/rfc9711.txt) | The Entity Attestation Token (EAT) | RFC 9711, April 2025 | `pkg/attestation/` |
| [rats/rfc9781.txt](rats/rfc9781.txt) | A Concise Binary Object Representation (CBOR) Tag for Unprotected CBOR Web Token Claims Sets (UCCS) | RFC 9781, May 2025 | `pkg/attestation/` |
| [rats/rfc9782.txt](rats/rfc9782.txt) | Entity Attestation Token (EAT) Media Types | RFC 9782, May 2025 | `pkg/attestation/` |
| [rats/rfc9999.txt](rats/rfc9999.txt) | Remote ATtestation procedureS (RATS) Conceptual Message Wrapper (CMW) | RFC 9999, July 2026 | `pkg/attestation/` |
| [rats/rfc10013.txt](rats/rfc10013.txt) | Entity Attestation Token (EAT) Measured Component | RFC 10013, July 2026 | `pkg/attestation/`; `pkg/policy/opa/policies/` |
| [rats/draft-ietf-rats-corim-11.txt](rats/draft-ietf-rats-corim-11.txt) | Concise Reference Integrity Manifest (CoRIM) | draft, pinned at revision -11, 6 July 2026 | `pkg/attestation/`; `pkg/policy/opa/policies/` |
| [rats/draft-ietf-lamps-csr-attestation-30.txt](rats/draft-ietf-lamps-csr-attestation-30.txt) | Use of Remote Attestation with Certification Signing Requests | draft, pinned at revision -30, 17 October 2026 | the enrollment paths in [rats/README.md](rats/README.md) |

## FIPS

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [fips/NIST.FIPS.140-3.pdf](fips/NIST.FIPS.140-3.pdf) | Security Requirements for Cryptographic Modules | FIPS 140-3 | `pkg/fips/`; `internal/fipsmode/` |
| [fips/NIST.FIPS.180-4.pdf](fips/NIST.FIPS.180-4.pdf) | Secure Hash Standard (SHS) | FIPS 180-4 | Not cited by number; SHA-2 comes from Go's `crypto/sha256` |
| [nist/NIST.FIPS.197-upd1.pdf](nist/NIST.FIPS.197-upd1.pdf) | Advanced Encryption Standard (AES) | FIPS 197, update 1 | Not cited by number; `pkg/crypto/aesgcm/` and `pkg/bmc/` use Go's `crypto/aes` |
| [fips/NIST.FIPS.198-1.pdf](fips/NIST.FIPS.198-1.pdf) | The Keyed-Hash Message Authentication Code (HMAC) | FIPS 198-1 | Not cited by number; `pkg/bmc/`, `pkg/compute/pxe/` and `pkg/vtpm/` use Go's `crypto/hmac` |
| [fips/NIST.FIPS.199.pdf](fips/NIST.FIPS.199.pdf) | Standards for Security Categorization of Federal Information and Information Systems | FIPS 199 | Not cited by number |
| [fips/NIST.FIPS.200.pdf](fips/NIST.FIPS.200.pdf) | Minimum Security Requirements for Federal Information and Information Systems | FIPS 200 | Not cited by number |
| [fips/NIST.FIPS.201-3.pdf](fips/NIST.FIPS.201-3.pdf) | Personal Identity Verification (PIV) of Federal Employees and Contractors | FIPS 201-3 | Not cited by number; the PIV commands are in `pkg/cli/commands/piv/` |
| [fips/NIST.FIPS.202.pdf](fips/NIST.FIPS.202.pdf) | SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions | FIPS 202 | Not cited by number |

## NIST special publications

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [nist/nist.sp.800-57pt1r5.pdf](nist/nist.sp.800-57pt1r5.pdf) | Recommendation for Key Management: Part 1 - General | SP 800-57 Part 1, Revision 5 | Not cited by number |
| [nist/NIST.SP.800-88r1.pdf](nist/NIST.SP.800-88r1.pdf) | Guidelines for Media Sanitization | SP 800-88, Revision 1 | `pkg/securewipe/` |
| [nist/nistspecialpublication800-147.pdf](nist/nistspecialpublication800-147.pdf) | BIOS Protection Guidelines | SP 800-147 | Not cited by number |
| [nist/nist.sp.800-147b.pdf](nist/nist.sp.800-147b.pdf) | BIOS Protection Guidelines for Servers | SP 800-147B | Not cited by number |

## Other documents

| File | Content |
|---|---|
| [tpm2/practical-guide-to-tpm2.pdf](tpm2/practical-guide-to-tpm2.pdf) | "A Practical Guide to TPM 2.0", a book, not a standard |
| [kernel-cmdline.md](kernel-cmdline.md) | The kernel command line parameters of the platform: the project's own reference, not a standard |
