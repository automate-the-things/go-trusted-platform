# RATS and attestation reference standards

> **Status: REFERENCE** · Last verified: 2026-12-28
> Index of the RATS standards copied verbatim into this folder.

The standards in this directory are copied verbatim and never edited; a new revision replaces its file. Pinned drafts have a standards-watch line in [ROADMAP.md](../../../ROADMAP.md) Dependencies. [The main index](../README.md#updates-and-errata) lists the verified technical errata, and [the places where the code does not follow the text yet](../README.md#where-the-code-does-not-follow-the-text-yet).

| File | Title | Status | Implemented in |
|---|---|---|---|
| [rfc9334.txt](rfc9334.txt) | Remote ATtestation procedureS (RATS) Architecture | RFC | `pkg/attestation/hostquote/` and `pkg/attestation/vm/` (Evidence); `pkg/api/daemon/device_quote_verifier.go` (appraisal); `pkg/attestation/deviceverdict/` and `pkg/attestation/reporting/` (results); `pkg/sdn/policy/quarantine_manager.go` (acts on a result) |
| [rfc9711.txt](rfc9711.txt) | The Entity Attestation Token (EAT) | RFC, errata 8528, 8771, 8776, 8782 and 8783 | not implemented; kept for reference |
| [rfc9781.txt](rfc9781.txt) | A Concise Binary Object Representation (CBOR) Tag for Unprotected CBOR Web Token Claims Sets (UCCS) | RFC | not implemented; kept for reference. `pkg/firmware/avr/attestation/provider.go` reports whether a device certificate carries the UCCS evidence extension and does not decode it |
| [rfc9782.txt](rfc9782.txt) | Entity Attestation Token (EAT) Media Types | RFC | not implemented; kept for reference |
| [rfc9999.txt](rfc9999.txt) | Remote ATtestation procedureS (RATS) Conceptual Message Wrapper (CMW) | RFC, erratum 9088 | not implemented; kept for reference |
| [rfc10013.txt](rfc10013.txt) | Entity Attestation Token (EAT) Measured Component | RFC | not implemented; kept for reference |
| [rfc9683.txt](rfc9683.txt) | Remote Integrity Verification of Network Devices Containing Trusted Platform Modules | RFC | `pkg/api/daemon/device_attest_challenge.go` (single-use nonce); `pkg/api/daemon/device_quote_verifier.go` (TPM quote and PCR check); `pkg/sdn/policy/quarantine_manager.go` (quarantine) |
| [draft-ietf-rats-corim-12.txt](draft-ietf-rats-corim-12.txt) | Concise Reference Integrity Manifest (CoRIM) | pinned draft, revision -12 | `pkg/diskimage/measure/corim.go` and `pkg/diskimage/measure/cose.go` (encode, sign and verify the manifest); `pkg/diskimage/manifest.go` (writes it beside a disk image) |
| [draft-ietf-lamps-csr-attestation-35.txt](draft-ietf-lamps-csr-attestation-35.txt) | Use of Remote Attestation with Certificate Signing Requests | pinned draft, revision -35 | not implemented; kept for reference |
