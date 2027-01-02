# Reference standards

> **Status: REFERENCE** · Scope: the documents in this folder · Last verified: 2026-12-28
> One entry per document: its title, revision and date, and the packages that implement it.

The standards are copied verbatim and never edited; a new revision replaces its file. [SHA256SUMS](SHA256SUMS) holds the digest of each copy, and `pkg/arch/reference_index_test.go` checks this page, the digests and the citations. Two pages are the project's own descriptions and not copies: [kernel-cmdline.md](kernel-cmdline.md) and [kubernetes/client-credential-plugins.md](kubernetes/client-credential-plugins.md). "Not cited by number" means that no Go file names the document; where a package uses the algorithm it specifies, the entry says so. "Not implemented; kept for reference" means that no code of the platform implements the document.

## ACME

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [acme/rfc8555.txt](acme/rfc8555.txt) | Automatic Certificate Management Environment (ACME) | RFC 8555, March 2019 | `pkg/webservice/v1/router/acme.go` (endpoints); `pkg/daemon/commands/serve.go` (challenge types); `pkg/acme/storage/quicbaas/` (storage); `pkg/api/daemon/eab_grpc_service.go` (External Account Binding); the protocol itself comes from the go-quicbaas SDK |
| [acme/draft-ietf-acme-device-attest-10.txt](acme/draft-ietf-acme-device-attest-10.txt) | Automatic Certificate Management Environment (ACME) Device Attestation Extension | draft, pinned at revision -10, 10 August 2026 | planned, row `device-enrollment`; `pkg/daemon/commands/serve.go` has no verifier for `device-attest-01` and refuses a configuration that lists it |

## BGP

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [bgp/rfc4724.txt](bgp/rfc4724.txt) | Graceful Restart Mechanism for BGP | RFC 4724, January 2007 | `pkg/sdn/bgp/`; see [bgp/README.md](bgp/README.md) |
| [bgp/rfc8538.txt](bgp/rfc8538.txt) | Notification Message Support for BGP Graceful Restart | RFC 8538, March 2019 | `pkg/sdn/bgp/speaker.go` (sets the N bit); see [bgp/README.md](bgp/README.md) |

## Container storage

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [csi/spec.md](csi/spec.md) | Container Storage Interface (CSI) | v1.14.0, 17 November 2026 | planned, row `kubernetes-csi`; see [csi/README.md](csi/README.md) |

## ICMP

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [icmp/rfc1191.txt](icmp/rfc1191.txt) | Path MTU Discovery | RFC 1191, November 1990 | the hosts' kernels; `pkg/sdn/gateway/services/loadbalancer/icmp.go` passes its errors through a VIP |
| [icmp/rfc5508.txt](icmp/rfc5508.txt) | NAT Behavioral Requirements for ICMP | RFC 5508 (BCP 148), April 2009 | `pkg/sdn/gateway/services/loadbalancer/icmp.go` (ICMP errors about a VIP's connections, IPv4) |

## Kubernetes

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [kubernetes/client-credential-plugins.md](kubernetes/client-credential-plugins.md) | Kubernetes client credential plugins: the fields the platform uses, a description and not a copy | `client.authentication.k8s.io/v1`, Kubernetes 1.36 | `pkg/cli/commands/kube/execcredential.go` (request and answer); the command is planned, row `kubernetes-credential-plugin` |

## Network address translation

[nat/README.md](nat/README.md) gives what updates each document and its errata.

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [nat/rfc4787.txt](nat/rfc4787.txt) | Network Address Translation (NAT) Behavioral Requirements for Unicast UDP | RFC 4787, January 2007 | planned, row `tenant` ([plan 301](../plans/301.md)) |
| [nat/rfc5382.txt](nat/rfc5382.txt) | NAT Behavioral Requirements for TCP | RFC 5382, October 2008 | planned, row `tenant` ([plan 301](../plans/301.md)) |
| [nat/rfc5508.txt](nat/rfc5508.txt) | NAT Behavioral Requirements for ICMP | RFC 5508, April 2009 | planned, row `tenant` ([plan 301](../plans/301.md)) |
| [nat/rfc6888.txt](nat/rfc6888.txt) | Common Requirements for Carrier-Grade NATs (CGNs) | RFC 6888, April 2013 | planned, row `tenant` ([plan 301](../plans/301.md)) |
| [nat/rfc7857.txt](nat/rfc7857.txt) | Updates to Network Address Translation (NAT) Behavioral Requirements | RFC 7857, April 2016 | planned, row `tenant` ([plan 301](../plans/301.md)) |

## Remote attestation

[rats/README.md](rats/README.md) gives the detail of each package's part.

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [rats/rfc9334.txt](rats/rfc9334.txt) | Remote ATtestation procedureS (RATS) Architecture | RFC 9334, January 2023 | `pkg/attestation/hostquote/` and `pkg/attestation/vm/` (Evidence); `pkg/api/daemon/device_quote_verifier.go` (appraisal); `pkg/attestation/deviceverdict/` and `pkg/attestation/reporting/` (results); `pkg/sdn/policy/quarantine_manager.go` (acts on a result) |
| [rats/rfc9683.txt](rats/rfc9683.txt) | Remote Integrity Verification of Network Devices Containing Trusted Platform Modules | RFC 9683, December 2024 | `pkg/api/daemon/device_attest_challenge.go` (single-use nonce); `pkg/api/daemon/device_quote_verifier.go` (TPM quote and PCR check); `pkg/sdn/policy/quarantine_manager.go` (quarantine) |
| [rats/rfc9711.txt](rats/rfc9711.txt) | The Entity Attestation Token (EAT) | RFC 9711, April 2025 | not implemented; kept for reference |
| [rats/rfc9781.txt](rats/rfc9781.txt) | A Concise Binary Object Representation (CBOR) Tag for Unprotected CBOR Web Token Claims Sets (UCCS) | RFC 9781, May 2025 | not implemented; kept for reference. `pkg/firmware/avr/attestation/provider.go` reports whether a device certificate carries the UCCS evidence extension and does not decode it |
| [rats/rfc9782.txt](rats/rfc9782.txt) | Entity Attestation Token (EAT) Media Types | RFC 9782, May 2025 | not implemented; kept for reference |
| [rats/rfc9999.txt](rats/rfc9999.txt) | Remote ATtestation procedureS (RATS) Conceptual Message Wrapper (CMW) | RFC 9999, July 2026 | not implemented; kept for reference |
| [rats/rfc10013.txt](rats/rfc10013.txt) | Entity Attestation Token (EAT) Measured Component | RFC 10013, July 2026 | not implemented; kept for reference |
| [rats/draft-ietf-rats-corim-12.txt](rats/draft-ietf-rats-corim-12.txt) | Concise Reference Integrity Manifest (CoRIM) | draft, pinned at revision -12, 1 November 2026 | `pkg/diskimage/measure/corim.go` and `cose.go` (encode, sign and verify the manifest); `pkg/diskimage/manifest.go` (writes it beside a disk image) |
| [rats/draft-ietf-lamps-csr-attestation-35.txt](rats/draft-ietf-lamps-csr-attestation-35.txt) | Use of Remote Attestation with Certificate Signing Requests | draft, pinned at revision -35, 7 December 2026 | not implemented; kept for reference |

## FIPS

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [fips/NIST.FIPS.140-3.pdf](fips/NIST.FIPS.140-3.pdf) | Security Requirements for Cryptographic Modules | FIPS 140-3, March 2019 | `pkg/fips/`; `internal/fipsmode/` |
| [fips/NIST.FIPS.180-4.pdf](fips/NIST.FIPS.180-4.pdf) | Secure Hash Standard (SHS) | FIPS 180-4, August 2015 | Not cited by number; SHA-2 comes from Go's `crypto/sha256` and `crypto/sha512` |
| [nist/NIST.FIPS.197-upd1.pdf](nist/NIST.FIPS.197-upd1.pdf) | Advanced Encryption Standard (AES) | FIPS 197, November 2001, update 1 of May 2023 | Not cited by number; `pkg/crypto/aesgcm/aesgcm.go` and `pkg/bmc/rmcp.go` use Go's `crypto/aes` |
| [fips/NIST.FIPS.198-1.pdf](fips/NIST.FIPS.198-1.pdf) | The Keyed-Hash Message Authentication Code (HMAC) | FIPS 198-1, July 2008 | Not cited by number; `pkg/bmc/rmcp.go`, `pkg/webservice/v1/rest/pxe/webhook_auth.go` and `sdk/go/transport/rest/adapter.go` use Go's `crypto/hmac` |
| [fips/NIST.FIPS.199.pdf](fips/NIST.FIPS.199.pdf) | Standards for Security Categorization of Federal Information and Information Systems | FIPS 199, February 2004 | not implemented; kept for reference |
| [fips/NIST.FIPS.200.pdf](fips/NIST.FIPS.200.pdf) | Minimum Security Requirements for Federal Information and Information Systems | FIPS 200, March 2006 | not implemented; kept for reference |
| [fips/NIST.FIPS.201-3.pdf](fips/NIST.FIPS.201-3.pdf) | Personal Identity Verification (PIV) of Federal Employees and Contractors | FIPS 201-3, January 2022 | Not cited by number; the PIV commands are in `pkg/cli/commands/piv/` |
| [fips/NIST.FIPS.202.pdf](fips/NIST.FIPS.202.pdf) | SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions | FIPS 202, August 2015 | not implemented; kept for reference. The platform's key management service refuses SHA-3 (`pkg/api/daemon/kms_platform_service.go`) |

## NIST special publications

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [nist/nist.sp.800-57pt1r5.pdf](nist/nist.sp.800-57pt1r5.pdf) | Recommendation for Key Management: Part 1 - General | SP 800-57 Part 1, Revision 5, May 2020 | not implemented; kept for reference |
| [nist/NIST.SP.800-88r2.pdf](nist/NIST.SP.800-88r2.pdf) | Guidelines for Media Sanitization | SP 800-88, Revision 2, September 2025 | `pkg/securewipe/` (the *clear* method, for a file); see [Where the code does not follow the text yet](#where-the-code-does-not-follow-the-text-yet) |
| [nist/nistspecialpublication800-147.pdf](nist/nistspecialpublication800-147.pdf) | BIOS Protection Guidelines | SP 800-147, April 2011 | not implemented; kept for reference |
| [nist/nist.sp.800-147b.pdf](nist/nist.sp.800-147b.pdf) | BIOS Protection Guidelines for Servers | SP 800-147B, August 2014 | not implemented; kept for reference |

## Confidential computing

AMD's licence does not allow a copy in this folder, so the entry names the document and its revision and links to the publisher.

| Document | Title | Revision | Implemented in |
|---|---|---|---|
| [AMD publication 56860](https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf) | SEV Secure Nested Paging Firmware ABI Specification | pinned at revision 1.58, May 2025 | `pkg/diskimage/measure/snp.go` and `snp_vmsa.go` (predict the launch digest of `SNP_LAUNCH_UPDATE`) |

## Server management

| File | Title | Revision | Implemented in |
|---|---|---|---|
| [redfish/README.md](redfish/README.md) | Redfish Data Model Specification (DMTF DSP0268) with the schemas `ComponentIntegrity` and `Certificate`: named by version, a description and not a copy | DSP0268 2026.2; `ComponentIntegrity` 1.5.0; `Certificate` 1.11.0 | planned, row `device-firmware-inventory` |

## Other documents

| File | Content |
|---|---|
| [tpm2/practical-guide-to-tpm2.pdf](tpm2/practical-guide-to-tpm2.pdf) | "A Practical Guide to TPM 2.0", a book, not a standard; its edition was not compared with the publisher's |
| [kernel-cmdline.md](kernel-cmdline.md) | The kernel command line parameters of the platform: the project's own reference, not a standard |

## Updates and errata

The documents that update a pinned RFC, and its errata of status *Verified* and type *Technical*, as the RFC Editor listed them on 2026-12-28. A pinned RFC that is not in the table had neither. Read an erratum at `https://www.rfc-editor.org/errata/eid<number>`.

| Document | Updated by | Verified technical errata |
|---|---|---|
| RFC 4724 | [RFC 8538](bgp/rfc8538.txt) | 7915: the header lacks "Updates: 4271" |
| RFC 8555 | none | 5729 (section 7.5.1): the empty JSON body is a challenge's response object; 5732 (section 8): a failed validation query that may be tried again does not make the challenge invalid; 5983 (section 9.1): one line end, not two, between the certificates of a PEM chain; 6364 (section 7.1.4): `wildcard` may be present with the value `false`; 7565 (section 8.1): leading zero octets of a fixed-length key field stay in the thumbprint; 8883 (section 7.5): the example's challenges lack `status` |
| RFC 9711 | none | 8528 (appendix A): the claim name in the CWT examples is `Nonce`; 8771 (appendix A.1.7): `secboot` is `oemboot`; 8776 (section 7.3.1): `heading` may be null; 8782 (appendix A.1.7): base64url has no trailing `=`; 8783 (section 4.2.3): 16 octets are 22 base64url characters, not 24 |
| RFC 9999 | none | 9088 (sections 6 and 9.6.2): the CBOR tags 1668547092 and 1668547093, of `cmw+json` and `cmw+cose`, are swapped |

## Replaced documents

No text outside `docs/plans/` cites a document of this table, apart from the standards-watch lines of `ROADMAP.md`, which still name the two earlier drafts.

| Document | Replaced by | What changed for the platform |
|---|---|---|
| `NIST.SP.800-88r1`, `SP 800-88r1`, `SP 800-88 Rev. 1`, `SP 800-88 Revision 1` (withdrawn 26 September 2025) | [SP 800-88, Revision 2](nist/NIST.SP.800-88r2.pdf) | The tables of techniques per medium are gone: IEEE 2883, the NSA specifications or a standard the organization approves state them (section 4.4). One overwrite is enough for *clear*, and the pass counts of DoD 5220.22-M are obsolete (section 3.1.1, appendix D). The outcome is verified and documented (sections 4.5 and 4.6) |
| `draft-ietf-rats-corim-11`, `corim-11` | [draft-ietf-rats-corim-12](rats/draft-ietf-rats-corim-12.txt) | A signed CoRIM may also be a COSE_Sign with several signers (tag 98). New measurement values: sets (tag 566), ranges (tag 565), and entries for a boolean, an integer, a text, a byte string and a float |
| `draft-ietf-lamps-csr-attestation-30`, `csr-attestation-30` | [draft-ietf-lamps-csr-attestation-35](rats/draft-ietf-lamps-csr-attestation-35.txt) | In CRMF the attestation goes in `controls`, never in the extensions of the certificate template. A statement that was not verified satisfies no issuance policy. The text states resource limits, privacy rules and a CMW statement |

## Where the code does not follow the text yet

A change of behaviour is not made on this page; [the plan](../plans/4104.md#behaviour-that-follows) lists each one.

| Document | Where | What differs |
|---|---|---|
| SP 800-88, Revision 2 | `pkg/securewipe/securewipe.go` | `PassesDoD` and `PassesDoDECE` keep the names and the patterns (zeros, ones, random) of DoD 5220.22-M. A count below 1 is read as 1 without a word. `File` returns an error or nothing: no record of the method, the technique, the passes and the TRIM result |
| SP 800-88, Revision 2 | `pkg/cli/commands/wipe.go` | `platformctl wipe` has a file wipe of its own. With `--passes 0` it deletes a file without one overwrite. It runs no TRIM for a file, and its output is no record of the outcome |
| draft-ietf-rats-corim-12 | `pkg/diskimage/measure/corim.go` | `DecodeManifest` skips a map entry it does not know, so a condition of a newer manifest is passed over in silence. Sets and ranges are not read |
| draft-ietf-rats-corim-12 | `pkg/diskimage/measure/cose.go` | `VerifyManifest` takes one signer (COSE_Sign1, tag 18). It refuses a COSE_Sign (tag 98), with the message for any unknown tag |
| draft-ietf-lamps-csr-attestation-35 | `pkg/ca/issuance/issuance.go`, `pkg/api/daemon/ceremony_service.go` | The attribute `id-aa-attestation` is not implemented, and no test shows that a request with it gains nothing |
| RFC 8538 | `pkg/sdn/bgp/speaker.go` | The speaker sets the N bit; the messages are GoBGP's. No test reads the N bit or a Hard Reset at the peer |
| RFC 8555 | `pkg/acme/storage/quicbaas/` | The protocol comes from go-xkms through the go-quicbaas SDK. No test stores a record in the forms of errata 5732, 6364 and 8883 |
| RFC 9711, RFC 9999 | none | No package implements them |
