# AMD SEV-SNP: architecture

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [README.md](README.md) · architecture (this file). Plan: [docs/plans/2616.md](../plans/2616.md).

**Nothing in this document is built yet.** It is the design the plan's slices build to. No platform code launches an SNP guest or appraises an SNP report today, and the lower layer that is to verify the report has not shipped ([§3](#3-who-verifies-the-upstream-seam)).

## 1. The shape

An SEV-SNP guest is a confidential VM: the host is outside its trusted base. The AMD secure processor measures the guest's initial image at launch and, on the guest's request, signs an attestation report over that measurement, the guest policy, the platform's TCB level and 64 bytes of caller-supplied report data. The platform launches the guest, has it produce a report over a Verifier nonce, hands the report to go-xkms for appraisal through the go-quicbaas SDK, and records the result at the VM level of the attestation chain.

## 2. RATS mapping (RFC 9334)

The roles agree with [kubernetes architecture §4.1](../kubernetes/architecture.md#41-roles): go-xkms is the Verifier, in the background-check model, and the evidence class is `sev-snp`, a value of go-xkms's registry of evidence formats ([§4.5](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default)). The class is written by the Verifier from the appraised evidence, never by the instance.

| RATS concept | SEV-SNP | Component or seam |
|---|---|---|
| Attester (§2) | The SNP guest. The report is produced inside the guest; a value the host reports about the guest is not Evidence | go-xkms `pkg/enclaveprovider/confidentialvm` (configfs-tsm, in the guest), reached through the SDK by the guest-side agent; how the report leaves the guest is fixed in slice 3 |
| Evidence (§8.1) | The SNP attestation report, with the certificate table when the host supplies one | Carried by `pkg/compute` (`VMAttester`, slice 6) and the new `pkg/attestation/snp` (slice 2); appraised upstream |
| Endorsement (§8.2) | The AMD key chain: ARK, ASK, and VCEK or VLEK, which signs the report | go-xkms's purpose-classified root store; verified by go-xkms `confidential-vm-appraisal`, never here |
| Reference Values (§8.3) | Launch measurement, guest policy (debug off, required VMPL) and the minimum TCB (the floor) | go-xkms reference-values store (signed CoRIM, per tenant); the platform's evidence policy (`pkg/policy/opa`, `policies/vm.rego`) consumes the result |
| Freshness (§10.2) | A Verifier nonce carried in the report data | The single-use server challenge of `pkg/api/daemon` (`device_attest_challenge.go`) and the channel binding of `pkg/attestation/channelbind` ([§4](#4-report-data)) |
| Layered attestation (§3.2) | The guest's vTPM, counted only when the SNP report binds it | The `in-guest-vtpm` row (SVSM vTPM); the binding check is slice 5 ([§6](#6-vtpm)) |
| Verifier | Appraisal of report, chain and Reference Values | go-xkms `confidential-vm-appraisal` (go-xkms #2892), through the go-quicbaas SDK |
| Attestation Result | The appraisal verdict | Recorded by `pkg/attestation/verdict` and `pkg/attestation/reporting` at the VM level |
| Relying Party | Key release, certificate issuance, port admission | go-xkms, the SDN ([kubernetes architecture §4.1](../kubernetes/architecture.md#41-roles)) |

## 3. Who verifies: the upstream seam

The report signature and the AMD chain are verified by go-xkms, reached through the go-quicbaas SDK, never by the platform. This repository imports neither go-xkms nor `go-sev-guest` (`pkg/arch` refuses a direct go-xkms import), and parses no report signature itself.

The lower layers as of slice 1:

| Layer | Has | Lacks |
|---|---|---|
| go-quicbaas SDK, pinned here at `v0.12.0-alpha` (also `v0.16.0-alpha`) | — | Any SEV-SNP symbol |
| go-xkms `v0.67.0-alpha` | The attester side: `pkg/enclaveprovider/confidentialvm` returns the raw SNP report from inside a guest through Linux configfs-tsm, over a nonce of 1 to 64 bytes | The verifier |
| go-xkms row `confidential-vm-appraisal` (go-xkms #2892), planned | — | Not shipped. It is to appraise SNP reports and the SVSM vTPM service attestation against reference values and TCB floors, and to refuse a wrong VMPL, debug on, a TCB below the floor and a REPORT_DATA mismatch |

The seam, in order:

```
go-xkms ships confidential-vm-appraisal
        │
        ▼
go-quicbaas SDK re-exports it (sdk/go/xkms) and tags a release
        │
        ▼
this repository moves its SDK pin (go.mod)
        │
        ▼
pkg/attestation/snp calls the SDK entry point (slice 2)
```

Until the last step the platform has no SNP appraisal. Slices 2, 5, 6 and 7 wait on it; slices 3 and 4 do not ([plan](../plans/2616.md)).

## 4. Report data

The report data field is 64 bytes, chosen by the guest when it requests the report.

The present pattern for TPM evidence, which the SNP path reuses:

- **Nonce source.** The Verifier nonce is the server-issued, single-use attestation challenge of `pkg/api/daemon` (`IssueAttestationChallenge`, `attestChallengeStore`, `checkAttestChallenge`): 32 random bytes, bound to the tenant and the device, taken once, expiring after five minutes. The SNP path mints no nonce of its own.
- **Channel binding.** `pkg/attestation/channelbind` binds the nonce to the TLS connection the request arrived on: the node quotes SHA-256(nonce || binding), where binding is the TLS exporter of the connection (`Bind`, `QualifyingData`; the verifier side recomputes it with `ExpectedQualifyingData`). A request with no TLS connection is refused rather than answered over the bare nonce.

So the value to carry is 32 bytes. **How those 32 bytes fill the 64-byte field is a proposal, to be fixed with the upstream verifier**, which compares REPORT_DATA:

- Proposed: bytes 0 to 31 hold SHA-256(nonce || binding), as `channelbind` computes it; bytes 32 to 63 are zero. The layout of the report data for a `report-bound` register and for an SVSM service attestation is go-xkms's (`measurement-register`, `confidential-vm-appraisal`), and wins over this proposal where they differ ([§6](#6-vtpm)).
- The layout is go-xkms's to compare, so it is recorded in go-xkms `confidential-vm-appraisal` and quoted here; the platform does not compare report data on its own.

## 5. Fail closed

The appraisal refuses, and the VM level of the chain fails, on each of:

| Refusal | Checked by |
|---|---|
| No nonce, or a challenge already taken or expired | The platform, before the report is requested (`checkAttestChallenge`) |
| No Reference Value for the guest (no launch measurement, guest policy or TCB floor on record) | The platform refuses to send for appraisal; go-xkms refuses too |
| Report signature or AMD chain invalid | go-xkms |
| Launch measurement does not match the Reference Value | go-xkms |
| Debug enabled in the guest policy | go-xkms |
| TCB below the floor | go-xkms |
| Wrong VMPL (the report not from the expected privilege level) | go-xkms |
| REPORT_DATA does not match the expected value ([§4](#4-report-data)) | go-xkms |
| An SDK without the SNP entry point | The platform: `sev-snp` evidence is refused, never accepted unappraised |

A refusal from go-xkms is final: the platform neither retries with weaker inputs nor falls back to the vTPM quote alone.

## 6. vTPM

A host swtpm (the `vtpm` feature's bundle, [vtpm architecture](../vtpm/architecture.md)) runs on the host, outside an SNP guest's trust boundary. Its evidence never counts by itself for an SNP guest ([kubernetes architecture §4.3](../kubernetes/architecture.md#43-what-is-attested-to-whom)).

The `in-guest-vtpm` row of [docs/SPEC.md](../SPEC.md) says: SEV-SNP guests launch from one measured IGVM image with the SVSM vTPM once KVM planes are upstream, with ephemeral state; a host swtpm is refused for the class. Acceptance there is on recorded evidence first, then on an SNP host; it is hardware-blocked until then.

The relation is settled. An SNP guest's measurement register is guest-owned, and is one of two classes of go-xkms `measurement-register`:

- `report-bound`: the node agent keeps the register in the guest and every SNP report binds its head in the report data. It is the class on a host with a released upstream kernel and on a cloud instance, and it ships first. A compromised guest kernel can forge later entries, a compromised host cannot, and the appraisal result says so.
- `svsm-vtpm`: the vTPM of an SVSM at the most privileged guest level (`in-guest-vtpm`). Its quote counts only when an SNP report from that level binds its key. It is added when a released upstream kernel can host such a guest; no patched host kernel is carried.

The host swtpm is never the register of an SNP guest, with or without a digest of its key in the report data: it is refused for the class. A provider's vTPM beside the guest is treated the same way. The whole model is [confidential-node/threat-model.md](../confidential-node/threat-model.md).

## 7. Launch

SEV-SNP guests launch through the compute orchestrator: on a local host through the QEMU/KVM provider in `pkg/compute` (`QEMUOrchestrator`), or as a cloud confidential VM. **The SNP launch options are not built yet** (slice 3): a confidential-computing block on the instance configuration, its validation, the SNP machine and object arguments, and a typed refusal on a host without SNP. Migration, snapshot and suspend are refused for an SNP guest ([kubernetes architecture §4.5](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default)).

## 8. Related

- [docs/vtpm/architecture.md](../vtpm/architecture.md): the vTPM of a VM and the quotes it signs.
- [docs/attestation/architecture.md](../attestation/architecture.md): how a quote is verified.
- [docs/compute/architecture.md](../compute/architecture.md): the compute orchestrator.
- [docs/tdx/architecture.md](../tdx/architecture.md): the second confidential class.
