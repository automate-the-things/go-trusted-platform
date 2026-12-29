# AMD SEV-SNP: architecture

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [README.md](README.md) · architecture (this file). Plan: [docs/plans/2616.md](../plans/2616.md).

**Only the QEMU/KVM launch ([§7](#7-launch)) is built.** The rest is the design the plan's slices build to. No platform code appraises an SNP report today, and the lower layer that is to verify the report has not shipped ([§3](#3-who-verifies-the-upstream-seam)).

## 1. The shape

An SEV-SNP guest is a confidential VM: the host is outside its trusted base. The AMD secure processor measures the guest's initial image at launch and, on the guest's request, signs an attestation report over that measurement, the guest policy, the platform's TCB level and 64 bytes of caller-supplied report data. The platform launches the guest, has it produce a report over a Verifier nonce, hands the report to go-xkms for appraisal through the go-quicbaas SDK, and reads the result from go-xkms's record.

## 2. RATS mapping (RFC 9334)

The roles agree with [kubernetes architecture §4.1](../kubernetes/architecture.md#41-roles): go-xkms is the Verifier, in the background-check model, and the evidence class is `sev-snp`, a value of go-xkms's registry of evidence formats ([§4.5](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default)). The class is written by the Verifier from the appraised evidence, never by the instance.

| RATS concept | SEV-SNP | Component or seam |
|---|---|---|
| Attester (§2) | The SNP guest. The report is produced inside the guest; a value the host reports about the guest is not Evidence | go-xkms `pkg/enclaveprovider/confidentialvm` (configfs-tsm, in the guest), reached through the SDK by the program in the guest that runs go-xkms's round. It submits the evidence itself, on its own TLS 1.3 connection; the host's agent, console and monitor carry none |
| Evidence (§8.1) | The SNP attestation report, with the certificate table when the host supplies one | Carried by `pkg/compute` (`VMAttester`, slice 6) and the new `pkg/attestation/snp` (slice 2); appraised upstream |
| Endorsement (§8.2) | The AMD key chain: ARK, ASK, and VCEK or VLEK, which signs the report | go-xkms's purpose-classified root store; verified by go-xkms `confidential-vm-appraisal`, never here |
| Reference Values (§8.3) | Launch measurement, guest policy (debug off, required VMPL) and the minimum TCB (the floor) | go-xkms reference-values store (signed CoRIM, per tenant); the platform's evidence policy (`pkg/policy/opa`, `policies/vm.rego`) consumes the result |
| Freshness (§10.2) | A Verifier nonce carried in the report data | go-xkms's single-use challenge of the round, bound to the connection ([§4](#4-report-data)) |
| Layered attestation (§3.2) | The guest's vTPM, counted only when the SNP report binds it | The `in-guest-vtpm` row (SVSM vTPM); the binding check is slice 5 ([§6](#6-vtpm)) |
| Verifier | Appraisal of report, chain and Reference Values | go-xkms `confidential-vm-appraisal` (go-xkms #2892), through the go-quicbaas SDK |
| Attestation Result | The appraisal verdict | go-xkms's record, read through its re-exported verbs; the platform keeps no copy ([device-result](../attestation/device-result.md)) |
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

Until the last step the platform has no SNP appraisal. Slices 2, 5, 6, 7 and 10 wait on it; slices 3, 4, 8 and 9 do not ([plan](../plans/2616.md)).

## 4. Report data

The report data field is 64 bytes, chosen by the guest when it requests the report.

What it carries:

- **Nonce source.** The Verifier nonce is go-xkms's challenge, served by the control plane through the go-quicbaas SDK (slice `standing-from-go-xkms` of [the device-standing plan](../plans/device-standing-and-tpm-auto.md)): random, taken once, short-lived. The SNP path mints no nonce of its own.
- **Channel binding.** The nonce is bound to the TLS connection of the round: the guest's report covers SHA-256(nonce || binding), where binding is the TLS exporter of the connection. For TPM evidence `pkg/attestation/channelbind` computes it here (`Bind`, `QualifyingData`, `ExpectedQualifyingData`); that is go-xkms's once the round is. A request with no TLS connection is refused rather than answered over the bare nonce.

So the value to carry is 32 bytes. **How those 32 bytes fill the 64-byte field is a proposal, to be fixed with the upstream verifier**, which compares REPORT_DATA:

- Proposed: bytes 0 to 31 hold SHA-256(nonce || binding); bytes 32 to 63 are zero. The layout of the report data for a `report-bound` register and for an SVSM service attestation is go-xkms's (`measurement-register`, `confidential-vm-appraisal`), and wins over this proposal where they differ ([§6](#6-vtpm)).
- The layout is go-xkms's to compare, so it is recorded in go-xkms `confidential-vm-appraisal` and quoted here; the platform does not compare report data on its own.

## 5. Fail closed

The appraisal refuses, and the VM level of the chain fails, on each of:

| Refusal | Checked by |
|---|---|
| No nonce, or a challenge already taken or expired | The platform refuses evidence with no nonce; go-xkms refuses a challenge that is taken or expired |
| No Reference Value for the guest (no launch measurement, guest policy or TCB floor on record) | go-xkms |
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

SEV-SNP guests launch through the compute orchestrator: on a local host through the QEMU/KVM provider in `pkg/compute` (`QEMUOrchestrator`), or as a cloud confidential VM. The QEMU/KVM launch is built (slice 3) and untried on an SNP host: an `SNP` block on `VMSpec` and `InstanceConfig`, its validation, the SNP machine and object arguments, and a typed refusal on a host without SNP ([compute engineering](../compute/engineering.md)). **No transport or CLI carries the block yet**: `platformctl compute create --confidential-class sev-snp` and the same request on every transport are slice 8. Migration, snapshot, suspend, resume, and adding a disk or network interface while it runs are refused for an SNP guest ([kubernetes architecture §4.5](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default)).

## 8. Related

- [docs/attestation/vm-attestation.md](../attestation/vm-attestation.md): the existing VM (vTPM) appraisal the layered binding sits on.
- [docs/compute/architecture.md](../compute/architecture.md): the compute orchestrator.
- [docs/tdx/README.md](../tdx/README.md): the second confidential class.
