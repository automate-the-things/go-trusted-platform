# AMD SEV-SNP

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

**Launch only is built.** The compute orchestrator launches an SEV-SNP guest on a local QEMU/KVM host ([architecture §7](architecture.md#7-launch)), untried on an SNP host. The platform appraises no SNP report today, so a launched guest proves nothing yet. The rest of this folder states the design the code is to be built to. Design: [architecture](architecture.md). Plan: [docs/plans/2616.md](../plans/2616.md).

## Scope

The first confidential-VM hardware class (`sev-snp`, [kubernetes architecture §4.5](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default)), beside [Intel TDX](../tdx/README.md). The verifier side is go-xkms's, reached through the go-quicbaas SDK; the platform launches the guest, carries the evidence and the nonce, and records the result. The guest's vTPM is the `in-guest-vtpm` row's; this feature settles only how its evidence relates to the SNP report.

Not in scope: report signature and AMD chain verification in this repository, the cloud compute providers' own launch code, plain SEV and SEV-ES, and live migration of SNP guests (refused).

## Acceptance

Attest and run AMD SEV-SNP confidential guests. The guest's attestation report is appraised as RFC 9334 Evidence: the AMD key chain is the Endorsement, the launch measurement is checked against Reference Values, and freshness comes from a Verifier nonce in the report data. The report signature and the AMD chain are verified by go-xkms through the go-quicbaas SDK, never by the platform. SEV-SNP guests launch through the compute orchestrator, on a local QEMU/KVM host or as a cloud confidential VM. An SNP guest's vTPM evidence counts only when its SNP report binds it; a host swtpm never counts by itself. Acceptance is the SEV-SNP integration suites passing on a confidential VM of the class, which may be a cloud instance; the same suites then run on a dedicated SEV-SNP host as a CI runner when one is available. Dependency: a confidential VM of the class, and the go-xkms `confidential-vm-appraisal` row re-exported by the go-quicbaas SDK ([architecture §3](architecture.md#3-who-verifies-the-upstream-seam)).
