# Confidential node

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: a virtual machine can have a vTPM, which the host quotes (`pkg/attestation/vm`). No code attests an AMD SEV-SNP or Intel TDX guest, and no platform node runs as a confidential VM.

## Scope

Builds on `sev-snp` (and `tdx`), which are planned too. Appraisal of the guest's evidence will be go-xkms's, reached through the go-quicbaas SDK. This row will not run a confidential VM per unit; that is the `confidential-vm` isolation class of go-quicbaas `unit-isolation`. Design: [architecture](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default). Threat model: [threat-model.md](threat-model.md); the guest's boot and its devices are rows `measured-direct-boot` and `confidential-device-model`.

## Acceptance

The requirement is row `confidential-node` of [SPEC.md](../SPEC.md).
