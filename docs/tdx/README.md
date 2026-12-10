# Intel TDX

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The second confidential-VM hardware type, after SEV-SNP. The verifier side is go-xkms's; the platform launches and labels the guest. Design: [architecture](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default).

## Acceptance

Attest and run Intel TDX confidential guests with the same node lifecycle as `sev-snp`: the TD quote is appraised by go-xkms through the go-quicbaas SDK, launch measurements go to a guest-owned register, and a TDX node meets the `confidential-node` requirements.
