# Intel TDX

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A confidential-VM hardware class beside SEV-SNP, accepted on a confidential VM of the class, which may be a cloud instance. The verifier side is go-xkms's; the platform launches and labels the guest. Design: [architecture](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default).

## Acceptance

Attest and run Intel TDX confidential guests with the same node lifecycle as `sev-snp`: the TD quote is appraised by go-xkms through the go-quicbaas SDK, launch measurements go to a TDX runtime register through go-quicbaas `measurement-register`, a TDX node meets the `confidential-node` requirements, and the `vm` evidence policy's confidential-VM input is set from the appraised platform class, never from the instance's own statement. Acceptance is the TDX suites passing on a confidential VM of the class, which may be a cloud instance. Dependency: a confidential VM of the class.
