# Intel TDX

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A confidential-VM hardware class beside SEV-SNP, accepted on recorded evidence samples, with its live launch acceptance waiting for hardware of the class. The verifier side is go-xkms's; the platform launches and labels the guest. Design: [architecture](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default).

## Acceptance

Attest and run Intel TDX confidential guests with the same node lifecycle as `sev-snp`: the TD quote is appraised by go-xkms through the go-quicbaas SDK, launch measurements go to a TDX runtime register through go-quicbaas `measurement-register`, a TDX node meets the `confidential-node` requirements, and the `vm` evidence policy's confidential-VM input is set from the appraised platform class, never from the instance's own statement. The launch register is a TDX runtime register and no TPM is claimed for the class. Acceptances: fixture, the Dev complete acceptance, proven now on recorded evidence samples (recorded TD quotes and the processor vendor's public certificate service appraise, the launch arguments for the class are built and checked, and a quote whose measurement differs from the reference values is refused); live launch, hardware blocked (the TDX suites launch a guest on a TDX host of the project's own or on a provider instance of the class; there is no such host and no cloud spend, so this acceptance stays open, and the cloud job skips and says so, neither failing nor passing).
