# Intel TDX

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Built in part. Today the embedded `vm` policy counts a guest as confidential only by its appraised platform class, and a test refuses a direct import of the TD quote verification packages. No component evaluates that policy yet, and there is no guest launch, no quote handling and no label.

## Scope

A confidential-VM hardware class beside SEV-SNP (`sev-snp`, also planned), to be accepted on a confidential VM of the class, which may be a cloud instance. The verifier side will be go-xkms's; the platform will launch and label the guest. Design: [architecture](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default).

## Acceptance

See the row `tdx` in the [feature table of the SPEC](../SPEC.md#features).
