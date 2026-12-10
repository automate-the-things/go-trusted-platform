# pq-manifest-classes

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The algorithm class of every signature and key establishment in the manifest.

## Acceptance

The attestation manifest's properties layer states, per link of the chain, the algorithm class of each signature and key establishment: hardware evidence (TPM quote, SEV-SNP or TDX report, i.MX enclave attestation) as classical and vendor-fixed, the platform's own signatures over it (attestation result, manifest head, log heads) as post-quantum or hybrid, and the transport groups negotiated; a manifest policy (go-xkms `manifest-policy`) can require "every platform-made signature post-quantum"; a classical-only deployment, which only an explicit operator policy can choose, is stated as such. Acceptance: a manifest from a node on default policy lists the TPM quote as classical and the manifest head as hybrid, and a manifest policy requiring post-quantum platform signatures refuses a node configured classical-only by its operator's policy.
