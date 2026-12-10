# Attestation API

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The relying-party view for a tenant's auditor, on native units, Pods and hosted nodes alike. Appraisal is go-xkms's; this row packages and serves the result in standard formats. Design: [architecture](../kubernetes/architecture.md#43-what-is-attested-to-whom).

## Acceptance

Serve an operator or an auditor, on the platform API, the manifest bundle of go-xkms `manifest-bundle-verifier` per node, unit instance or service, which the published open-source verifier checks offline without trusting the provider; the per-service read in front of a workload is `manifest-endpoint`, in the same bundle format.
