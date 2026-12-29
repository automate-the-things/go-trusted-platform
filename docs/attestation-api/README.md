# Attestation API

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: `platformctl attestation` lists and reads stored device reports and host attestation manifests, and follows device verdicts. There is no auditor bundle and no transparency-log proof.

## Scope

The relying-party view for a tenant's auditor, on native units, Pods and hosted nodes alike. Appraisal will be go-xkms's; this row will package and serve the result in standard formats. Design: [architecture](../kubernetes/architecture.md#43-what-is-attested-to-whom).

## Acceptance

The requirement is row `attestation-api` of [SPEC.md](../SPEC.md).
