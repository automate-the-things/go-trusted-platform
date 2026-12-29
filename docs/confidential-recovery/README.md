# Confidential recovery

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: no code in this repository releases a tenant's state keys to a replacement node on attestation evidence.

## Scope

State keys will be released by the tenant's go-xkms on evidence; sealing to one TEE identity will be only a node-local cache. The provider will be in no recovery path. Design: [architecture](../kubernetes/architecture.md#48-recovery).

## Acceptance

The requirement is row `confidential-recovery` of [SPEC.md](../SPEC.md).
