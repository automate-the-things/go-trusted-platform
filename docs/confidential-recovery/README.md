# Confidential recovery

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

State keys are released by the tenant's go-xkms on evidence; sealing to one TEE identity is only a node-local cache. The provider is in no recovery path. Design: [architecture](../kubernetes/architecture.md#48-recovery).

## Acceptance

Recover a tenant's state on a replacement node of a signed image by attestation alone, never on a node of an unsigned image; release keys to an upgraded image only after its reference values are signed and logged; after the loss of every key node, restore service only through the tenant's custodian quorum, with no provider recovery key.
