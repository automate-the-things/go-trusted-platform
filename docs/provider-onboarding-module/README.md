# Provider onboarding module

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Builds on `seed-bootstrap`, `network-admission` and `attested-capability-records`. Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

A hosting provider of the peer-to-peer network applies one module once: machines through the host layer (local QEMU/KVM guests or cloud instances), the signed seed, node enrollment, capability attestation, ending with the node's capability record (`docs/p2p/contract.md`) published; the whole path is one documented apply. Depends on go-quicbaas `node-package`, `seed`, `iac-contract` and `writer-class`.
