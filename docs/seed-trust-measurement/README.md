# Seed trust in the measurement

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Builds on `seed-bootstrap`. Appraisal is go-xkms's, reached through the go-quicbaas SDK. Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

The public key a node checks its seed against is part of the node's measured boot configuration and of its reference values; a node configured with a different key fails attestation and is released no key.
