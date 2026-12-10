# Platform writer class

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

One writer class per object kind: the seed, the API (and a provider over it), or the signed descriptor. Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

Every platform object records its writer class through the same record as go-quicbaas `writer-class` (`seed`, `api`, `descriptor`, `controller`, with the owner reference); no object has two managers; a delete or update from another class is refused with a typed error. Depends on go-quicbaas `node-package`, `seed`, `iac-contract` and `writer-class`.
