# Platform infrastructure-as-code contract

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today the SDK has a client per service (`sdk/go/services`), and no contract test checks that every settable field of a kind can be read back.

## Scope

Infrastructure objects only. Workloads will be applied as signed native descriptors (`descriptor-apply`). Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

See the row `platform-iac-contract` in the [feature table of the SPEC](../SPEC.md#features).
