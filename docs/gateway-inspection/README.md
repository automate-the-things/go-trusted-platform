# Gateway inspection

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-24
> Conflicts with this document are defects. Fix them here first.

## Scope

A tenant can see inside the outbound TLS of its workloads that have a network interface on the platform's network. The gateway gains an inspection service section, off by default. It inspects with go-quicbaas's inspection package through `sdk/go` and holds no minting, rule, record or authority of its own; the contract is go-quicbaas `docs/traffic-inspection/engineering.md`. A plugin instance has no network interface and is inspected by its host, not here. Builds on `gateway`, `sdn` and `workload-network-policy`.

## Acceptance

The acceptance is the row `gateway-inspection` in [SPEC.md](../SPEC.md).

Plan: [plans/3678.md](../plans/3678.md)
