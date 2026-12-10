# Platform infrastructure-as-code contract

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Infrastructure objects only. Workloads are applied as signed native descriptors (`descriptor-apply`). Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

For each platform object kind (compute hosts and virtual machines, provider accounts, node pools (provider account, backend, class, size, count and zones; confidential or not), SDN zones, VRFs and networks, gateway routes and load balancers, DNS zones and records, volumes, tenant clusters of the Kubernetes tiers): create, read of every settable field, update or a declared replace-only field, delete, lookup by a stable client-chosen name and import are served on every transport and in `sdk/go`; a CI test fails when a kind's SDK type gains a field its read does not return. Workloads are never among the kinds. The kinds are served through the kind registry (`platform-kinds`), and the contract test iterates it. A node pool is created by the platform through the compute driver contract (`compute-provider-instances`); day-zero nodes belong to the host stack. Depends on go-quicbaas `node-package`, `seed`, `iac-contract` and `writer-class`.
