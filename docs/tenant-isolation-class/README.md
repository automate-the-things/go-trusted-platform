# Tenant isolation class

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Builds on go-qrdb `serving-set-placement` and `strict-tenant-isolation`. The class is a property of the tenant; it does not change what a confidential node protects. Design: [architecture](../kubernetes/architecture.md#65-where-a-tenants-control-plane-and-datastore-run).

## Acceptance

Give each tenant one of two isolation classes and show the class with the tenant. `shared-network`: the tenant's groups are confined to its serving set, and a node of the same cluster outside that set holds only the residual list go-qrdb `serving-set-placement` states (the tenant's identifier and display name, isolation type, plan and usage counters, the placement of its groups, its public CA certificate, and the tenant name in relayed connections). `dedicated-cluster`: the tenant has a cluster engine of its own with no shared system store, so no other party's node holds any record of it.
