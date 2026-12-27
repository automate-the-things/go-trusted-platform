# Tenant isolation class

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today a tenant has no isolation class: `TenantEntity` (`pkg/tenant/entity.go`) has no field for one, and no transport shows one.

## Scope

Will build on go-qrdb `serving-set-placement` and `strict-tenant-isolation`. The class will be a property of the tenant; it will not change what a confidential node protects. Design: [architecture](../kubernetes/architecture.md#65-where-a-tenants-control-plane-and-datastore-run).

## Acceptance

See the row `tenant-isolation-class` in the [feature table of the SPEC](../SPEC.md#features).
