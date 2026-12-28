# Tenant isolation class

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, built in part. Today every transport and `platformctl tenant list` and `show` can show a tenant's class, `shared-network` or `dedicated-cluster` ([API](../tenant/api.md)). The class is read-only and no tenant is given one yet, so `platformctl` prints `none`. Nothing confines a tenant to a serving set or gives it a cluster engine of its own.

## Scope

Will build on go-qrdb `serving-set-placement` and `strict-tenant-isolation`. The class will be a property of the tenant; it will not change what a confidential node protects. Design: [architecture](../kubernetes/architecture.md#65-where-a-tenants-control-plane-and-datastore-run).

## Acceptance

See the row `tenant-isolation-class` in the [feature table of the SPEC](../SPEC.md#features).
