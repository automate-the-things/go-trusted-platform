# Kubernetes network

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: no code attaches a Pod sandbox to the SDN, and a tenant has no VRF of its own: `pkg/tenant` holds only a VRF quota.

## Scope

The CRI runtime will attach each sandbox to the SDN; the platform will route it in the tenant's VRF. It will be built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#51-network).

## Acceptance

The requirement is row `kubernetes-network` of [SPEC.md](../SPEC.md).
