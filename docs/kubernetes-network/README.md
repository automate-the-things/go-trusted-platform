# Kubernetes network

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Built in part. Today: no code attaches a Pod sandbox to the SDN. Two libraries exist: `pkg/kubenet` reserves a cluster's Pod and service ranges in the tenant's IPAM, under the `kubernetes` build tag, and no command or daemon uses it yet; `pkg/sdn/vrf` assigns a VRF to a tenant.

## Scope

The CRI runtime will attach each sandbox to the SDN; the platform will route it in the tenant's VRF. It will be built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#51-network).

## Acceptance

The requirement is row `kubernetes-network` of [SPEC.md](../SPEC.md).
