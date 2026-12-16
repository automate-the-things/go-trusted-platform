# Kubernetes network

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The CRI runtime attaches each sandbox to the SDN; the platform routes it in the tenant's VRF. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#51-network).

## Acceptance

Take Pod and service ranges from the tenant's IPAM so they never overlap in the tenant's VRF, and let Pods reach each other across nodes through the in-guest OVS instance, attached through the go-quicbaas `SandboxNetworkAttacher` seam, with no second overlay, no CNI plugin and no kube-proxy. Depends on tenant VRFs (`tenant`) and the overlay service (`gateway`).
