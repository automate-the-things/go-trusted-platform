# Kubernetes controllers

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Shared by the API front and full Kubernetes. The logic lives in the platform rows so native services get it too. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#63-api-front).

## Acceptance

Reconcile Node, Service, EndpointSlice, Ingress, HTTPRoute, NetworkPolicy and PersistentVolumeClaim objects onto the platform's nodes, `service-vip`, the gateway load balancer, `service-ingress`, `workload-network-policy` and the volume row, holding no networking or storage logic of their own.
