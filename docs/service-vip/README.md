# Service address

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today no service gets an address of its own. The nearest code, `pkg/sdn/gateway/services/loadbalancer`, balances virtual addresses an operator configures, on the edge gateway only; it reads no service registry.

## Scope

The service address every native service and every Kubernetes ClusterIP will use. Endpoints will come from the go-quicbaas service registry; balancing will be OpenFlow on each node. It will not cover the edge load balancer or ingress (`gateway`, `service-ingress`). Design: [architecture](../kubernetes/architecture.md#51-network).

## Acceptance

See the row `service-vip` in the [feature table of the SPEC](../SPEC.md#features).
