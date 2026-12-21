# Service address

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The service address every native service and every Kubernetes ClusterIP uses. Endpoints come from the go-quicbaas service registry; balancing is OpenFlow on each node. It does not cover the edge load balancer or ingress (`gateway`, `service-ingress`). Design: [architecture](../kubernetes/architecture.md#51-network).

## Acceptance

Give each service a stable address in its tenant's VRF, balanced over its ready instances by the SDN on every node, with a DNS name; a headless service resolves to its ready instances, and an instance that stops being ready leaves both. Endpoints come from the go-quicbaas service registry by watch; no address or record is written by hand. The names are written through go-quicbaas `dns`. A plugin unit's approved address and port (go-quicbaas `plugin-ingress`, `plugin-host-for-agent`) is such a service address: the platform routes it to a node whose host holds the listener. On a node with the platform this address replaces the name lookup of go-quicbaas's default network path (go-quicbaas `unit-network`); the exposure document is the same on both. Depends on tenant VRFs (`tenant`) and the overlay service (`gateway`).
