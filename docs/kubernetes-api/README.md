# Kubernetes API front

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The API-compatible front: upstream control-plane binaries, a provider in the virtual-node pattern, and go-xkms for certificates, the service-account signer and secrets encryption. It is a compatibility tier, described as compatible, never as conformant. It is run by plugin `quicbaas.kube`; the platform's side is the tenant's control nodes, its database's placement and its network. Design: [architecture](../kubernetes/architecture.md#63-api-front).

## Acceptance

The API-compatible front, a compatibility tier, is run by plugin `quicbaas.kube` as its second stage: a tenant's unmodified upstream API server, controller manager and scheduler, at one of the three newest upstream minors, none older than 1.36, as measured services, backed by the tenant's go-qrdb database, with a provider that registers one virtual node per node of the tenant and realises every Pod as a unit instance on the node the scheduler named. The platform's side: the control-plane services run on the tenant's own three control nodes, confidential VMs admitted by attestation; the tenant's database is confined to those nodes; and every Pod instance is attached to the tenant's VRF like any other unit. `kubectl logs`, `exec` and `port-forward` work under launch policy, and a Pod asking for a host-level feature is refused with a typed reason on its status. The platform runs no provider and no API server code of its own. The tier is described as compatible, never as conformant: a conformance run applies only to full Kubernetes on kubelet nodes (`kubernetes-conformance`).
