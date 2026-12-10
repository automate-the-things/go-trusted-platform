# Kubernetes API front

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The API-compatible front: upstream control-plane binaries, a platform provider in the virtual-node pattern, and go-xkms for certificates, the service-account signer and secrets encryption. It is a compatibility tier, described as compatible, never as conformant. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#63-api-front).

## Acceptance

Run the API-compatible front, a compatibility tier: a tenant's unmodified upstream API server, controller manager and scheduler, at one of the three newest upstream minors, none older than 1.36, as measured services on the tenant's own three control nodes, backed by the tenant's go-qrdb database; a provider registers one virtual node per platform node of the tenant and realises every Pod as a unit instance on the node the scheduler named; `kubectl logs`, `exec` and `port-forward` work under launch policy, and a Pod asking for a host-level feature is refused with a typed reason on its status. The tier is described as compatible, never as conformant: a conformance run applies only to full Kubernetes on kubelet nodes (`kubernetes-conformance`).
