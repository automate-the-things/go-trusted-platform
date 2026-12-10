# Kubernetes API front

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The API front: upstream control-plane binaries, a platform provider in the virtual-node pattern, and go-xkms for certificates, the service-account signer and secrets encryption. It is described as compatible, never conformant. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#63-api-front).

## Acceptance

Run a tenant's unmodified upstream API server, controller manager and scheduler as measured services on the tenant's own control nodes, backed by the tenant's go-qrdb database; a provider registers one virtual node per platform node of the tenant and realises every Pod as a unit instance on the node the scheduler named; `kubectl logs`, `exec` and `port-forward` work under launch policy, and a Pod asking for a host-level feature is refused with a typed reason on its status.
