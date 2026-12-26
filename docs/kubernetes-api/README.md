# Kubernetes API front

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: this repository holds no API front. Plugin `quicbaas.kube` is not in this repository.

## Scope

The API-compatible front: upstream control-plane binaries, a provider in the virtual-node pattern, and go-xkms for certificates, the service-account signer and secrets encryption. It is a compatibility tier, described as compatible, never as conformant. Plugin `quicbaas.kube` will run it; the platform's side will be the tenant's control nodes, its database's placement and its network. Design: [architecture](../kubernetes/architecture.md#63-api-front).

## Acceptance

The requirement is row `kubernetes-api` of [SPEC.md](../SPEC.md).
