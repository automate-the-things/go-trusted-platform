# Kubernetes controllers

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: this repository holds no Kubernetes controller. Plugin `quicbaas.kube` is not in this repository.

## Scope

Shared by the API front and full Kubernetes. The controllers will be plugin `quicbaas.kube`'s and will write native documents; the logic will live in the platform rows, so native services get it too. Design: [architecture](../kubernetes/architecture.md#63-api-front).

## Acceptance

The requirement is row `kubernetes-controllers` of [SPEC.md](../SPEC.md).
