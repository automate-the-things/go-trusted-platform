# Kubernetes DNS

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: the platform DNS (`pkg/dns`, `platformctl dns zone` and `platformctl dns record`) serves the zones and records it is given. Nothing creates or fills a Kubernetes cluster zone.

## Scope

Will use the platform's `dns` row; no separate DNS deployment in the cluster. It will be built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#63-api-front).

## Acceptance

The requirement is row `kubernetes-dns` of [SPEC.md](../SPEC.md).
