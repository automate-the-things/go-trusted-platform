# Kubernetes upgrades

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: the platform runs no Kubernetes cluster, so there is nothing to upgrade. `platformctl kube` has no upgrade verb.

## Scope

The platform will support the three newest upstream minors. Nodes will be replaced, never upgraded in place or live-migrated. It will be built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#64-full-kubernetes).

## Acceptance

The requirement is row `kubernetes-upgrade` of [SPEC.md](../SPEC.md).
