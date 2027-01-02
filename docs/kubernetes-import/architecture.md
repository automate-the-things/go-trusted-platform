# Kubernetes import

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: `platformctl kube import` exists in a build with the `kubernetes` tag. It reads and checks its input, then stops with a `NotShippedError` that names this row; it translates nothing (`pkg/cli/commands/kube`). Without the tag it fails with `ErrNotBuilt`. Plugin `quicbaas.kube` is not in this repository.

## Scope

Will translate Kubernetes manifests and rendered Helm charts into the canonical native descriptor, following the mapping table. Custom resources will be refused; the API front will serve them. The translation will be plugin `quicbaas.kube`'s; the platform's side will be showing its command, and the verb in this repository will go. The input the verb reads today is described in [kubernetes-commands](../kubernetes-commands/architecture.md#design). Design: [architecture](../kubernetes/architecture.md#62-assess-and-import).

## Acceptance

The requirement is row `kubernetes-import` of [SPEC.md](../SPEC.md).
