# Kubernetes commands

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The command group that carries `kubernetes-assess`, `kubernetes-import` and `kubernetes-cluster`. `platformctl apply`, `diff` and `apply --prune` are not part of it (`descriptor-apply`). Design: [architecture](../kubernetes/architecture.md#10-the-kubernetes-build-tag).

## Acceptance

Serve `platformctl kube` (assess, import, cluster) as one command group compiled only under the shared `kubernetes` build tag; without the tag the group is a stub that returns a descriptive error. The group reads manifests and rendered charts without linking a Kubernetes module, and reads a live cluster through a separate binary that `platformctl` invokes as a plugin, so `platformctl` and `platformd` link no `k8s.io` module in either tag state.
