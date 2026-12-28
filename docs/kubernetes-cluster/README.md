# Kubernetes cluster lifecycle

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: `platformctl kube cluster create|scale|delete <name>` exist in a build with the `kubernetes` tag. Each does nothing and stops with a `NotShippedError` that names this row (`pkg/cli/commands/kube`). Without the tag each fails with `ErrNotBuilt`. What a tenant asks for, and the check that refuses fewer than three control nodes, exist as a library under the same tag, `pkg/kubecluster`; no command uses it yet.

## Scope

The tenant's datastore will run on the tenant's own control nodes through go-qrdb `serving-set-placement`. The commands are built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles; the rest of the row will be too. Design: [architecture](../kubernetes/architecture.md#65-where-a-tenants-control-plane-and-datastore-run).

## Acceptance

The requirement is row `kubernetes-cluster` of [SPEC.md](../SPEC.md).
