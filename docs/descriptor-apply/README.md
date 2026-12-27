# Descriptor apply

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: `platformctl` has no `apply` and no `diff` command. The only `apply` is `platformctl sdn policy apply`, which is not part of this row.

## Scope

The go-quicbaas descriptor command, to be shown in `platformctl`. The command, the stored desired state and its reconcile belong to go-quicbaas `native-descriptor`; this repository will hold the mount and no command code of its own. The mount will contain no Kubernetes code. Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

The requirement is row `descriptor-apply` of [SPEC.md](../SPEC.md).
