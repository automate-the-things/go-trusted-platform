# Descriptor apply

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The go-quicbaas descriptor command, shown in `platformctl`. The command, the stored desired state and its reconcile are go-quicbaas `native-descriptor`; this repository holds the mount and no command code of its own. It contains no Kubernetes code. Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

`platformctl` mounts the descriptor command go-quicbaas exports (`apply`, `diff`, `get`, `delete` and `apply --prune`; go-quicbaas `native-descriptor`) and writes none of its own: `platformctl apply -f` sends a descriptor set signed with the tenant's release key to the descriptor service on every transport, `platformctl diff` shows desired against running state, and `platformctl apply --prune` removes what the set no longer declares. The commands print what the go-quicbaas service plane reports, and the platform keeps no desired state of its own. An unsigned or wrongly signed descriptor is refused, and the commands work in a build without the `kubernetes` tag. Seam: go-quicbaas `native-descriptor`; the schema is the unit and native descriptor schema (go-quicbaas `docs/native-descriptor/engineering.md`).
