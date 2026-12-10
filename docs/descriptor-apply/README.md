# Descriptor apply

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The command half of the infrastructure-as-code path; the stored desired state and its reconcile are go-quicbaas `native-descriptor`. It contains no Kubernetes code. Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

`platformctl apply -f` submits a set of descriptors signed with the tenant's release key, `platformctl diff` shows desired against running state, and `platformctl apply --prune` removes what the set no longer declares; an unsigned or wrongly signed descriptor is refused, and the commands work in a build without the `kubernetes` tag.
