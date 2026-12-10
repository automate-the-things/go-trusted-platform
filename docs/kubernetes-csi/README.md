# Kubernetes CSI facade

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Controller calls map to the volume row, node calls to the node agent's open-and-mount step. Shared read-write-many volumes and Kubernetes snapshots are out of scope. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#52-storage).

## Acceptance

A CSI driver provisions, attaches and mounts platform volumes and opens each as LUKS2 inside the guest with a key released by go-xkms on the node's evidence, so the host and the storage backend hold ciphertext only.
