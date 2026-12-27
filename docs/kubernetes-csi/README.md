# Kubernetes CSI facade

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: there is no CSI driver. `pkg/storage/volume` holds the storage class configuration, and `Resolver.Provider` answers `ErrNoProviderFactory` until it is given a provider factory.

## Scope

Controller calls will map to the `volume` row, node calls to the node agent's open-and-mount step. Shared read-write-many volumes and Kubernetes snapshots are out of scope. It will be built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#52-storage).

## Acceptance

The requirement is row `kubernetes-csi` of [SPEC.md](../SPEC.md).
