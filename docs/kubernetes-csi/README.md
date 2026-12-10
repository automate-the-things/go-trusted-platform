# Kubernetes CSI facade

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Controller calls map to the volume row, node calls to the node agent's open-and-mount step. Shared read-write-many volumes and Kubernetes snapshots are out of scope. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#52-storage).

## Acceptance

A CSI driver provisions, attaches and mounts platform volumes and opens each as LUKS2, with its cipher and integrity mode as parameters recorded with the volume per the cryptographic agility contract (go-xkms `docs/crypto-agility/engineering.md`) (default: AES-XTS with no integrity mode), inside the guest through go-xkms `luks-key-release`, with the credential released on the node's evidence, so the host and the storage backend hold ciphertext and the LUKS2 header only. With the default the volume is confidential only; block integrity and rollback protection come with an integrity mode (go-luks2 `integrity`).
