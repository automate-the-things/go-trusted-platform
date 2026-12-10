# Local compute backends

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

QEMU/KVM with a per-VM vTPM and OVS networking, and containers, as backends of provider `local` under the driver contract. Migration, suspend and console stay optional abilities only this provider offers.

## Acceptance

The QEMU/KVM backend and the container backend register under provider `local`, pass `compute-conformance`, and declare live migration, suspend, memory snapshots, console and 802.1X port activation as abilities in their descriptors; no caller reaches them except through the driver contract. It offers `measured-direct-boot` as a launch mode and declares the abilities `confidential-device-model` refuses. Acceptance: both backends pass `compute-conformance` in CI, and an architecture test finds no caller of either outside the driver contract.
