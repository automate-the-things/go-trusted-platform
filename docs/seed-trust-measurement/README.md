# Seed trust in the measurement

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today no node holds a seed key, so none is measured. `pkg/diskimage/measure` predicts and signs the boot reference values of a disk image; no seed key is among its inputs.

## Scope

Will build on `seed-bootstrap`. Appraisal will be go-xkms's, reached through the go-quicbaas SDK. Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

See the row `seed-trust-measurement` in the [feature table of the SPEC](../SPEC.md#features).
